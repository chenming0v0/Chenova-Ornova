// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    framing::WRITE_BUDGET, media::MEDIA_CHUNK_SIZE, runtime, session::SessionOwner, CancelHandle,
};
use crate::{Error, Result};
use std::{sync::Arc, time::Duration};
use tokio::sync::{mpsc, OwnedSemaphorePermit};

pub(super) enum Write {
    Bytes(Vec<u8>, mpsc::Sender<Result<()>>),
    Finish(mpsc::Sender<Result<()>>),
}
pub(super) struct StreamParts {
    commands: mpsc::Sender<Write>,
    events: mpsc::Receiver<Result<Option<Vec<u8>>>>,
    cancel: CancelHandle,
    read_cancel: CancelHandle,
    write_cancel: CancelHandle,
}
impl Drop for StreamParts {
    fn drop(&mut self) {
        self.read_cancel.cancel();
        self.write_cancel.cancel();
    }
}
pub struct MediaStream {
    send: MediaSendStream,
    recv: MediaRecvStream,
}
pub struct MediaSendStream {
    commands: mpsc::Sender<Write>,
    cancel: CancelHandle,
    half_cancel: CancelHandle,
    owner: Arc<SessionOwner>,
    finished: bool,
}
pub struct MediaRecvStream {
    events: mpsc::Receiver<Result<Option<Vec<u8>>>>,
    cancel: CancelHandle,
    half_cancel: CancelHandle,
    owner: Arc<SessionOwner>,
    eof: bool,
}
impl MediaStream {
    pub(super) fn new(mut parts: StreamParts, owner: Arc<SessionOwner>) -> Self {
        let (_, empty) = mpsc::channel(1);
        let events = std::mem::replace(&mut parts.events, empty);
        let read_cancel = std::mem::take(&mut parts.read_cancel);
        let write_cancel = std::mem::take(&mut parts.write_cancel);
        Self {
            send: MediaSendStream {
                commands: parts.commands.clone(),
                cancel: parts.cancel.clone(),
                half_cancel: write_cancel,
                owner: owner.clone(),
                finished: false,
            },
            recv: MediaRecvStream {
                events,
                cancel: parts.cancel.clone(),
                half_cancel: read_cancel,
                owner,
                eof: false,
            },
        }
    }
    pub fn split(self) -> (MediaSendStream, MediaRecvStream) {
        (self.send, self.recv)
    }
    pub fn cancel_handle(&self) -> CancelHandle {
        self.send.cancel.clone()
    }
    pub fn write(&mut self, payload: &[u8]) -> Result<()> {
        self.send.write(payload)
    }
    pub fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>> {
        self.recv.read(timeout)
    }
    pub fn finish(&mut self) -> Result<()> {
        self.send.finish()
    }
    pub fn cancel(&self) {
        self.send.cancel.cancel();
    }
}
impl MediaSendStream {
    pub fn cancel_handle(&self) -> CancelHandle {
        self.cancel.clone()
    }
    pub fn write(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > MEDIA_CHUNK_SIZE {
            return Err(Error::InvalidInput);
        }
        let (reply, rx) = mpsc::channel(1);
        self.execute(Write::Bytes(payload.to_vec(), reply), rx)
    }
    /// 发送 FIN，只关闭本方向；对端仍可写入响应。
    pub fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        let (reply, rx) = mpsc::channel(1);
        self.execute(Write::Finish(reply), rx)?;
        self.finished = true;
        Ok(())
    }
    fn execute(&mut self, command: Write, mut rx: mpsc::Receiver<Result<()>>) -> Result<()> {
        if self.cancel.is_cancelled() || self.owner.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if self.finished {
            return Err(Error::Closed);
        }
        self.commands.try_send(command).map_err(|_| Error::Closed)?;
        let outcome = runtime::receive_two(
            &mut rx,
            WRITE_BUDGET + Duration::from_millis(100),
            &self.owner.cancel,
            &self.cancel,
            false,
        )
        .and_then(|r| r);
        if outcome.is_err() {
            self.cancel.cancel();
        }
        outcome
    }
}
impl Drop for MediaSendStream {
    fn drop(&mut self) {
        if !self.finished {
            self.half_cancel.cancel();
        }
    }
}
impl MediaRecvStream {
    pub fn cancel_handle(&self) -> CancelHandle {
        self.cancel.clone()
    }
    /// 每次返回最多16KiB的连续字节；None表示FIN，超时不丢失后台读到的字节。
    pub fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>> {
        if self.cancel.is_cancelled() || self.owner.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if self.eof {
            return Ok(None);
        }
        let value = runtime::receive_two(
            &mut self.events,
            timeout,
            &self.owner.cancel,
            &self.cancel,
            false,
        )??;
        self.eof = value.is_none();
        Ok(value)
    }
    pub fn stop(&self) {
        self.half_cancel.cancel();
    }
}
impl Drop for MediaRecvStream {
    fn drop(&mut self) {
        self.half_cancel.cancel();
    }
}
pub(super) struct Worker {
    cancel: CancelHandle,
    read_cancel: CancelHandle,
    write_cancel: CancelHandle,
    commands: mpsc::Receiver<Write>,
    events: mpsc::Sender<Result<Option<Vec<u8>>>>,
}
pub(super) fn channels(cancel: CancelHandle) -> (StreamParts, Worker) {
    let (commands, rx) = mpsc::channel(4);
    let (tx, events) = mpsc::channel(4);
    let read_cancel = CancelHandle::new();
    let write_cancel = CancelHandle::new();
    let worker = Worker {
        cancel: cancel.clone(),
        read_cancel: read_cancel.clone(),
        write_cancel: write_cancel.clone(),
        commands: rx,
        events: tx,
    };
    (
        StreamParts {
            commands,
            events,
            cancel,
            read_cancel,
            write_cancel,
        },
        worker,
    )
}
pub(super) async fn serve(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    worker: Worker,
    _permit: OwnedSemaphorePermit,
) {
    tokio::join!(
        read_loop(recv, worker.events, &worker.read_cancel, &worker.cancel),
        write_loop(send, worker.commands, &worker.write_cancel, &worker.cancel)
    );
}
async fn read_loop(
    mut recv: quinn::RecvStream,
    events: mpsc::Sender<Result<Option<Vec<u8>>>>,
    cancel: &CancelHandle,
    stream_cancel: &CancelHandle,
) {
    let operation = async {
        loop {
            let mut bytes = vec![0; MEDIA_CHUNK_SIZE];
            let event = match recv.read(&mut bytes).await {
                Ok(Some(n)) => {
                    bytes.truncate(n);
                    Ok(Some(bytes))
                }
                Ok(None) => Ok(None),
                Err(_) => Err(Error::Closed),
            };
            let terminal = !matches!(&event, Ok(Some(_)));
            if events.send(event).await.is_err() || terminal {
                break;
            }
        }
    };
    tokio::select! { biased; _ = cancel.cancelled() => {}, _ = stream_cancel.cancelled() => {}, _ = operation => {} }
    let _ = recv.stop(0u32.into());
}
async fn write_loop(
    mut send: quinn::SendStream,
    mut commands: mpsc::Receiver<Write>,
    cancel: &CancelHandle,
    stream_cancel: &CancelHandle,
) {
    let operation = async {
        while let Some(command) = commands.recv().await {
            let (result, reply, finished) = match command {
                Write::Bytes(bytes, reply) => {
                    let result = tokio::time::timeout(WRITE_BUDGET, send.write_all(&bytes))
                        .await
                        .map_err(|_| Error::Timeout)
                        .and_then(|r| r.map_err(|_| Error::Closed));
                    (result, reply, false)
                }
                Write::Finish(reply) => (send.finish().map_err(|_| Error::Closed), reply, true),
            };
            let ok = result.is_ok();
            let _ = reply.try_send(result);
            if finished && ok {
                return true;
            }
            if !ok {
                return false;
            }
        }
        false
    };
    let finished = tokio::select! { biased; _ = cancel.cancelled() => false, _ = stream_cancel.cancelled() => false, finished = operation => finished };
    if !finished {
        let _ = send.reset(0u32.into());
    }
}

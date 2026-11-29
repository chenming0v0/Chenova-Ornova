// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    framing,
    runtime::{self, RuntimeOwner},
    CancelHandle,
};
use crate::{
    identity::{device_id, hex},
    Error, Result, MAX_MESSAGE,
};
use std::{net::SocketAddr, time::Duration};
use tokio::sync::mpsc;

pub(crate) struct Established {
    pub connection: quinn::Connection,
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
    pub peer: [u8; 32],
    pub session: [u8; 16],
}
pub(crate) struct Command {
    payload: Vec<u8>,
    reply: mpsc::Sender<Result<()>>,
}
pub(crate) struct SessionParts {
    commands: mpsc::Sender<Command>,
    events: mpsc::Receiver<Result<Vec<u8>>>,
    local: SocketAddr,
    peer: [u8; 32],
    session: [u8; 16],
}
pub struct DirectSession {
    parts: SessionParts,
    owner: RuntimeOwner,
    cancel: CancelHandle,
}
impl DirectSession {
    pub(crate) fn new(parts: SessionParts, owner: RuntimeOwner, cancel: CancelHandle) -> Self {
        Self {
            parts,
            owner,
            cancel,
        }
    }
    pub fn cancel_handle(&self) -> CancelHandle {
        self.cancel.clone()
    }
    pub fn peer_public_key(&self) -> [u8; 32] {
        self.parts.peer
    }
    pub fn peer_device_id(&self) -> String {
        hex(&device_id(&self.parts.peer))
    }
    pub fn session_id(&self) -> String {
        hex(&self.parts.session)
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        if self.cancel.is_cancelled() {
            return Err(Error::Closed);
        }
        Ok(self.parts.local)
    }
    pub fn send(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_MESSAGE {
            return Err(Error::DatagramTooLarge);
        }
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let (reply, mut result) = mpsc::channel(1);
        self.parts
            .commands
            .try_send(Command {
                payload: payload.to_vec(),
                reply,
            })
            .map_err(|_| Error::Unavailable)?;
        let outcome = runtime::receive(
            &mut result,
            framing::WRITE_BUDGET + Duration::from_millis(100),
            &self.cancel,
        );
        if outcome.is_err() {
            self.cancel.cancel();
        }
        outcome?
    }
    pub fn recv(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        runtime::receive(&mut self.parts.events, timeout, &self.cancel)?
    }
    pub fn close(&mut self) -> Result<()> {
        self.owner.stop();
        Ok(())
    }
}
pub(crate) fn channels(
    established: &Established,
    endpoint: &quinn::Endpoint,
) -> (
    SessionParts,
    mpsc::Receiver<Command>,
    mpsc::Sender<Result<Vec<u8>>>,
) {
    let (commands, receiver) = mpsc::channel(8);
    let (events, incoming) = mpsc::channel(64);
    (
        SessionParts {
            commands,
            events: incoming,
            local: endpoint.local_addr().expect("活跃 Endpoint 有本地地址"),
            peer: established.peer,
            session: established.session,
        },
        receiver,
        events,
    )
}
pub(crate) async fn serve(
    mut established: Established,
    mut commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<Result<Vec<u8>>>,
) {
    // 两个长生命周期 future 保持半帧进度；外部轮询只读取已经完成的事件。
    let reader = async {
        loop {
            let bytes = match framing::read_payload(&mut established.recv).await {
                Ok(bytes) => bytes,
                Err(error) => break Err(error),
            };
            if events.send(Ok(bytes)).await.is_err() {
                break Err(Error::Closed);
            }
        }
    };
    let writer = async {
        while let Some(command) = commands.recv().await {
            let result = framing::write_payload(&mut established.send, &command.payload).await;
            let failed = result.is_err();
            let _ = command.reply.send(result).await;
            if failed {
                return Err(Error::Closed);
            }
        }
        Ok(())
    };
    let result = tokio::select! {
        result = reader => result,
        result = writer => result,
        _ = established.connection.closed() => Err(Error::Closed),
        _ = tokio::time::sleep(Duration::from_secs(3600)) => Err(Error::SessionExpired),
    };
    established.connection.close(0u32.into(), b"closed");
    if let Err(error) = result {
        let _ = events.try_send(Err(error));
    }
}

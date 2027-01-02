// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    media_stream::StreamParts, runtime, session::SessionOwner, CancelHandle, MediaControlProfile,
};
use crate::{Error, Result};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::mpsc;

pub use super::media_stream::{MediaRecvStream, MediaSendStream, MediaStream};
pub const MEDIA_MAX_STREAMS: usize = 16;
pub const MEDIA_CHUNK_SIZE: usize = 16 * 1024;
/// 整包资源上限；可发送长度始终取Quinn当前路径上限，不表示路径已探测成功。
pub const MEDIA_DATAGRAM_CAP: usize = 1452;
/// 与后端 media_session_max_seconds=28800 对齐。
pub(crate) const MEDIA_SESSION_MAX_LIFETIME: Duration = Duration::from_secs(8 * 3600);
pub(super) const COMMAND_BUDGET: Duration = Duration::from_secs(1);

pub(super) enum Command {
    Open {
        reply: mpsc::Sender<Result<StreamParts>>,
        cancel: CancelHandle,
    },
    Datagram(Vec<u8>, mpsc::Sender<Result<()>>),
    MaxDatagram(mpsc::Sender<Result<usize>>),
}
pub(super) struct Parts {
    pub commands: mpsc::Sender<Command>,
    pub accept: mpsc::Receiver<StreamParts>,
    pub datagrams: mpsc::Receiver<Vec<u8>>,
    pub dropped: Arc<AtomicU64>,
}
struct Shared {
    commands: mpsc::Sender<Command>,
    accept: Mutex<Option<mpsc::Receiver<StreamParts>>>,
    datagrams: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    dropped: Arc<AtomicU64>,
    owner: Arc<SessionOwner>,
    media_control_profile: MediaControlProfile,
}
/// 克隆共享同一个已授权会话与持续驱动的运行期；最后一个句柄释放时关停。
#[derive(Clone)]
pub struct MediaSession(Arc<Shared>);
/// 独占入站双向流队列，不可克隆。
pub struct MediaAcceptor {
    receiver: mpsc::Receiver<StreamParts>,
    owner: Arc<SessionOwner>,
}
/// 独占 DATAGRAM 队列，由产品层按通道分发，不可克隆。
pub struct MediaDatagrams {
    receiver: mpsc::Receiver<Vec<u8>>,
    owner: Arc<SessionOwner>,
}
impl MediaSession {
    pub(super) fn new(
        parts: Parts,
        owner: Arc<SessionOwner>,
        media_control_profile: MediaControlProfile,
    ) -> Self {
        Self(Arc::new(Shared {
            commands: parts.commands,
            accept: Mutex::new(Some(parts.accept)),
            datagrams: Mutex::new(Some(parts.datagrams)),
            dropped: parts.dropped,
            owner,
            media_control_profile,
        }))
    }
    /// 保留原正式 TLS 的协商结果，克隆或转移媒体句柄不会重新协商。
    pub fn media_control_profile(&self) -> MediaControlProfile {
        self.0.media_control_profile
    }
    pub fn cancel_handle(&self) -> CancelHandle {
        self.0.owner.cancel.clone()
    }
    pub fn is_closed(&self) -> bool {
        self.0.owner.cancel.is_cancelled() || self.0.commands.is_closed()
    }
    pub fn close(&self) -> Result<()> {
        self.0.owner.stop()
    }
    pub fn dropped_datagrams(&self) -> u64 {
        self.0.dropped.load(Ordering::Relaxed)
    }
    pub fn take_acceptor(&self) -> Result<MediaAcceptor> {
        let receiver = self
            .0
            .accept
            .lock()
            .map_err(|_| Error::Unavailable)?
            .take()
            .ok_or(Error::InvalidState)?;
        Ok(MediaAcceptor {
            receiver,
            owner: self.0.owner.clone(),
        })
    }
    pub fn take_datagrams(&self) -> Result<MediaDatagrams> {
        let receiver = self
            .0
            .datagrams
            .lock()
            .map_err(|_| Error::Unavailable)?
            .take()
            .ok_or(Error::InvalidState)?;
        Ok(MediaDatagrams {
            receiver,
            owner: self.0.owner.clone(),
        })
    }
    pub fn open_bi(&self, timeout: Duration) -> Result<MediaStream> {
        let cancel = CancelHandle::new();
        let (reply, mut rx) = mpsc::channel(1);
        self.command(Command::Open {
            reply,
            cancel: cancel.clone(),
        })?;
        match runtime::receive(&mut rx, timeout, &self.0.owner.cancel) {
            Ok(Ok(parts)) => Ok(MediaStream::new(parts, self.0.owner.clone())),
            Ok(Err(error)) | Err(error) => {
                cancel.cancel();
                Err(error)
            }
        }
    }
    pub fn max_datagram_size(&self) -> Result<usize> {
        let (reply, mut rx) = mpsc::channel(1);
        self.command(Command::MaxDatagram(reply))?;
        runtime::receive(&mut rx, COMMAND_BUDGET, &self.0.owner.cancel)?
    }
    /// 保留整包边界；成功表示进入 Quinn 发送队列，拥塞时允许按标准栈策略丢包。
    pub fn send_datagram(&self, payload: &[u8]) -> Result<()> {
        if payload.len() > MEDIA_DATAGRAM_CAP {
            return Err(Error::DatagramTooLarge);
        }
        let (reply, mut rx) = mpsc::channel(1);
        self.command(Command::Datagram(payload.to_vec(), reply))?;
        runtime::receive(&mut rx, COMMAND_BUDGET, &self.0.owner.cancel)?
    }
    fn command(&self, command: Command) -> Result<()> {
        if self.is_closed() {
            return Err(Error::Cancelled);
        }
        self.0
            .commands
            .try_send(command)
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => Error::Unavailable,
                mpsc::error::TrySendError::Closed(_) => Error::Closed,
            })
    }
}
impl MediaAcceptor {
    pub fn accept_bi(&mut self, timeout: Duration) -> Result<MediaStream> {
        let parts = runtime::receive(&mut self.receiver, timeout, &self.owner.cancel)?;
        Ok(MediaStream::new(parts, self.owner.clone()))
    }
}
impl MediaDatagrams {
    pub fn read_datagram(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        runtime::receive(&mut self.receiver, timeout, &self.owner.cancel)
    }
}

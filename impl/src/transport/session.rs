// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    framing, media, media_driver,
    runtime::{self, RuntimeOwner},
    CancelHandle, Grant, MediaControlProfile,
};
use crate::{
    identity::{device_id, hex},
    Error, Result, MAX_MESSAGE,
};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::mpsc;

pub(crate) struct Established {
    pub connection: quinn::Connection,
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
    pub peer: [u8; 32],
    pub session: [u8; 16],
    pub grant: Grant,
    pub media_control_profile: MediaControlProfile,
}
pub(crate) struct Command {
    payload: Vec<u8>,
    reply: mpsc::Sender<Result<()>>,
}
pub(crate) struct SessionParts {
    connection: quinn::Connection,
    relayed: bool,
    commands: mpsc::Sender<Command>,
    events: mpsc::Receiver<Vec<u8>>,
    terminal: mpsc::Receiver<Error>,
    pending_terminal: Option<Error>,
    local: SocketAddr,
    peer: [u8; 32],
    session: [u8; 16],
    grant: Grant,
    media_control_profile: MediaControlProfile,
    media: Option<media::Parts>,
}
pub struct DirectSession {
    parts: SessionParts,
    owner: Arc<SessionOwner>,
    media: Option<media::MediaSession>,
    cancel: CancelHandle,
}
pub(super) struct SessionOwner {
    runtime: Mutex<RuntimeOwner>,
    pub cancel: CancelHandle,
}
impl SessionOwner {
    pub fn stop(&self) -> Result<()> {
        self.cancel.cancel();
        self.runtime.lock().map_err(|_| Error::Unavailable)?.stop();
        Ok(())
    }
}
impl DirectSession {
    pub(crate) fn new(mut parts: SessionParts, owner: RuntimeOwner, cancel: CancelHandle) -> Self {
        let owner = Arc::new(SessionOwner {
            runtime: Mutex::new(owner),
            cancel: cancel.clone(),
        });
        let profile = parts.media_control_profile;
        let media = parts
            .media
            .take()
            .map(|parts| media::MediaSession::new(parts, owner.clone(), profile));
        Self {
            parts,
            owner,
            media,
            cancel,
        }
    }
    pub fn is_relay(&self) -> bool {
        self.parts.relayed
    }
    pub fn rtt(&self) -> Duration {
        self.parts.connection.rtt()
    }
    pub(super) fn mark_relay(&mut self) {
        self.parts.relayed = true;
    }
    pub fn grant(&self) -> Grant {
        self.parts.grant
    }
    /// 返回正式 TLS 实际选中的媒体控制协议；诊断会话始终为 Legacy。
    pub fn media_control_profile(&self) -> MediaControlProfile {
        self.parts.media_control_profile
    }
    pub fn media(&self) -> Result<media::MediaSession> {
        self.media.clone().ok_or(Error::AuthorizationDenied)
    }
    pub fn into_media(self) -> Result<media::MediaSession> {
        self.media()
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
        let outcome = runtime::receive_ready(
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
        runtime::receive_session_event(
            &mut self.parts.events,
            &mut self.parts.terminal,
            &mut self.parts.pending_terminal,
            timeout,
            &self.cancel,
        )
    }
    pub fn close(&mut self) -> Result<()> {
        self.owner.stop()
    }
}
type SessionChannels = (
    SessionParts,
    mpsc::Receiver<Command>,
    mpsc::Sender<Vec<u8>>,
    mpsc::Sender<Error>,
    Option<media_driver::Driver>,
);

pub(crate) fn channels(established: &Established, endpoint: &quinn::Endpoint) -> SessionChannels {
    let (commands, receiver) = mpsc::channel(8);
    let (events, incoming) = mpsc::channel(64);
    let (terminal, terminal_incoming) = mpsc::channel(1);
    let (media, driver) = if established.grant == Grant::MediaSession {
        let (parts, driver) = media_driver::channels();
        (Some(parts), Some(driver))
    } else {
        (None, None)
    };
    (
        SessionParts {
            connection: established.connection.clone(),
            relayed: false,
            commands,
            events: incoming,
            terminal: terminal_incoming,
            pending_terminal: None,
            local: endpoint.local_addr().expect("活跃 Endpoint 有本地地址"),
            peer: established.peer,
            session: established.session,
            grant: established.grant,
            media_control_profile: established.media_control_profile,
            media,
        },
        receiver,
        events,
        terminal,
        driver,
    )
}
pub(crate) async fn serve_diagnostic(
    mut established: Established,
    mut commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<Vec<u8>>,
    terminal: mpsc::Sender<Error>,
) {
    // 两个长生命周期 future 保持半帧进度；外部轮询只读取已经完成的事件。
    let reader = async {
        loop {
            let bytes = match framing::read_payload(&mut established.recv).await {
                Ok(bytes) => bytes,
                Err(error) => break Err(error),
            };
            if events.send(bytes).await.is_err() {
                if established.grant == Grant::MediaSession {
                    std::future::pending::<()>().await;
                }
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
        if established.grant == Grant::MediaSession {
            std::future::pending::<()>().await;
        }
        Ok(())
    };
    let max_lifetime = if established.grant == Grant::MediaSession {
        media::MEDIA_SESSION_MAX_LIFETIME
    } else {
        Duration::from_secs(3600)
    };
    let result = tokio::select! {
        result = reader => result,
        result = writer => result,
        _ = established.connection.closed() => Err(Error::Closed),
        _ = tokio::time::sleep(max_lifetime) => Err(Error::SessionExpired),
    };
    if established.grant == Grant::DiagnosticEcho {
        established.connection.close(0u32.into(), b"closed");
    }
    if let Err(error) = result {
        // 每个会话只发布一次终态，独立容量不受 payload FIFO 背压影响。
        let _ = terminal.send(error).await;
    }
}

pub(crate) async fn serve(
    established: Established,
    commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<Vec<u8>>,
    terminal: mpsc::Sender<Error>,
    driver: Option<media_driver::Driver>,
) {
    if let Some(driver) = driver {
        // 授权stream保留诊断兼容能力；媒体句柄转移后丢弃诊断消费者不会终止媒体。
        let connection = established.connection.clone();
        let diagnostic = serve_diagnostic(established, commands, events, terminal);
        tokio::pin!(diagnostic);
        let media = media_driver::serve(connection.clone(), driver);
        tokio::pin!(media);
        tokio::select! {
            _ = &mut media => {},
            _ = &mut diagnostic => { media.await; },
        }
        connection.close(0u32.into(), b"closed");
    } else {
        serve_diagnostic(established, commands, events, terminal).await;
    }
}

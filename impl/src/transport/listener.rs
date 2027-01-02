// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    admission::{Admission, Authorize, Authorized, EnrollRequest, State},
    framing,
    runtime::{self, RuntimeOwner},
    session::{Established, SessionParts},
    tls, CancelHandle, DirectSession, Grant, MediaControlProfile, PeerTrust,
};
use crate::{invite::unix_time, stun, Error, Identity, Invitation, Result};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinSet};

pub struct DirectListener {
    identity: Identity,
    socket: Option<UdpSocket>,
    invite: Invitation,
    expected: Option<[u8; 32]>,
    trusted: Option<PeerTrust>,
    local: SocketAddr,
    cancel: CancelHandle,
    owner: Option<RuntimeOwner>,
    ready: Option<mpsc::Receiver<Result<SessionParts>>>,
    transferred: bool,
    candidates: Vec<SocketAddr>,
    profile: MediaControlProfile,
}
impl DirectListener {
    pub fn bind(
        identity: Identity,
        bind_addr: SocketAddr,
        advertise_ip: Option<IpAddr>,
    ) -> Result<Self> {
        Self::bind_pinned(identity, bind_addr, advertise_ip, None)
    }
    pub fn bind_pinned(
        identity: Identity,
        bind_addr: SocketAddr,
        advertise_ip: Option<IpAddr>,
        expected_peer: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::bind_with_grant(
            identity,
            bind_addr,
            advertise_ip,
            expected_peer,
            Grant::DiagnosticEcho,
        )
    }
    pub fn bind_with_grant(
        identity: Identity,
        bind_addr: SocketAddr,
        advertise_ip: Option<IpAddr>,
        expected_peer: Option<[u8; 32]>,
        grant: Grant,
    ) -> Result<Self> {
        Self::bind_with_grant_profile(
            identity,
            bind_addr,
            advertise_ip,
            expected_peer,
            grant,
            MediaControlProfile::Legacy,
        )
    }
    /// 登记协议保持不变，profile 仅用于登记后的正式媒体 TLS。
    pub fn bind_with_grant_profile(
        identity: Identity,
        bind_addr: SocketAddr,
        advertise_ip: Option<IpAddr>,
        expected_peer: Option<[u8; 32]>,
        grant: Grant,
        profile: MediaControlProfile,
    ) -> Result<Self> {
        let socket = UdpSocket::bind(bind_addr)?;
        let local = socket.local_addr()?;
        let ip = match advertise_ip {
            Some(ip) => ip,
            None if local.ip().is_unspecified() => default_route_ip(local)?,
            None => local.ip(),
        };
        if ip.is_ipv4() != local.is_ipv4() {
            return Err(Error::InvalidInput);
        }
        let invite = Invitation::create_with_grant(
            &identity,
            SocketAddr::new(ip, local.port()),
            600,
            grant,
        )?;
        Self::create(identity, socket, invite, expected_peer, None, profile)
    }
    pub fn bind_trusted(
        identity: Identity,
        bind_addr: SocketAddr,
        advertise_ip: Option<IpAddr>,
        peer: PeerTrust,
    ) -> Result<Self> {
        Self::bind_trusted_with_grant(
            identity,
            bind_addr,
            advertise_ip,
            peer,
            Grant::DiagnosticEcho,
        )
    }
    pub fn bind_trusted_with_grant(
        identity: Identity,
        bind_addr: SocketAddr,
        advertise_ip: Option<IpAddr>,
        peer: PeerTrust,
        grant: Grant,
    ) -> Result<Self> {
        let mut listener = Self::bind_with_grant(
            identity,
            bind_addr,
            advertise_ip,
            Some(peer.public_key),
            grant,
        )?;
        listener.invite.auth_mode = "mtls".into();
        listener.trusted = Some(peer);
        Ok(listener)
    }
    pub fn from_socket(
        identity: Identity,
        socket: UdpSocket,
        invite: Invitation,
        expected_peer: Option<[u8; 32]>,
    ) -> Result<Self> {
        if invite.auth_mode() != "enroll_then_mtls" {
            return Err(Error::InvalidState);
        }
        Self::create(
            identity,
            socket,
            invite,
            expected_peer,
            None,
            MediaControlProfile::Legacy,
        )
    }
    pub fn from_socket_trusted(
        identity: Identity,
        socket: UdpSocket,
        invite: Invitation,
        peer: PeerTrust,
    ) -> Result<Self> {
        Self::from_socket_trusted_profile(
            identity,
            socket,
            invite,
            peer,
            MediaControlProfile::Legacy,
        )
    }
    /// 复用协调或携票探测的 socket，支持显式媒体 ALPN 协商。
    pub fn from_socket_trusted_profile(
        identity: Identity,
        socket: UdpSocket,
        invite: Invitation,
        peer: PeerTrust,
        profile: MediaControlProfile,
    ) -> Result<Self> {
        if invite.auth_mode() != "mtls" {
            return Err(Error::InvalidState);
        }
        Self::create(
            identity,
            socket,
            invite,
            Some(peer.public_key),
            Some(peer),
            profile,
        )
    }
    fn create(
        identity: Identity,
        socket: UdpSocket,
        invite: Invitation,
        expected: Option<[u8; 32]>,
        trusted: Option<PeerTrust>,
        profile: MediaControlProfile,
    ) -> Result<Self> {
        invite.validate()?;
        if invite.candidates().iter().any(|c| c.kind == "relay") {
            return Err(Error::InvalidInput);
        }
        if identity.public_key() != invite.public_key()
            || identity.transport_identity()?.root_certificate_sha256
                != invite.transport_identity().root_certificate_sha256
        {
            return Err(Error::IdentityChanged);
        }
        let local = socket.local_addr()?;
        Ok(Self {
            identity,
            socket: Some(socket),
            invite,
            expected,
            trusted,
            local,
            cancel: CancelHandle::new(),
            owner: None,
            ready: None,
            transferred: false,
            candidates: Vec::new(),
            profile,
        })
    }
    pub fn set_punch_candidates(&mut self, candidates: Vec<SocketAddr>) -> Result<()> {
        if self.owner.is_some() || self.transferred {
            return Err(Error::InvalidState);
        }
        if candidates.is_empty()
            || candidates.len() > 4
            || candidates
                .iter()
                .any(|a| !crate::invite::valid_address(*a) || a.is_ipv4() != self.local.is_ipv4())
        {
            return Err(Error::InvalidInput);
        }
        self.candidates = candidates;
        Ok(())
    }
    pub fn cancel_handle(&self) -> CancelHandle {
        self.cancel.clone()
    }
    pub fn invite(&self) -> Result<String> {
        if self.transferred {
            return Err(Error::InvitationUsed);
        }
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        self.invite.to_uri()
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        if self.transferred || self.cancel.is_cancelled() {
            return Err(Error::Closed);
        }
        Ok(self.local)
    }
    pub fn discover(&mut self, server: SocketAddr, timeout: Duration) -> Result<SocketAddr> {
        if self.owner.is_some() || self.transferred {
            return Err(Error::InvalidState);
        }
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let mapped = stun::discover_cancellable(
            self.socket.as_ref().ok_or(Error::Closed)?,
            server,
            timeout,
            &self.cancel,
        )?;
        self.invite.add_reflexive(mapped)?;
        Ok(mapped)
    }
    pub fn close(&mut self) {
        if !self.transferred {
            self.cancel.cancel();
        }
        self.socket.take();
        self.owner.take();
    }
    pub fn accept(&mut self, timeout: Duration) -> Result<DirectSession> {
        if self.transferred {
            return Err(Error::InvitationUsed);
        }
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if self.owner.is_none() {
            self.invite.validate()?;
            let profile = self.profile;
            let config = tls::server_with_grant_profile(
                &self.identity,
                self.trusted.as_ref(),
                self.invite.grant(),
                profile,
            )?;
            let identity = self.identity.clone();
            let admission = Admission {
                invite: self.invite.clone(),
                expected: self.expected,
                trusted: self.trusted.clone(),
                state: State::Available,
            };
            let socket = self.socket.take().ok_or(Error::Closed)?;
            let sender = if self.candidates.is_empty() {
                None
            } else {
                Some(socket.try_clone()?)
            };
            let candidates = self.candidates.clone();
            let (owner, ready) = RuntimeOwner::spawn(
                socket,
                Some(config),
                self.cancel.clone(),
                move |endpoint| async move {
                    let operation = listen(endpoint, identity, admission, profile);
                    tokio::pin!(operation);
                    tokio::select! {
                        result = &mut operation => result,
                        _ = crate::candidates::indications(sender, candidates) => operation.await,
                    }
                },
            )?;
            self.owner = Some(owner);
            self.ready = Some(ready);
        }
        let parts = runtime::receive_ready(
            self.ready.as_mut().ok_or(Error::Closed)?,
            timeout,
            &self.cancel,
        )??;
        self.transferred = true;
        Ok(DirectSession::new(
            parts,
            self.owner.take().ok_or(Error::Closed)?,
            self.cancel.clone(),
        ))
    }
}
impl Drop for DirectListener {
    fn drop(&mut self) {
        self.close();
    }
}

pub(super) async fn listen(
    endpoint: quinn::Endpoint,
    identity: Identity,
    admission: Admission,
    profile: MediaControlProfile,
) -> Result<Established> {
    let remaining = Duration::from_secs(admission.invite.expires_at().saturating_sub(unix_time()?));
    let admission = Arc::new(Mutex::new(admission));
    let mut tasks = JoinSet::new();
    let mut formal = 0usize;
    let mut enrollment_failed = false;
    let expires = tokio::time::sleep(remaining);
    tokio::pin!(expires);
    loop {
        tokio::select! {
            biased;
            _ = &mut expires => return Err(Error::InvitationExpired),
            // 先接收已到达的正式连接，避免登记关闭事件抢在它前面终结监听。
            incoming = endpoint.accept() => {
                let incoming = incoming.ok_or(Error::Closed)?;
                if tasks.len() >= 4 { incoming.refuse(); continue; }
                let peer = {
                    let state = admission.lock().map_err(|_| Error::Unavailable)?;
                    if matches!(state.state, State::Consumed) { incoming.refuse(); continue; }
                    state.peer().ok()
                };
                let is_formal = peer.is_some();
                formal += usize::from(is_formal);
                let identity = identity.clone();
                let state = admission.clone();
                let endpoint = endpoint.clone();
                tasks.spawn(async move {
                    let mut ownership = Ownership::Probe;
                    let result = tokio::time::timeout(Duration::from_secs(20), incoming_session(incoming, endpoint, identity, state, peer, &mut ownership, profile)).await.unwrap_or(Err(Error::HandshakeTimeout));
                    (is_formal, ownership, result)
                });
            }
            result = tasks.join_next(), if !tasks.is_empty() => {
                let (is_formal, ownership, result) = result.ok_or(Error::Unavailable)?.map_err(|_| Error::Unavailable)?;
                formal -= usize::from(is_formal);
                match result {
                    Ok(established) => {
                        endpoint.set_server_config(None);
                        tasks.abort_all();
                        return Ok(established);
                    }
                    Err(error) if matches!(ownership, Ownership::Consumed) => return Err(match error {
                        // 外部短轮询Timeout不应掩盖已消费授权的终止失败。
                        Error::Timeout => Error::HandshakeTimeout,
                        other => other,
                    }),
                    Err(_) if matches!(ownership, Ownership::Reserved) => enrollment_failed = true,
                    Err(_) => {},
                }
                if enrollment_failed && formal == 0 {
                    // 预留不回滚；只有原登记任务已结束且所有正式完成路径均结束才报错。
                    return Err(Error::InvitationUsed);
                }
            }
        }
    }
}
enum Ownership {
    Probe,
    Reserved,
    Consumed,
}
async fn incoming_session(
    incoming: quinn::Incoming,
    endpoint: quinn::Endpoint,
    identity: Identity,
    state: Arc<Mutex<Admission>>,
    peer: Option<PeerTrust>,
    ownership: &mut Ownership,
    profile: MediaControlProfile,
) -> Result<Established> {
    // 每条 incoming 固定自己的验证配置，登记连接不会因全局切换而升级。
    let grant = state.lock().map_err(|_| Error::Unavailable)?.invite.grant();
    let config = Arc::new(tls::server_with_grant_profile(
        &identity,
        peer.as_ref(),
        grant,
        profile,
    )?);
    let connection = incoming
        .accept_with(config)
        .map_err(|_| Error::Authentication)?
        .await
        .map_err(|_| Error::Authentication)?;
    let result: Result<Established> = async {
        if let Some(peer) = peer {
            tls::check_client_name(&connection, &peer)?;
            let media_control_profile = MediaControlProfile::negotiated(&connection, grant)?;
            let (mut send, mut recv) = connection.accept_bi().await.map_err(|_| Error::Closed)?;
            let request: Authorize = framing::read_json(&mut recv).await?;
            let session = state
                .lock()
                .map_err(|_| Error::Unavailable)?
                .consume(&request, &peer)?;
            *ownership = Ownership::Consumed;
            let reply = Authorized {
                session_id: request.session_id.clone(),
                peer_device_id: identity.device_id(),
                granted_features: grant.features(),
            };
            framing::write_json(&mut send, &reply).await?;
            Ok(Established {
                connection: connection.clone(),
                send,
                recv,
                peer: peer.public_key,
                session,
                grant,
                media_control_profile,
            })
        } else {
            let (mut send, mut recv) = connection.accept_bi().await.map_err(|_| Error::Closed)?;
            loop {
                let request: EnrollRequest = framing::read_json(&mut recv).await?;
                let (peer, reply) = state
                    .lock()
                    .map_err(|_| Error::Unavailable)?
                    .reserve(request, connection.stable_id())?;
                *ownership = Ownership::Reserved;
                endpoint.set_server_config(Some(tls::server_with_grant_profile(
                    &identity,
                    Some(&peer),
                    grant,
                    profile,
                )?));
                framing::write_json(&mut send, &reply).await?;
            }
        }
    }
    .await;
    if let Err(error) = &result {
        connection.close(1u32.into(), error.code().as_bytes());
    }
    result
}
fn default_route_ip(bound: SocketAddr) -> Result<IpAddr> {
    let route = UdpSocket::bind(SocketAddr::new(bound.ip(), 0))?;
    let destination: SocketAddr = if bound.is_ipv4() {
        "192.0.2.1:9"
    } else {
        "[2001:db8::1]:9"
    }
    .parse()
    .map_err(|_| Error::InvalidInput)?;
    route.connect(destination)?;
    let ip = route.local_addr()?.ip();
    if ip.is_unspecified() {
        return Err(Error::Unavailable);
    }
    Ok(ip)
}

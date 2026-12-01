// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    admission::{Authorize, Authorized, EnrollAccepted, EnrollRequest},
    framing,
    runtime::{self, RuntimeOwner},
    session::Established,
    tls, CancelHandle, DirectSession, Grant, MediaControlProfile,
};
use crate::{
    identity::{device_id, hex, random_id},
    Error, Identity, Invitation, Result,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::Duration,
};
use tokio::task::JoinSet;

impl DirectSession {
    pub fn connect(identity: Identity, invite: &str, timeout: Duration) -> Result<Self> {
        Self::connect_pinned(identity, invite, timeout, None)
    }
    pub fn connect_pinned(
        identity: Identity,
        invite: &str,
        timeout: Duration,
        expected_peer: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::connect_cancellable(
            identity,
            invite,
            timeout,
            expected_peer,
            CancelHandle::new(),
        )
    }
    pub fn connect_cancellable(
        identity: Identity,
        invite: &str,
        timeout: Duration,
        expected_peer: Option<[u8; 32]>,
        cancel: CancelHandle,
    ) -> Result<Self> {
        Self::connect_with_grant_cancellable(
            identity,
            invite,
            timeout,
            expected_peer,
            cancel,
            Grant::DiagnosticEcho,
        )
    }
    pub fn connect_with_grant_cancellable(
        identity: Identity,
        invite: &str,
        timeout: Duration,
        expected_peer: Option<[u8; 32]>,
        cancel: CancelHandle,
        grant: Grant,
    ) -> Result<Self> {
        Self::connect_with_grant_profile_cancellable(
            identity,
            invite,
            timeout,
            expected_peer,
            cancel,
            grant,
            MediaControlProfile::Legacy,
        )
    }
    /// 显式选择媒体控制支持范围；实际结果由会话 getter 返回。
    pub fn connect_with_grant_profile_cancellable(
        identity: Identity,
        invite: &str,
        timeout: Duration,
        expected_peer: Option<[u8; 32]>,
        cancel: CancelHandle,
        grant: Grant,
        profile: MediaControlProfile,
    ) -> Result<Self> {
        let invite = Invitation::from_uri(invite)?;
        let address = invite
            .candidates()
            .first()
            .ok_or(Error::InvalidInput)?
            .address();
        let ip = if address.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let socket = UdpSocket::bind(SocketAddr::new(ip, 0))?;
        let candidates = invite
            .candidates()
            .iter()
            .map(|c| c.address())
            .filter(|a| a.is_ipv4() == address.is_ipv4())
            .take(4)
            .collect();
        connect(
            identity,
            invite,
            socket,
            candidates,
            random_id()?,
            timeout,
            expected_peer,
            cancel,
            false,
            grant,
            profile,
        )
    }
    // 候选地址不构成认证；标准 TLS 校验成功后才发送业务凭据。
    #[allow(clippy::too_many_arguments)]
    pub fn connect_socket(
        identity: Identity,
        invite: Invitation,
        socket: UdpSocket,
        peer: SocketAddr,
        session: [u8; 16],
        timeout: Duration,
        expected_peer: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::connect_socket_cancellable(
            identity,
            invite,
            socket,
            peer,
            session,
            timeout,
            expected_peer,
            CancelHandle::new(),
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn connect_socket_cancellable(
        identity: Identity,
        invite: Invitation,
        socket: UdpSocket,
        peer: SocketAddr,
        session: [u8; 16],
        timeout: Duration,
        expected_peer: Option<[u8; 32]>,
        cancel: CancelHandle,
    ) -> Result<Self> {
        connect(
            identity,
            invite,
            socket,
            vec![peer],
            session,
            timeout,
            expected_peer,
            cancel,
            true,
            Grant::DiagnosticEcho,
            MediaControlProfile::Legacy,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn connect_candidates_cancellable(
        identity: Identity,
        invite: Invitation,
        socket: UdpSocket,
        candidates: Vec<SocketAddr>,
        session: [u8; 16],
        timeout: Duration,
        expected_peer: Option<[u8; 32]>,
        cancel: CancelHandle,
    ) -> Result<Self> {
        Self::connect_candidates_with_grant_cancellable(
            identity,
            invite,
            socket,
            candidates,
            session,
            timeout,
            expected_peer,
            cancel,
            Grant::DiagnosticEcho,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn connect_candidates_with_grant_cancellable(
        identity: Identity,
        invite: Invitation,
        socket: UdpSocket,
        candidates: Vec<SocketAddr>,
        session: [u8; 16],
        timeout: Duration,
        expected_peer: Option<[u8; 32]>,
        cancel: CancelHandle,
        grant: Grant,
    ) -> Result<Self> {
        Self::connect_candidates_with_grant_profile_cancellable(
            identity,
            invite,
            socket,
            candidates,
            session,
            timeout,
            expected_peer,
            cancel,
            grant,
            MediaControlProfile::Legacy,
        )
    }
    /// 复用候选探测使用的 socket，profile 只影响正式 TLS 的 ALPN。
    #[allow(clippy::too_many_arguments)]
    pub fn connect_candidates_with_grant_profile_cancellable(
        identity: Identity,
        invite: Invitation,
        socket: UdpSocket,
        candidates: Vec<SocketAddr>,
        session: [u8; 16],
        timeout: Duration,
        expected_peer: Option<[u8; 32]>,
        cancel: CancelHandle,
        grant: Grant,
        profile: MediaControlProfile,
    ) -> Result<Self> {
        connect(
            identity,
            invite,
            socket,
            candidates,
            session,
            timeout,
            expected_peer,
            cancel,
            true,
            grant,
            profile,
        )
    }
}
#[allow(clippy::too_many_arguments)]
fn connect(
    identity: Identity,
    invite: Invitation,
    socket: UdpSocket,
    candidates: Vec<SocketAddr>,
    session: [u8; 16],
    timeout: Duration,
    expected: Option<[u8; 32]>,
    cancel: CancelHandle,
    coordinated: bool,
    grant: Grant,
    profile: MediaControlProfile,
) -> Result<DirectSession> {
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    invite.validate()?;
    if invite.grant() != grant {
        return Err(Error::AuthorizationDenied);
    }
    if invite.candidates().iter().any(|c| c.kind == "relay") {
        return Err(Error::InvalidInput);
    }
    if expected.is_some_and(|key| key != invite.public_key()) {
        return Err(Error::IdentityChanged);
    }
    let family = socket.local_addr()?.is_ipv4();
    if session == [0; 16]
        || candidates.is_empty()
        || candidates.len() > 4
        || candidates
            .iter()
            .any(|a| !crate::invite::valid_address(*a) || a.is_ipv4() != family)
    {
        return Err(Error::InvalidInput);
    }
    let sender = if coordinated {
        Some(socket.try_clone()?)
    } else {
        None
    };
    let budget = timeout.min(Duration::from_secs(20));
    let (owner, mut ready) =
        RuntimeOwner::spawn(socket, None, cancel.clone(), move |endpoint| async move {
            let indications = crate::candidates::indications(sender, candidates.clone());
            let operation = async {
                tokio::time::timeout(
                    budget,
                    establish(endpoint, identity, invite, candidates, session, profile),
                )
                .await
                .map_err(|_| {
                    if coordinated {
                        Error::PunchTimeout
                    } else {
                        Error::HandshakeTimeout
                    }
                })?
            };
            tokio::pin!(operation);
            tokio::select! {
                result = &mut operation => result,
                _ = indications => operation.await,
            }
        })?;
    let parts = runtime::receive_ready(&mut ready, budget + Duration::from_secs(1), &cancel)??;
    Ok(DirectSession::new(parts, owner, cancel))
}
async fn select_path(
    endpoint: &quinn::Endpoint,
    config: quinn::ClientConfig,
    candidates: &[SocketAddr],
    name: &str,
) -> Result<quinn::Connection> {
    let mut attempts = JoinSet::new();
    for address in candidates {
        let connecting = endpoint
            .connect_with(config.clone(), *address, name)
            .map_err(|_| Error::InvalidInput)?;
        attempts.spawn(connecting);
    }
    let mut failure = Error::HandshakeTimeout;
    while let Some(result) = attempts.join_next().await {
        match result {
            Ok(Ok(connection)) => {
                attempts.abort_all();
                // 回收已完成的其他连接；只有获胜且已验证的路径可以提交凭据。
                while let Some(other) = attempts.join_next().await {
                    if let Ok(Ok(other)) = other {
                        other.close(0u32.into(), b"alternate path");
                    }
                }
                return Ok(connection);
            }
            Ok(Err(_)) => failure = Error::Authentication,
            Err(_) => failure = Error::Unavailable,
        }
    }
    Err(failure)
}
pub(super) async fn establish(
    endpoint: quinn::Endpoint,
    identity: Identity,
    invite: Invitation,
    candidates: Vec<SocketAddr>,
    session: [u8; 16],
    profile: MediaControlProfile,
) -> Result<Established> {
    let trust = invite.peer_trust()?;
    let enrollment = invite.auth_mode() == "enroll_then_mtls";
    let first = select_path(
        &endpoint,
        tls::client_with_grant_profile(&identity, &trust, enrollment, invite.grant(), profile)?,
        &candidates,
        &trust.name,
    )
    .await?;
    let mut registration = None;
    let connection = if enrollment {
        let (mut send, mut recv) = first.open_bi().await.map_err(|_| Error::Closed)?;
        let request = EnrollRequest {
            context_id: URL_SAFE_NO_PAD.encode(invite.context),
            admission_secret: URL_SAFE_NO_PAD.encode(invite.secret.as_slice()),
            client_identity_key: URL_SAFE_NO_PAD.encode(identity.public_key()),
            client_root_der: identity.transport_identity()?.root_certificate_der,
            request_id: URL_SAFE_NO_PAD.encode(random_id()?),
            requested_features: invite.grant().features(),
        };
        framing::write_json(&mut send, &request).await?;
        let accepted: EnrollAccepted = framing::read_json(&mut recv)
            .await
            .map_err(|error| remote_error(&first, error))?;
        if accepted.context_id != request.context_id
            || accepted.request_id != request.request_id
            || accepted.next_alpn != crate::PROTOCOL
            || accepted.granted_features != invite.grant().features()
        {
            return Err(Error::AuthorizationDenied);
        }
        let connection = endpoint
            .connect_with(
                tls::client_with_grant_profile(&identity, &trust, false, invite.grant(), profile)?,
                first.remote_address(),
                &trust.name,
            )
            .map_err(|_| Error::InvalidInput)?
            .await
            .map_err(|_| Error::Authentication)?;
        registration = Some((first, send, recv));
        connection
    } else {
        first
    };
    let media_control_profile = MediaControlProfile::negotiated(&connection, invite.grant())?;
    let (mut send, mut recv) = connection.open_bi().await.map_err(|_| Error::Closed)?;
    let request = Authorize {
        context_id: URL_SAFE_NO_PAD.encode(invite.context),
        admission_secret: URL_SAFE_NO_PAD.encode(invite.secret.as_slice()),
        session_id: URL_SAFE_NO_PAD.encode(session),
        requested_features: invite.grant().features(),
    };
    framing::write_json(&mut send, &request).await?;
    let authorized: Authorized = framing::read_json(&mut recv)
        .await
        .map_err(|error| remote_error(&connection, error))?;
    if authorized.session_id != request.session_id
        || authorized.peer_device_id != hex(&device_id(&trust.public_key))
        || authorized.granted_features != invite.grant().features()
    {
        return Err(Error::AuthorizationDenied);
    }
    if let Some((connection, _, _)) = registration {
        connection.close(0u32.into(), b"enrolled");
    }
    Ok(Established {
        connection,
        send,
        recv,
        peer: trust.public_key,
        session,
        grant: invite.grant(),
        media_control_profile,
    })
}

fn remote_error(connection: &quinn::Connection, fallback: Error) -> Error {
    match connection.close_reason() {
        Some(quinn::ConnectionError::ApplicationClosed(close)) => match close.reason.as_ref() {
            b"invitation_used" => Error::InvitationUsed,
            b"invitation_expired" => Error::InvitationExpired,
            b"authorization_denied" => Error::AuthorizationDenied,
            b"identity_changed" => Error::IdentityChanged,
            _ => fallback,
        },
        _ => fallback,
    }
}

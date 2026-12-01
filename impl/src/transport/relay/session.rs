// SPDX-License-Identifier: AGPL-3.0-only
use super::TurnAllocation;
use crate::{
    transport::{
        admission::{Admission, State},
        connect, listener,
        runtime::{self, RuntimeOwner},
        tls,
    },
    DirectSession, Error, Grant, Identity, Invitation, MediaControlProfile, PeerTrust, Result,
};
use std::{net::SocketAddr, time::Duration};

impl TurnAllocation {
    /// 复用现有正式mTLS与Authorize，不允许诊断或未登记身份走媒体中继。
    pub fn connect(
        self,
        identity: Identity,
        invite: Invitation,
        peer: SocketAddr,
        session: [u8; 16],
        expected: [u8; 32],
        timeout: Duration,
    ) -> Result<DirectSession> {
        self.connect_with_profile(
            identity,
            invite,
            peer,
            session,
            expected,
            timeout,
            MediaControlProfile::Legacy,
        )
    }
    /// 在同一 TURN 分配上协商媒体控制协议，授权条件与旧入口一致。
    #[allow(clippy::too_many_arguments)]
    pub fn connect_with_profile(
        mut self,
        identity: Identity,
        invite: Invitation,
        peer: SocketAddr,
        session: [u8; 16],
        expected: [u8; 32],
        timeout: Duration,
        profile: MediaControlProfile,
    ) -> Result<DirectSession> {
        validate(&invite)?;
        if invite.public_key() != expected {
            return Err(Error::IdentityChanged);
        }
        if session == [0; 16]
            || !invite
                .candidates()
                .iter()
                .any(|c| c.kind == "relay" && c.address() == peer)
        {
            return Err(Error::InvalidInput);
        }
        let cancel = self.cancel_handle();
        self.prepare_peer(peer, timeout)?;
        let socket = self.into_socket()?;
        let budget = timeout.min(Duration::from_secs(20));
        let (owner, mut ready) = RuntimeOwner::spawn_abstract(
            socket,
            None,
            cancel.clone(),
            move |endpoint| async move {
                tokio::time::timeout(
                    budget,
                    connect::establish(endpoint, identity, invite, vec![peer], session, profile),
                )
                .await
                .map_err(|_| Error::HandshakeTimeout)?
            },
        )?;
        let parts = runtime::receive_ready(&mut ready, budget + Duration::from_secs(1), &cancel)??;
        let mut session = DirectSession::new(parts, owner, cancel);
        session.mark_relay();
        Ok(session)
    }
    pub fn accept(
        self,
        identity: Identity,
        invite: Invitation,
        peer: PeerTrust,
        peer_address: SocketAddr,
        timeout: Duration,
    ) -> Result<DirectSession> {
        self.accept_with_profile(
            identity,
            invite,
            peer,
            peer_address,
            timeout,
            MediaControlProfile::Legacy,
        )
    }
    pub fn accept_with_profile(
        mut self,
        identity: Identity,
        invite: Invitation,
        peer: PeerTrust,
        peer_address: SocketAddr,
        timeout: Duration,
        profile: MediaControlProfile,
    ) -> Result<DirectSession> {
        validate(&invite)?;
        if invite.public_key() != identity.public_key()
            || invite.transport_identity().root_certificate_sha256
                != identity.transport_identity()?.root_certificate_sha256
            || !invite
                .candidates()
                .iter()
                .any(|c| c.kind == "relay" && c.address() == self.local_addr())
        {
            return Err(Error::IdentityChanged);
        }
        let cancel = self.cancel_handle();
        self.prepare_peer(peer_address, timeout)?;
        let config =
            tls::server_with_grant_profile(&identity, Some(&peer), Grant::MediaSession, profile)?;
        let admission = Admission {
            invite,
            expected: Some(peer.public_key),
            trusted: Some(peer),
            state: State::Available,
        };
        let socket = self.into_socket()?;
        let budget = timeout.min(Duration::from_secs(20));
        let (owner, mut ready) = RuntimeOwner::spawn_abstract(
            socket,
            Some(config),
            cancel.clone(),
            move |endpoint| async move {
                tokio::time::timeout(
                    budget,
                    listener::listen(endpoint, identity, admission, profile),
                )
                .await
                .map_err(|_| Error::HandshakeTimeout)?
            },
        )?;
        let parts = runtime::receive_ready(&mut ready, budget + Duration::from_secs(1), &cancel)??;
        let mut session = DirectSession::new(parts, owner, cancel);
        session.mark_relay();
        Ok(session)
    }
}
fn validate(invite: &Invitation) -> Result<()> {
    invite.validate()?;
    if invite.grant() != Grant::MediaSession || invite.auth_mode() != "mtls" {
        return Err(Error::AuthorizationDenied);
    }
    Ok(())
}

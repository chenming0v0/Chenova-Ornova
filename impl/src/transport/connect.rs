// SPDX-License-Identifier: AGPL-3.0-only
use super::{deadline, receive, send, DirectSession, RETRIES_MS};
use crate::{
    handshake::Initiator,
    identity::random_id,
    punch::{self, PunchContext},
    Error, Identity, Invitation, Result,
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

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
        let invite = Invitation::from_uri(invite)?;
        if expected_peer.is_some_and(|key| key != invite.public_key()) {
            return Err(Error::IdentityChanged);
        }
        let end = deadline(timeout)?;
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
        let session = random_id()?;
        let context = PunchContext::from_invitation(&invite, session, identity.public_key())?;
        let candidates: Vec<_> = invite.candidates().iter().map(|c| c.address()).collect();
        let peer = punch::probe(
            &socket,
            &context,
            &candidates,
            end.saturating_duration_since(Instant::now()),
        )?;
        Self::connect_socket(
            identity,
            invite,
            socket,
            peer,
            session,
            end.saturating_duration_since(Instant::now()),
            expected_peer,
        )
    }
    // peer 必须来自邀请或已认证双向探测；握手仍验证邀请中的公钥。
    pub fn connect_socket(
        identity: Identity,
        invite: Invitation,
        socket: UdpSocket,
        peer: SocketAddr,
        session: [u8; 16],
        timeout: Duration,
        expected_peer: Option<[u8; 32]>,
    ) -> Result<Self> {
        if expected_peer.is_some_and(|key| key != invite.public_key()) {
            return Err(Error::IdentityChanged);
        }
        invite.validate()?;
        socket.set_nonblocking(false)?;
        socket.set_write_timeout(Some(Duration::from_secs(1)))?;
        let end = deadline(timeout.min(Duration::from_secs(20)))?;
        let initiator = Initiator::start(&identity, invite.clone(), session)?;
        let h2 = flight(&socket, peer, initiator.hello(), end, &invite, |packet| {
            initiator.validate_hello(packet).is_ok()
        })?;
        let finish = initiator.receive_hello(&h2)?;
        let h4 = flight(
            &socket,
            peer,
            finish.finish_packet(),
            end,
            &invite,
            |packet| finish.verify_finish(packet).is_ok(),
        )?;
        let cipher = finish.complete(&h4)?;
        Self::start(socket, peer, invite.public_key(), session, cipher, None)
    }
}
fn flight(
    socket: &UdpSocket,
    peer: SocketAddr,
    outgoing: &[u8],
    overall_end: Instant,
    invite: &Invitation,
    accept: impl Fn(&[u8]) -> bool,
) -> Result<Vec<u8>> {
    let start = Instant::now();
    let end = (start + Duration::from_secs(10)).min(overall_end);
    let mut retry = 0;
    let mut buffer = [0; 1201];
    while Instant::now() < end {
        invite.validate()?;
        if retry < RETRIES_MS.len() && start.elapsed() >= Duration::from_millis(RETRIES_MS[retry]) {
            send(socket, peer, outgoing)?;
            retry += 1;
        }
        match receive(socket, end, &mut buffer) {
            Ok((length, source)) if source == peer && accept(&buffer[..length]) => {
                return Ok(buffer[..length].to_vec())
            }
            Ok(_) | Err(Error::Timeout) => {}
            Err(error) => return Err(error),
        }
    }
    Err(Error::HandshakeTimeout)
}

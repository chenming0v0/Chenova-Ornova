// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    crypto::{mac, verify_mac},
    identity::{device_id, random},
    invite::{unix_time, valid_address},
    wire::{self, Header},
    Error, Invitation, Result,
};
use std::{
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub struct PunchContext {
    pub(crate) context: [u8; 16],
    pub(crate) session: [u8; 16],
    pub(crate) local: [u8; 32],
    pub(crate) peer: [u8; 32],
    pub(crate) secret: Zeroizing<[u8; 32]>,
    pub(crate) expires_at: u64,
}
impl PunchContext {
    pub fn new(
        context: [u8; 16],
        session: [u8; 16],
        local_public: [u8; 32],
        peer_public: [u8; 32],
        secret: [u8; 32],
        expires_at: u64,
    ) -> Result<Self> {
        let value = Self {
            context,
            session,
            local: device_id(&local_public),
            peer: device_id(&peer_public),
            secret: Zeroizing::new(secret),
            expires_at,
        };
        value.validate()?;
        Ok(value)
    }
    pub fn from_invitation(
        invite: &Invitation,
        session: [u8; 16],
        local_public: [u8; 32],
    ) -> Result<Self> {
        invite.validate()?;
        Self::new(
            invite.context,
            session,
            local_public,
            invite.responder,
            *invite.secret,
            invite.expires_at,
        )
    }
    pub fn for_responder(
        invite: &Invitation,
        session: [u8; 16],
        initiator_public: [u8; 32],
    ) -> Result<Self> {
        invite.validate()?;
        Self::new(
            invite.context,
            session,
            invite.responder,
            initiator_public,
            *invite.secret,
            invite.expires_at,
        )
    }
    fn validate(&self) -> Result<()> {
        if unix_time()? >= self.expires_at {
            return Err(Error::InvitationExpired);
        }
        if self.context == [0; 16] || self.session == [0; 16] || *self.secret == [0; 32] {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}
fn encode(context: &PunchContext, kind: u8, nonce: [u8; 16]) -> Result<Vec<u8>> {
    let mut packet = wire::plain(kind, context.session, 128)?;
    packet.extend_from_slice(&context.context);
    packet.extend_from_slice(&context.local);
    packet.extend_from_slice(&context.peer);
    packet.extend_from_slice(&nonce);
    let tag = mac(&context.secret, &[b"ornova/probe/v0\0", &packet]);
    packet.extend_from_slice(&tag);
    Ok(packet)
}
fn decode(context: &PunchContext, packet: &[u8]) -> Result<(u8, [u8; 16])> {
    context.validate()?;
    let (header, body) = Header::parse(packet)?;
    if header.encrypted
        || !matches!(header.kind, wire::PROBE | wire::PROBE_ACK)
        || header.session_id != context.session
        || body.len() != 128
        || body[..16] != context.context
        || body[16..48] != context.peer
        || body[48..80] != context.local
    {
        return Err(Error::Authentication);
    }
    verify_mac(
        &context.secret,
        &[b"ornova/probe/v0\0", &packet[..packet.len() - 32]],
        &body[96..],
    )?;
    Ok((header.kind, body[80..96].try_into().unwrap()))
}
pub(crate) fn reply_for_invitation(
    invite: &Invitation,
    packet: &[u8],
    expected_peer: Option<[u8; 32]>,
) -> Result<Vec<u8>> {
    invite.validate()?;
    let (header, body) = Header::parse(packet)?;
    if body.len() != 128 {
        return Err(Error::InvalidInput);
    }
    let peer: [u8; 32] = body[16..48].try_into().unwrap();
    if expected_peer.is_some_and(|public| device_id(&public) != peer) {
        return Err(Error::IdentityChanged);
    }
    let context = PunchContext {
        context: invite.context,
        session: header.session_id,
        local: device_id(&invite.responder),
        peer,
        secret: invite.secret.clone(),
        expires_at: invite.expires_at,
    };
    let (kind, nonce) = decode(&context, packet)?;
    if kind != wire::PROBE {
        return Err(Error::InvalidInput);
    }
    encode(&context, wire::PROBE_ACK, nonce)
}

// 调用者在探测后继续使用传入的 socket 完成握手，不重新绑定端口。
pub fn probe(
    socket: &UdpSocket,
    context: &PunchContext,
    candidates: &[SocketAddr],
    budget: Duration,
) -> Result<SocketAddr> {
    context.validate()?;
    if candidates.is_empty()
        || candidates.len() > 8
        || candidates.iter().any(|a| !valid_address(*a))
    {
        return Err(Error::InvalidInput);
    }
    let old_timeout = socket.read_timeout()?;
    let result = probe_inner(socket, context, candidates, budget);
    socket.set_read_timeout(old_timeout)?;
    result
}
fn probe_inner(
    socket: &UdpSocket,
    context: &PunchContext,
    candidates: &[SocketAddr],
    budget: Duration,
) -> Result<SocketAddr> {
    let start = Instant::now();
    let limit = budget.min(Duration::from_secs(10));
    let nonce = random()?;
    let request = encode(context, wire::PROBE, nonce)?;
    let family = socket.local_addr()?.is_ipv4();
    let mut paths: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|a| a.is_ipv4() == family)
        .take(4)
        .map(|a| (a, Duration::ZERO, 0usize))
        .collect();
    if paths.is_empty() {
        return Err(Error::InvalidInput);
    }
    let mut next_send = Duration::ZERO;
    let mut reachable: Option<(SocketAddr, Instant)> = None;
    let mut pending_ack: Option<(SocketAddr, [u8; 16])> = None;
    let mut buffer = [0; 1201];
    loop {
        context.validate()?;
        let elapsed = start.elapsed();
        if let Some((address, when)) = reachable {
            if when.elapsed() >= Duration::from_millis(300) || elapsed >= limit {
                return Ok(address);
            }
        }
        if elapsed >= limit {
            return Err(Error::PunchTimeout);
        }
        if elapsed >= next_send {
            if let Some((source, received_nonce)) = pending_ack.take() {
                socket.send_to(&encode(context, wire::PROBE_ACK, received_nonce)?, source)?;
                next_send = elapsed + Duration::from_millis(100);
            } else if let Some(path) = paths
                .iter_mut()
                .filter(|p| p.1 <= elapsed)
                .min_by_key(|p| p.1)
            {
                socket.send_to(&request, path.0)?;
                let interval = [250, 500, 1000, 2000][path.2.min(3)];
                let jitter = u64::from(random::<1>()?[0]) % (interval / 10 + 1);
                path.1 = elapsed + Duration::from_millis(interval + jitter);
                path.2 += 1;
                next_send = elapsed + Duration::from_millis(100);
            }
        }
        socket.set_read_timeout(Some(
            Duration::from_millis(20)
                .min(limit.saturating_sub(start.elapsed()))
                .max(Duration::from_millis(1)),
        ))?;
        match socket.recv_from(&mut buffer) {
            Ok((length, source)) => {
                if let Ok((kind, received_nonce)) = decode(context, &buffer[..length]) {
                    if kind == wire::PROBE {
                        pending_ack = Some((source, received_nonce));
                    } else if kind == wire::PROBE_ACK && received_nonce == nonce {
                        reachable.get_or_insert((source, Instant::now()));
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) if crate::wire::discard_receive_error(&error) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

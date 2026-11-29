// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    deadline, receive, send,
    session::{DirectSession, FinishCache},
    RETRIES_MS,
};
use crate::{
    handshake::Responder,
    invite::unix_time,
    punch, stun,
    wire::{self, Header},
    Error, Identity, Invitation, Result,
};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

use zeroize::Zeroize;

pub struct DirectListener {
    identity: Identity,
    socket: Option<UdpSocket>,
    invite: Invitation,
    expires: Instant,
    expected_peer: Option<[u8; 32]>,
    pending: Vec<Pending>,
    seen_sessions: Vec<[u8; 16]>,
}
struct Pending {
    peer: SocketAddr,
    responder: Responder,
    started: Instant,
    last_send: Instant,
    retry: usize,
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
        let invite = Invitation::create(&identity, SocketAddr::new(ip, local.port()), 600)?;
        Self::from_socket(identity, socket, invite, expected_peer)
    }
    // 邀请和 socket 由协调器创建；同端口完成 STUN、探测和握手。
    pub fn from_socket(
        identity: Identity,
        socket: UdpSocket,
        invite: Invitation,
        expected_peer: Option<[u8; 32]>,
    ) -> Result<Self> {
        invite.validate()?;
        if identity.public_key() != invite.public_key() {
            return Err(Error::IdentityChanged);
        }
        let remaining = invite.expires_at().saturating_sub(unix_time()?).min(600);
        socket.set_nonblocking(false)?;
        socket.set_write_timeout(Some(Duration::from_secs(1)))?;
        Ok(Self {
            identity,
            socket: Some(socket),
            invite,
            expires: deadline(Duration::from_secs(remaining))?,
            expected_peer,
            pending: Vec::new(),
            seen_sessions: Vec::new(),
        })
    }
    pub fn invite(&self) -> Result<String> {
        self.active()?;
        self.invite.to_uri()
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.socket
            .as_ref()
            .ok_or(Error::Closed)?
            .local_addr()
            .map_err(Into::into)
    }
    pub fn discover(&mut self, server: SocketAddr, timeout: Duration) -> Result<SocketAddr> {
        self.active()?;
        let mapped = stun::discover(self.socket.as_ref().ok_or(Error::Closed)?, server, timeout)?;
        self.invite.add_reflexive(mapped)?;
        Ok(mapped)
    }
    pub fn close(&mut self) {
        self.socket.take();
        self.pending.clear();
        self.invite.secret.zeroize();
    }
    fn active(&self) -> Result<()> {
        if self.socket.is_none() {
            return Err(Error::Closed);
        }
        if Instant::now() >= self.expires {
            return Err(Error::InvitationExpired);
        }
        self.invite.validate()
    }
    pub fn accept(&mut self, timeout: Duration) -> Result<DirectSession> {
        self.active()?;
        let end = deadline(timeout)?.min(self.expires);
        let socket = self.socket.as_ref().ok_or(Error::Closed)?;

        let mut buffer = [0; 1201];
        let mut next_probe_reply = Instant::now();
        while Instant::now() < end {
            self.active()?;
            self.pending
                .retain(|p| p.started.elapsed() < Duration::from_secs(10));
            for item in &mut self.pending {
                if item.retry < RETRIES_MS.len()
                    && item.started.elapsed() >= Duration::from_millis(RETRIES_MS[item.retry])
                {
                    send(socket, item.peer, item.responder.hello())?;
                    item.last_send = Instant::now();
                    item.retry += 1;
                }
            }
            let (length, source) = match receive(socket, end, &mut buffer) {
                Ok(value) => value,
                Err(Error::Timeout) => continue,
                Err(error) => return Err(error),
            };
            let packet = &buffer[..length];
            let header = match Header::parse(packet) {
                Ok((header, _)) => header,
                Err(_) => continue,
            };
            if header.kind == wire::PROBE {
                if Instant::now() >= next_probe_reply {
                    if let Ok(reply) =
                        punch::reply_for_invitation(&self.invite, packet, self.expected_peer)
                    {
                        send(socket, source, &reply)?;
                        next_probe_reply = Instant::now() + Duration::from_millis(100);
                    }
                }
            } else if header.kind == wire::CLIENT_HELLO {
                if let Some(item) = self
                    .pending
                    .iter_mut()
                    .find(|p| p.responder.session_id() == header.session_id)
                {
                    if source == item.peer
                        && packet == item.responder.original_hello()
                        && item.last_send.elapsed() >= Duration::from_millis(100)
                    {
                        send(socket, source, item.responder.hello())?;
                        item.last_send = Instant::now();
                    }
                    continue;
                }
                if self.pending.len() >= 4
                    || self.seen_sessions.len() >= 256
                    || self.seen_sessions.contains(&header.session_id)
                {
                    continue;
                }
                if let Ok(responder) = Responder::receive_hello(
                    &self.identity,
                    &self.invite,
                    packet,
                    self.expected_peer,
                ) {
                    send(socket, source, responder.hello())?;
                    self.seen_sessions.push(header.session_id);
                    self.pending.push(Pending {
                        peer: source,
                        responder,
                        started: Instant::now(),
                        last_send: Instant::now(),
                        retry: 1,
                    });
                }
            } else if header.kind == wire::CLIENT_FINISH {
                let position = self.pending.iter().position(|p| {
                    p.peer == source
                        && p.responder.session_id() == header.session_id
                        && p.responder.verify_finish(packet).is_ok()
                });
                if let Some(position) = position {
                    self.active()?;
                    let item = self.pending.swap_remove(position);
                    self.pending.clear();
                    let peer_public = item.responder.peer_public_key();
                    let (cipher, h4) = item.responder.complete(packet)?;
                    // 消费后移交唯一 socket；无论发送或线程启动是否失败都不恢复邀请。
                    let socket = self.socket.take().ok_or(Error::Closed)?;
                    self.invite.secret.zeroize();
                    send(&socket, source, &h4)?;
                    let cache = FinishCache::new(packet.to_vec(), h4);
                    return DirectSession::start(
                        socket,
                        source,
                        peer_public,
                        header.session_id,
                        cipher,
                        Some(cache),
                    );
                }
            }
        }
        if Instant::now() >= self.expires {
            Err(Error::InvitationExpired)
        } else {
            Err(Error::Timeout)
        }
    }
}

fn default_route_ip(bound: SocketAddr) -> Result<IpAddr> {
    // UDP connect 仅选择本机路由，不发送数据；公网映射探测仍使用会话 socket。
    let route = UdpSocket::bind(SocketAddr::new(bound.ip(), 0))?;
    let destination: SocketAddr = if bound.is_ipv4() {
        "192.0.2.1:9".parse().map_err(|_| Error::InvalidInput)?
    } else {
        "[2001:db8::1]:9".parse().map_err(|_| Error::InvalidInput)?
    };
    route.connect(destination)?;
    let ip = route.local_addr()?.ip();
    if ip.is_unspecified() {
        return Err(Error::Unavailable);
    }
    Ok(ip)
}

// SPDX-License-Identifier: AGPL-3.0-only
use crate::{identity::random, Error, Result};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const XOR_ADDRESS: u16 = 0x0020;
const USERNAME: u16 = 0x0006;
const FINGERPRINT: u16 = 0x8028;
const MAX_PUNCH_PACKET: usize = 576;
const MAX_STUN_USERNAME: usize = 513;
pub const SEND_TIMES_MS: [u64; 7] = [0, 500, 1500, 3500, 7500, 15500, 31500];
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(39500);

fn header(kind: u16, id: [u8; 12]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&COOKIE);
    packet.extend_from_slice(&id);
    packet
}
fn attribute(packet: &mut Vec<u8>, kind: u16, value: &[u8]) {
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&(value.len() as u16).to_be_bytes());
    packet.extend_from_slice(value);
    while !packet.len().is_multiple_of(4) {
        packet.push(0);
    }
}
fn fingerprint(mut packet: Vec<u8>) -> Vec<u8> {
    let length = (packet.len() - 20 + 8) as u16;
    packet[2..4].copy_from_slice(&length.to_be_bytes());
    let crc = crc32fast::hash(&packet) ^ 0x5354554e;
    attribute(&mut packet, FINGERPRINT, &crc.to_be_bytes());
    packet
}
pub fn encode_binding_indication(transaction_id: [u8; 12]) -> Vec<u8> {
    fingerprint(header(0x0011, transaction_id))
}
pub fn encode_binding_request(transaction_id: [u8; 12]) -> Vec<u8> {
    fingerprint(header(0x0001, transaction_id))
}

/// 将短效PunchGrant票据作为STUN USERNAME发送；不会在客户端解析或验证票据。
pub fn encode_binding_request_with_username(
    transaction_id: [u8; 12],
    username: &str,
) -> Result<Vec<u8>> {
    if username.is_empty() || username.len() > MAX_STUN_USERNAME {
        return Err(Error::InvalidInput);
    }
    let mut packet = header(0x0001, transaction_id);
    attribute(&mut packet, USERNAME, username.as_bytes());
    let packet = fingerprint(packet);
    if packet.len() > MAX_PUNCH_PACKET {
        return Err(Error::InvalidInput);
    }
    Ok(packet)
}
pub fn encode_binding_success(transaction_id: [u8; 12], address: SocketAddr) -> Vec<u8> {
    let mut packet = header(0x0101, transaction_id);
    let mut value = vec![0, if address.is_ipv4() { 1 } else { 2 }];
    value.extend_from_slice(&(address.port() ^ 0x2112).to_be_bytes());
    let mask = [COOKIE.as_slice(), &transaction_id].concat();
    match address.ip() {
        IpAddr::V4(ip) => value.extend(ip.octets().iter().zip(&mask).map(|(a, b)| a ^ b)),
        IpAddr::V6(ip) => value.extend(ip.octets().iter().zip(&mask).map(|(a, b)| a ^ b)),
    }
    attribute(&mut packet, XOR_ADDRESS, &value);
    fingerprint(packet)
}
struct Message<'a> {
    kind: u16,
    id: [u8; 12],
    attributes: Vec<(u16, &'a [u8])>,
}
fn parse(packet: &[u8]) -> Result<Message<'_>> {
    if packet.len() < 20 || packet.len() > 1200 || packet[0] & 0xc0 != 0 || packet[4..8] != COOKIE {
        return Err(Error::InvalidInput);
    }
    let length = usize::from(u16::from_be_bytes(packet[2..4].try_into().unwrap()));
    if !length.is_multiple_of(4) || packet.len() != 20 + length {
        return Err(Error::InvalidInput);
    }
    let mut attributes = Vec::new();
    let mut offset = 20;
    while offset < packet.len() {
        if packet.len() - offset < 4 {
            return Err(Error::InvalidInput);
        }
        let kind = u16::from_be_bytes(packet[offset..offset + 2].try_into().unwrap());
        let len = usize::from(u16::from_be_bytes(
            packet[offset + 2..offset + 4].try_into().unwrap(),
        ));
        let end = offset + 4 + len;
        let padded = (end + 3) & !3;
        if padded > packet.len() {
            return Err(Error::InvalidInput);
        }
        let value = &packet[offset + 4..end];
        if kind == FINGERPRINT
            && (len != 4
                || padded != packet.len()
                || u32::from_be_bytes(value.try_into().unwrap())
                    != crc32fast::hash(&packet[..offset]) ^ 0x5354554e)
        {
            return Err(Error::Authentication);
        }
        if !attributes.iter().any(|(old, _)| *old == kind) {
            attributes.push((kind, value));
        }
        offset = padded;
    }
    Ok(Message {
        kind: u16::from_be_bytes(packet[..2].try_into().unwrap()),
        id: packet[8..20].try_into().unwrap(),
        attributes,
    })
}
pub fn decode_binding_success(packet: &[u8], expected_id: [u8; 12]) -> Result<SocketAddr> {
    let message = parse(packet)?;
    if message.id != expected_id {
        return Err(Error::Authentication);
    }
    if message.kind == 0x0111 {
        let value = message
            .attributes
            .iter()
            .find(|(kind, _)| *kind == 0x0009)
            .ok_or(Error::InvalidInput)?
            .1;
        if value.len() < 4 {
            return Err(Error::InvalidInput);
        }
        let code = u16::from(value[2] & 7) * 100 + u16::from(value[3]);
        return Err(match code {
            300 => Error::UnsupportedStunRedirect,
            401 | 438 => Error::UnsupportedStunAuth,
            _ => Error::StunError(code),
        });
    }
    if message.kind != 0x0101 {
        return Err(Error::InvalidInput);
    }
    if message
        .attributes
        .iter()
        .any(|(kind, _)| *kind < 0x8000 && !matches!(*kind, 0x0001 | XOR_ADDRESS))
    {
        return Err(Error::UnsupportedMessage);
    }
    let value = message
        .attributes
        .iter()
        .find(|(kind, _)| *kind == XOR_ADDRESS)
        .ok_or(Error::InvalidInput)?
        .1;
    if value.len() < 4 || value[0] != 0 {
        return Err(Error::InvalidInput);
    }
    let port = u16::from_be_bytes(value[2..4].try_into().unwrap()) ^ 0x2112;
    let mask = [COOKIE.as_slice(), &expected_id].concat();
    let ip = match (value[1], value.len()) {
        (1, 8) => {
            let mut ip = [0; 4];
            for i in 0..4 {
                ip[i] = value[4 + i] ^ mask[i];
            }
            IpAddr::V4(Ipv4Addr::from(ip))
        }
        (2, 20) => {
            let mut ip = [0; 16];
            for i in 0..16 {
                ip[i] = value[4 + i] ^ mask[i];
            }
            IpAddr::V6(Ipv6Addr::from(ip))
        }
        _ => return Err(Error::InvalidInput),
    };
    Ok(SocketAddr::new(ip, port))
}

// 服务端必须先执行来源限流，再调用本函数；不转发任何任意目的地址。
pub fn binding_response(packet: &[u8], source: SocketAddr) -> Result<Vec<u8>> {
    let message = parse(packet)?;
    if message.kind != 0x0001 {
        return Err(Error::InvalidInput);
    }
    let unknown: Vec<u8> = message
        .attributes
        .iter()
        .filter(|(kind, _)| *kind < 0x8000)
        .flat_map(|(kind, _)| kind.to_be_bytes())
        .collect();
    if unknown.is_empty() {
        return Ok(encode_binding_success(message.id, source));
    }
    let mut response = header(0x0111, message.id);
    attribute(&mut response, 0x0009, &[0, 0, 4, 20]);
    attribute(&mut response, 0x000a, &unknown);
    Ok(fingerprint(response))
}

pub fn discover(socket: &UdpSocket, server: SocketAddr, budget: Duration) -> Result<SocketAddr> {
    discover_cancellable(socket, server, budget, &crate::CancelHandle::new())
}

/// 仅在 Quinn 接管 socket 前调用；退出时恢复调用方的读取超时。
pub fn discover_cancellable(
    socket: &UdpSocket,
    server: SocketAddr,
    budget: Duration,
    cancel: &crate::CancelHandle,
) -> Result<SocketAddr> {
    discover_cancellable_inner(socket, server, budget, None, cancel)
}

pub fn discover_with_username(
    socket: &UdpSocket,
    server: SocketAddr,
    username: &str,
    budget: Duration,
) -> Result<SocketAddr> {
    discover_cancellable_with_username(
        socket,
        server,
        username,
        budget,
        &crate::CancelHandle::new(),
    )
}

pub fn discover_cancellable_with_username(
    socket: &UdpSocket,
    server: SocketAddr,
    username: &str,
    budget: Duration,
    cancel: &crate::CancelHandle,
) -> Result<SocketAddr> {
    discover_cancellable_inner(socket, server, budget, Some(username), cancel)
}

fn discover_cancellable_inner(
    socket: &UdpSocket,
    server: SocketAddr,
    budget: Duration,
    username: Option<&str>,
    cancel: &crate::CancelHandle,
) -> Result<SocketAddr> {
    let old_timeout = socket.read_timeout()?;
    let result = discover_inner(socket, server, budget, username, cancel);
    socket.set_read_timeout(old_timeout)?;
    result
}

fn discover_inner(
    socket: &UdpSocket,
    server: SocketAddr,
    budget: Duration,
    username: Option<&str>,
    cancel: &crate::CancelHandle,
) -> Result<SocketAddr> {
    let id = random()?;
    let request = match username {
        Some(value) => encode_binding_request_with_username(id, value),
        None => Ok(encode_binding_request(id)),
    }?;
    let start = Instant::now();
    let limit = budget.min(DEFAULT_TIMEOUT);
    let mut next = 0;
    let mut bytes = [0; 1201];
    loop {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let elapsed = start.elapsed();
        if elapsed >= limit {
            return Err(if budget < DEFAULT_TIMEOUT {
                Error::DiscoveryDeadline
            } else {
                Error::StunTimeout
            });
        }
        if next < SEND_TIMES_MS.len() && elapsed >= Duration::from_millis(SEND_TIMES_MS[next]) {
            socket.send_to(&request, server)?;
            next += 1;
        }
        let wake = if next < SEND_TIMES_MS.len() {
            Duration::from_millis(SEND_TIMES_MS[next]).min(limit)
        } else {
            limit
        };
        socket.set_read_timeout(Some(
            wake.saturating_sub(start.elapsed())
                .max(Duration::from_millis(1))
                .min(Duration::from_millis(25)),
        ))?;
        let received = socket.recv_from(&mut bytes);
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        match received {
            Ok((len, source)) if source == server => {
                match decode_binding_success(&bytes[..len], id) {
                    Ok(address) => return Ok(address),
                    Err(
                        error @ (Error::UnsupportedStunAuth
                        | Error::UnsupportedStunRedirect
                        | Error::StunError(_)
                        | Error::UnsupportedMessage),
                    ) => return Err(error),
                    Err(_) => {}
                }
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) if crate::io::discard_receive_error(&error) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

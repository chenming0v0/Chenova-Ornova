// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Error, Result};

pub const HEADER_LEN: usize = 40;
pub const MAX_DATAGRAM: usize = 1200;
pub const PROBE: u8 = 0x01;
pub const PROBE_ACK: u8 = 0x02;
pub const CLIENT_HELLO: u8 = 0x10;
pub const SERVER_HELLO: u8 = 0x11;
pub const CLIENT_FINISH: u8 = 0x12;
pub const SERVER_FINISH: u8 = 0x13;
pub const DATA: u8 = 0x20;
pub const PING: u8 = 0x21;
pub const PONG: u8 = 0x22;
pub const CLOSE: u8 = 0x23;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: u8,
    pub encrypted: bool,
    pub session_id: [u8; 16],
    pub packet_no: u64,
    pub payload_len: u16,
}
impl Header {
    pub fn encode(&self) -> Result<[u8; HEADER_LEN]> {
        if self.session_id == [0; 16] || (!self.encrypted && self.packet_no != 0) {
            return Err(Error::InvalidInput);
        }
        if HEADER_LEN + usize::from(self.payload_len) > MAX_DATAGRAM {
            return Err(Error::DatagramTooLarge);
        }
        let mut bytes = [0; HEADER_LEN];
        bytes[..4].copy_from_slice(b"ORNV");
        bytes[5] = 1;
        bytes[6] = self.kind;
        bytes[7] = u8::from(self.encrypted);
        bytes[8..10].copy_from_slice(&(HEADER_LEN as u16).to_be_bytes());
        bytes[10..12].copy_from_slice(&self.payload_len.to_be_bytes());
        bytes[16..32].copy_from_slice(&self.session_id);
        bytes[32..40].copy_from_slice(&self.packet_no.to_be_bytes());
        Ok(bytes)
    }
    pub fn parse(packet: &[u8]) -> Result<(Self, &[u8])> {
        if packet.len() < HEADER_LEN || packet.len() > MAX_DATAGRAM || &packet[..4] != b"ORNV" {
            return Err(Error::InvalidInput);
        }
        if packet[4..6] != [0, 1] {
            return Err(Error::UnsupportedVersion);
        }
        if packet[7] > 1 || packet[8..10] != [0, 40] || packet[12..16] != [0; 4] {
            return Err(Error::InvalidInput);
        }
        let payload_len = u16::from_be_bytes(packet[10..12].try_into().unwrap());
        let header = Self {
            kind: packet[6],
            encrypted: packet[7] == 1,
            session_id: packet[16..32].try_into().unwrap(),
            packet_no: u64::from_be_bytes(packet[32..40].try_into().unwrap()),
            payload_len,
        };
        if HEADER_LEN + usize::from(payload_len) != packet.len() {
            return Err(Error::InvalidInput);
        }
        header.encode()?;
        if header.encrypted && payload_len < 16 {
            return Err(Error::InvalidInput);
        }
        Ok((header, &packet[HEADER_LEN..]))
    }
}
pub(crate) fn plain(kind: u8, session: [u8; 16], body_len: usize) -> Result<Vec<u8>> {
    let payload_len = u16::try_from(body_len).map_err(|_| Error::DatagramTooLarge)?;
    Ok(Header {
        kind,
        encrypted: false,
        session_id: session,
        packet_no: 0,
        payload_len,
    }
    .encode()?
    .to_vec())
}

pub(crate) fn discard_receive_error(error: &std::io::Error) -> bool {
    // Windows 对截断数据报和异步 ICMP 错误可能直接返回 WSA 错误；未认证输入不能终止会话。
    matches!(error.raw_os_error(), Some(10040 | 10054))
        || matches!(error.kind(), std::io::ErrorKind::Interrupted)
}

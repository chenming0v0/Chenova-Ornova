// SPDX-License-Identifier: AGPL-3.0-or-later
//! 线格式编解码：报文头 + 载荷。

pub mod payload;

use crate::consts::MAX_PAYLOAD;
use crate::error::{Error, Result};
use crate::types::{MsgType, PacketHeader};

/// 完整报文（头 + 载荷）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub header: PacketHeader,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn new(msg_type: MsgType, seq: u32, payload: Vec<u8>) -> Result<Self> {
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge(payload.len(), MAX_PAYLOAD));
        }
        let header = PacketHeader::new(msg_type, payload.len(), seq)?;
        Ok(Self { header, payload })
    }

    /// 编码为线格式
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(PacketHeader::SIZE + self.payload.len());
        buf.extend_from_slice(&self.header.to_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    /// 从线格式解码：校验魔数、版本、类型、长度一致性
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        let header = PacketHeader::from_bytes(buf)?;
        let actual = buf.len() - PacketHeader::SIZE;
        let declared = header.payload_len as usize;
        if declared != actual {
            return Err(Error::LengthMismatch { declared, actual });
        }
        if declared > MAX_PAYLOAD {
            return Err(Error::PayloadTooLarge(declared, MAX_PAYLOAD));
        }
        Ok(Self {
            header,
            payload: buf[PacketHeader::SIZE..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_roundtrip() {
        let packet = Packet::new(MsgType::Hello, 7, vec![1, 2, 3, 4]).unwrap();
        let decoded = Packet::from_bytes(&packet.to_bytes()).unwrap();
        assert_eq!(packet, decoded);
        assert_eq!(decoded.header.version, 0);
        assert_eq!(decoded.header.seq, 7);
    }

    #[test]
    fn truncated_header_rejected() {
        assert!(matches!(
            Packet::from_bytes(&[0x4F, 0x52, 0x4E]),
            Err(Error::TooShort(12))
        ));
    }

    #[test]
    fn bad_magic_rejected() {
        let mut bytes = Packet::new(MsgType::Heartbeat, 0, vec![])
            .unwrap()
            .to_bytes();
        bytes[0] = 0x00;
        assert!(matches!(Packet::from_bytes(&bytes), Err(Error::BadMagic)));
    }

    #[test]
    fn unknown_type_rejected() {
        let mut bytes = Packet::new(MsgType::Heartbeat, 0, vec![])
            .unwrap()
            .to_bytes();
        bytes[5] = 0x7F;
        assert!(matches!(
            Packet::from_bytes(&bytes),
            Err(Error::UnknownMsgType(0x7F))
        ));
    }

    #[test]
    fn length_mismatch_rejected() {
        let mut bytes = Packet::new(MsgType::Data, 0, vec![9, 9])
            .unwrap()
            .to_bytes();
        bytes.truncate(13);
        assert!(matches!(
            Packet::from_bytes(&bytes),
            Err(Error::LengthMismatch { .. })
        ));
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later
//! 12 字节定长报文头。

use crate::consts::{MAGIC, PROTOCOL_VERSION};
use crate::error::{Error, Result};

/// v0 支持的报文类型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Hello = 0x01,
    HelloAck = 0x02,
    Kx = 0x03,
    KxConfirm = 0x04,
    Data = 0x05,
    Heartbeat = 0x06,
    Bye = 0x07,
    DiscoveryBeacon = 0x08,
    DiscoveryAck = 0x09,
}

impl MsgType {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0x01 => Self::Hello,
            0x02 => Self::HelloAck,
            0x03 => Self::Kx,
            0x04 => Self::KxConfirm,
            0x05 => Self::Data,
            0x06 => Self::Heartbeat,
            0x07 => Self::Bye,
            0x08 => Self::DiscoveryBeacon,
            0x09 => Self::DiscoveryAck,
            _ => return None,
        })
    }

    pub fn is_discovery(self) -> bool {
        matches!(self, Self::DiscoveryBeacon | Self::DiscoveryAck)
    }
}

/// 12 字节定长报文头
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    pub version: u8,
    pub msg_type: MsgType,
    pub payload_len: u16,
    pub seq: u32,
}

impl PacketHeader {
    pub const SIZE: usize = 12;

    pub fn new(msg_type: MsgType, payload_len: usize, seq: u32) -> Result<Self> {
        let payload_len = u16::try_from(payload_len)
            .map_err(|_| Error::PayloadTooLarge(payload_len, u16::MAX as usize))?;
        Ok(Self {
            version: PROTOCOL_VERSION,
            msg_type,
            payload_len,
            seq,
        })
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4] = self.version;
        buf[5] = self.msg_type as u8;
        buf[6..8].copy_from_slice(&self.payload_len.to_be_bytes());
        buf[8..12].copy_from_slice(&self.seq.to_be_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() < Self::SIZE {
            return Err(Error::TooShort(Self::SIZE));
        }
        if buf[0..4] != MAGIC {
            return Err(Error::BadMagic);
        }
        if buf[4] != PROTOCOL_VERSION {
            return Err(Error::UnsupportedVersion(buf[4]));
        }
        let msg_type = MsgType::from_u8(buf[5]).ok_or(Error::UnknownMsgType(buf[5]))?;
        let payload_len = u16::from_be_bytes([buf[6], buf[7]]);
        let seq = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        Ok(Self {
            version: buf[4],
            msg_type,
            payload_len,
            seq,
        })
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later
//! 局域网发现报文（0x08 BEACON / 0x09 BEACON_ACK）。
//!
//! 载荷为 UTF-8 JSON：`{"name":"...","fingerprint":"<32 hex>","port":47833}`。

use crate::codec::Packet;
use crate::error::{Error, Result};
use crate::types::MsgType;

/// 发现信标
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Beacon {
    pub name: String,
    /// 设备身份指纹（32 位小写 hex）
    pub fingerprint: String,
    /// 会话 UDP 端口
    pub port: u16,
}

impl Beacon {
    pub fn new(name: impl Into<String>, fingerprint_hex: impl Into<String>, port: u16) -> Self {
        Self {
            name: name.into(),
            fingerprint: fingerprint_hex.into(),
            port,
        }
    }
}

/// 编码发现报文；`ack = true` 时类型为 0x09
pub fn encode_beacon(seq: u32, beacon: &Beacon, ack: bool) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(beacon)?;
    let msg_type = if ack {
        MsgType::DiscoveryAck
    } else {
        MsgType::DiscoveryBeacon
    };
    Ok(Packet::new(msg_type, seq, payload)?.to_bytes())
}

/// 解码发现报文，返回 `(是否 ACK, 信标)`
pub fn decode_beacon(buf: &[u8]) -> Result<(bool, Beacon)> {
    let packet = Packet::from_bytes(buf)?;
    let is_ack = match packet.header.msg_type {
        MsgType::DiscoveryBeacon => false,
        MsgType::DiscoveryAck => true,
        _ => return Err(Error::BadPayload("不是发现报文")),
    };
    let beacon: Beacon = serde_json::from_slice(&packet.payload)?;
    Ok((is_ack, beacon))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_roundtrip() {
        let beacon = Beacon::new("小辰的电脑", "00112233445566778899aabbccddeeff", 47833);
        let bytes = encode_beacon(1, &beacon, false).unwrap();
        let (is_ack, decoded) = decode_beacon(&bytes).unwrap();
        assert!(!is_ack);
        assert_eq!(decoded, beacon);
    }

    #[test]
    fn ack_roundtrip() {
        let beacon = Beacon::new("device", "ffeeddccbbaa99887766554433221100", 5000);
        let bytes = encode_beacon(2, &beacon, true).unwrap();
        let (is_ack, decoded) = decode_beacon(&bytes).unwrap();
        assert!(is_ack);
        assert_eq!(decoded, beacon);
    }

    #[test]
    fn non_discovery_packet_rejected() {
        let packet = Packet::new(MsgType::Heartbeat, 0, vec![]).unwrap();
        assert!(decode_beacon(&packet.to_bytes()).is_err());
    }
}

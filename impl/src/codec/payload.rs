// SPDX-License-Identifier: AGPL-3.0-or-later
//! 各固定格式载荷的读写。

use crate::error::{Error, Result};
use crate::types::{ByePayload, ByeReason, HelloAckPayload, HelloPayload, KxPayload};

fn fixed<const N: usize>(buf: &[u8]) -> Result<[u8; N]> {
    if buf.len() != N {
        return Err(Error::BadPayload("载荷长度不符"));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(buf);
    Ok(out)
}

pub fn encode_hello(payload: &HelloPayload) -> Vec<u8> {
    let mut buf = Vec::with_capacity(HelloPayload::LEN);
    buf.push(payload.min_version);
    buf.push(payload.max_version);
    buf.extend_from_slice(&payload.identity_pub);
    buf.extend_from_slice(&payload.ephemeral_id.to_be_bytes());
    buf
}

pub fn decode_hello(buf: &[u8]) -> Result<HelloPayload> {
    if buf.len() != HelloPayload::LEN {
        return Err(Error::BadPayload("HELLO 载荷长度应为 38"));
    }
    Ok(HelloPayload {
        min_version: buf[0],
        max_version: buf[1],
        identity_pub: fixed::<32>(&buf[2..34])?,
        ephemeral_id: u32::from_be_bytes([buf[34], buf[35], buf[36], buf[37]]),
    })
}

pub fn encode_hello_ack(payload: &HelloAckPayload) -> Vec<u8> {
    let mut buf = Vec::with_capacity(HelloAckPayload::LEN);
    buf.push(payload.agreed_version);
    buf.extend_from_slice(&payload.identity_pub);
    buf.extend_from_slice(&payload.ephemeral_id.to_be_bytes());
    buf
}

pub fn decode_hello_ack(buf: &[u8]) -> Result<HelloAckPayload> {
    if buf.len() != HelloAckPayload::LEN {
        return Err(Error::BadPayload("HELLO_ACK 载荷长度应为 37"));
    }
    Ok(HelloAckPayload {
        agreed_version: buf[0],
        identity_pub: fixed::<32>(&buf[1..33])?,
        ephemeral_id: u32::from_be_bytes([buf[33], buf[34], buf[35], buf[36]]),
    })
}

pub fn encode_kx(payload: &KxPayload) -> Vec<u8> {
    let mut buf = Vec::with_capacity(KxPayload::LEN);
    buf.extend_from_slice(&payload.ephemeral_pub);
    buf.extend_from_slice(&payload.signature);
    buf
}

pub fn decode_kx(buf: &[u8]) -> Result<KxPayload> {
    if buf.len() != KxPayload::LEN {
        return Err(Error::BadPayload("KX 载荷长度应为 96"));
    }
    Ok(KxPayload {
        ephemeral_pub: fixed::<32>(&buf[..32])?,
        signature: fixed::<64>(&buf[32..])?,
    })
}

pub fn encode_bye(payload: &ByePayload) -> Vec<u8> {
    vec![payload.reason as u8]
}

pub fn decode_bye(buf: &[u8]) -> Result<ByePayload> {
    let [reason] = fixed::<1>(buf)?;
    let reason = ByeReason::from_u8(reason).ok_or(Error::BadPayload("未知 BYE 原因码"))?;
    Ok(ByePayload { reason })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_roundtrip() {
        let payload = HelloPayload {
            min_version: 0,
            max_version: 1,
            identity_pub: [5; 32],
            ephemeral_id: 42,
        };
        assert_eq!(decode_hello(&encode_hello(&payload)).unwrap(), payload);
    }

    #[test]
    fn hello_ack_roundtrip() {
        let payload = HelloAckPayload {
            agreed_version: 0,
            identity_pub: [6; 32],
            ephemeral_id: 7,
        };
        assert_eq!(
            decode_hello_ack(&encode_hello_ack(&payload)).unwrap(),
            payload
        );
    }

    #[test]
    fn kx_roundtrip() {
        let payload = KxPayload {
            ephemeral_pub: [8; 32],
            signature: [9; 64],
        };
        assert_eq!(decode_kx(&encode_kx(&payload)).unwrap(), payload);
    }

    #[test]
    fn bye_roundtrip() {
        let payload = ByePayload {
            reason: ByeReason::Timeout,
        };
        assert_eq!(decode_bye(&encode_bye(&payload)).unwrap(), payload);
    }

    #[test]
    fn wrong_length_rejected() {
        assert!(matches!(decode_hello(&[0; 4]), Err(Error::BadPayload(_))));
    }
}

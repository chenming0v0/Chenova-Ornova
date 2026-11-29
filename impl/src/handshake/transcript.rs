// SPDX-License-Identifier: AGPL-3.0-or-later
//! 握手 transcript：严格按顺序累积字段并输出 SHA-256 摘要。

use sha2::{Digest, Sha256};

use crate::consts::TRANSCRIPT_DOMAIN;
use crate::types::{HelloAckPayload, HelloPayload};

pub struct Transcript {
    buffer: Vec<u8>,
}

impl Transcript {
    pub fn new() -> Self {
        Self {
            buffer: TRANSCRIPT_DOMAIN.to_vec(),
        }
    }

    pub fn push_hello(&mut self, payload: &HelloPayload) {
        self.buffer
            .extend_from_slice(&crate::codec::payload::encode_hello(payload));
    }

    pub fn push_hello_ack(&mut self, payload: &HelloAckPayload) {
        self.buffer
            .extend_from_slice(&crate::codec::payload::encode_hello_ack(payload));
    }

    pub fn push_ephemeral_initiator(&mut self, public: &[u8; 32]) {
        self.buffer.extend_from_slice(public);
    }

    pub fn push_ephemeral_responder(&mut self, public: &[u8; 32]) {
        self.buffer.extend_from_slice(public);
    }

    pub fn finalize(&self) -> [u8; 32] {
        let digest = Sha256::digest(&self.buffer);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_matters() {
        let hello = HelloPayload {
            min_version: 0,
            max_version: 0,
            identity_pub: [1; 32],
            ephemeral_id: 1,
        };
        let ack = HelloAckPayload {
            agreed_version: 0,
            identity_pub: [2; 32],
            ephemeral_id: 2,
        };
        let mut a = Transcript::new();
        a.push_hello(&hello);
        a.push_hello_ack(&ack);
        let mut b = Transcript::new();
        b.push_hello_ack(&ack);
        b.push_hello(&hello);
        assert_ne!(a.finalize(), b.finalize());
    }
}

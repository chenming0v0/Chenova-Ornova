// SPDX-License-Identifier: AGPL-3.0-or-later
//! 会话对称密钥：HKDF-SHA256 派生 + ChaCha20-Poly1305 加解密。

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::consts::HKDF_INFO;
use crate::error::{Error, Result};

/// 双向会话密钥
pub struct SessionKeys {
    send: ChaCha20Poly1305,
    recv: ChaCha20Poly1305,
}

impl SessionKeys {
    /// 由 ECDH 共享秘密与双方临时公钥派生。
    /// salt = eph_initiator || eph_responder（固定顺序），输出 64 字节再按角色分配。
    pub fn derive(
        shared_secret: &[u8; 32],
        eph_pub_initiator: &[u8; 32],
        eph_pub_responder: &[u8; 32],
        is_initiator: bool,
    ) -> Result<Self> {
        let mut salt = [0u8; 64];
        salt[..32].copy_from_slice(eph_pub_initiator);
        salt[32..].copy_from_slice(eph_pub_responder);

        let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
        let mut okm = [0u8; 64];
        hkdf.expand(HKDF_INFO, &mut okm)
            .map_err(|_| Error::Crypto)?;

        let (send_key, recv_key) = if is_initiator {
            (&okm[..32], &okm[32..])
        } else {
            (&okm[32..], &okm[..32])
        };
        let send = ChaCha20Poly1305::new_from_slice(send_key).map_err(|_| Error::Crypto)?;
        let recv = ChaCha20Poly1305::new_from_slice(recv_key).map_err(|_| Error::Crypto)?;
        Ok(Self { send, recv })
    }

    /// 12 字节 nonce：前 4 字节全零，后 8 字节为计数器大端
    fn nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    /// 加密 DATA 载荷；`header_bytes` 作为 AEAD 附加数据
    pub fn seal(&self, counter: u64, header_bytes: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Nonce::from(Self::nonce(counter));
        self.send
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: header_bytes,
                },
            )
            .map_err(|_| Error::Crypto)
    }

    /// 解密 DATA 载荷
    pub fn open(
        &self,
        counter: u64,
        header_bytes: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let nonce = Nonce::from(Self::nonce(counter));
        self.recv
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: header_bytes,
                },
            )
            .map_err(|_| Error::Crypto)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initiator_and_responder_are_symmetric() {
        let shared = [9u8; 32];
        let eph_i = [1u8; 32];
        let eph_r = [2u8; 32];
        let initiator = SessionKeys::derive(&shared, &eph_i, &eph_r, true).unwrap();
        let responder = SessionKeys::derive(&shared, &eph_i, &eph_r, false).unwrap();
        let header = [0u8; 12];
        let sealed = initiator.seal(3, &header, b"hello ornova").unwrap();
        assert_eq!(
            responder.open(3, &header, &sealed).unwrap(),
            b"hello ornova"
        );
    }

    #[test]
    fn tampering_detected() {
        let shared = [9u8; 32];
        let keys = SessionKeys::derive(&shared, &[1u8; 32], &[2u8; 32], true).unwrap();
        let header = [0u8; 12];
        let mut sealed = keys.seal(0, &header, b"payload").unwrap();
        sealed[0] ^= 0xFF;
        assert!(keys.open(0, &header, &sealed).is_err());
    }

    #[test]
    fn wrong_counter_fails() {
        let shared = [9u8; 32];
        let initiator = SessionKeys::derive(&shared, &[1u8; 32], &[2u8; 32], true).unwrap();
        let responder = SessionKeys::derive(&shared, &[1u8; 32], &[2u8; 32], false).unwrap();
        let header = [0u8; 12];
        let sealed = initiator.seal(1, &header, b"x").unwrap();
        assert!(responder.open(2, &header, &sealed).is_err());
    }
}

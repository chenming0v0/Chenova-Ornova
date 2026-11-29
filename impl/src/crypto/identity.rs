// SPDX-License-Identifier: AGPL-3.0-or-later
//! 长期身份密钥（Ed25519）。

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::types::payload::Fingerprint;

/// 设备长期身份密钥
#[derive(Clone)]
pub struct IdentityKey {
    signing: SigningKey,
}

impl IdentityKey {
    /// 生成新身份（系统随机源）
    pub fn generate() -> Self {
        let seed: [u8; 32] = rand::random();
        Self::from_seed(&seed)
    }

    /// 从 32 字节种子恢复
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    pub fn seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub fn public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// 身份指纹：SHA-256(公钥) 前 16 字节
    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.public())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    pub fn verify(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
        let key = VerifyingKey::from_bytes(public).map_err(|_| Error::BadSignature)?;
        let sig = Signature::from_bytes(signature);
        key.verify_strict(message, &sig)
            .map_err(|_| Error::BadSignature)
    }
}

pub fn fingerprint_of(public: &[u8; 32]) -> Fingerprint {
    let digest = Sha256::digest(public);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

pub fn fingerprint_hex(public: &[u8; 32]) -> String {
    hex::encode(fingerprint_of(public))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let identity = IdentityKey::generate();
        let signature = identity.sign(b"ornova");
        IdentityKey::verify(&identity.public(), b"ornova", &signature).unwrap();
        assert!(IdentityKey::verify(&identity.public(), b"other", &signature).is_err());
    }

    #[test]
    fn from_seed_is_deterministic() {
        let a = IdentityKey::from_seed(&[7; 32]);
        let b = IdentityKey::from_seed(&[7; 32]);
        assert_eq!(a.public(), b.public());
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_ne!(a.public(), IdentityKey::from_seed(&[8; 32]).public());
    }

    #[test]
    fn fingerprint_is_16_bytes() {
        let identity = IdentityKey::generate();
        assert_eq!(identity.fingerprint().len(), 16);
        assert_eq!(fingerprint_hex(&identity.public()).len(), 32);
    }
}

// SPDX-License-Identifier: AGPL-3.0-or-later
//! X25519 临时密钥与会话共享秘密。

use x25519_dalek::{PublicKey, StaticSecret};

pub struct EphemeralKx {
    secret: StaticSecret,
    public: [u8; 32],
}

impl EphemeralKx {
    /// 生成临时密钥对（系统随机源）
    pub fn new() -> Self {
        Self::from_seed(&rand::random())
    }

    /// 从 32 字节种子构造（测试与确定性场景）
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let secret = StaticSecret::from(*seed);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }

    pub fn shared_secret(&self, peer: &[u8; 32]) -> [u8; 32] {
        let peer = PublicKey::from(*peer);
        self.secret.diffie_hellman(&peer).to_bytes()
    }
}

impl Default for EphemeralKx {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_share_secret() {
        let a = EphemeralKx::from_seed(&[1; 32]);
        let b = EphemeralKx::from_seed(&[2; 32]);
        assert_eq!(a.shared_secret(b.public()), b.shared_secret(a.public()));
    }

    #[test]
    fn different_peers_differ() {
        let a = EphemeralKx::from_seed(&[1; 32]);
        let b = EphemeralKx::from_seed(&[2; 32]);
        let c = EphemeralKx::from_seed(&[3; 32]);
        assert_ne!(a.shared_secret(b.public()), a.shared_secret(c.public()));
    }
}

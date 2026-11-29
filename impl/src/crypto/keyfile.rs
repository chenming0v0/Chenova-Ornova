// SPDX-License-Identifier: AGPL-3.0-or-later
//! `.ornkey` 用户密钥文件（可控导入/导出）。

use base64::Engine;

use crate::crypto::IdentityKey;
use crate::error::{Error, Result};

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// `.ornkey` JSON 结构
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct KeyFile {
    pub v: u8,
    pub kind: String,
    pub ed25519_pub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_seed: Option<String>,
    pub x25519_pub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

impl KeyFile {
    /// 从身份密钥构造（默认导出公钥与种子）
    pub fn from_identity(identity: &IdentityKey, x25519_pub: &[u8; 32]) -> Self {
        Self {
            v: 0,
            kind: "identity".to_string(),
            ed25519_pub: b64().encode(identity.public()),
            ed25519_seed: Some(b64().encode(identity.seed())),
            x25519_pub: b64().encode(x25519_pub),
            created_at: None,
        }
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let key_file: Self = serde_json::from_str(text)?;
        if key_file.v != 0 {
            return Err(Error::KeyFile("不支持的密钥文件版本"));
        }
        if key_file.kind != "identity" {
            return Err(Error::KeyFile("密钥类型必须为 identity"));
        }
        Ok(key_file)
    }

    /// 导入身份密钥（需要包含种子）
    pub fn import_identity(&self) -> Result<IdentityKey> {
        let seed_b64 = self
            .ed25519_seed
            .as_ref()
            .ok_or(Error::KeyFile("缺少 ed25519_seed，无法导入私钥"))?;
        let seed = b64().decode(seed_b64).map_err(|_| Error::Base64)?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| Error::KeyFile("ed25519_seed 必须为 32 字节"))?;
        Ok(IdentityKey::from_seed(&seed))
    }

    /// 导入 X25519 公钥
    pub fn import_x25519_pub(&self) -> Result<[u8; 32]> {
        let bytes = b64().decode(&self.x25519_pub).map_err(|_| Error::Base64)?;
        bytes
            .try_into()
            .map_err(|_| Error::KeyFile("x25519_pub 必须为 32 字节"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyfile_roundtrip() {
        let identity = IdentityKey::from_seed(&[3; 32]);
        let key_file = KeyFile::from_identity(&identity, &[4; 32]);
        let text = key_file.to_json().unwrap();
        let parsed = KeyFile::from_json(&text).unwrap();
        let imported = parsed.import_identity().unwrap();
        assert_eq!(imported.public(), identity.public());
        assert_eq!(parsed.import_x25519_pub().unwrap(), [4; 32]);
    }

    #[test]
    fn missing_seed_rejected() {
        let identity = IdentityKey::from_seed(&[3; 32]);
        let mut key_file = KeyFile::from_identity(&identity, &[4; 32]);
        key_file.ed25519_seed = None;
        assert!(key_file.import_identity().is_err());
    }

    #[test]
    fn wrong_version_rejected() {
        let mut key_file = KeyFile::from_identity(&IdentityKey::generate(), &[4; 32]);
        key_file.v = 9;
        let text = serde_json::to_string(&key_file).unwrap();
        assert!(KeyFile::from_json(&text).is_err());
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
use crate::transport::tls::TlsIdentity;
use crate::DeviceTransportIdentity;
use ed25519_dalek::{
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey},
    SigningKey, VerifyingKey,
};
use pkcs8::LineEnding;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

use crate::{Error, Result};

#[derive(Clone)]
pub struct Identity {
    key: Arc<SigningKey>,
    tls: Arc<Mutex<Option<Arc<TlsIdentity>>>>,
}

impl Identity {
    pub fn generate() -> Result<Self> {
        let seed = Zeroizing::new(random::<32>()?);
        Ok(Self::new(SigningKey::from_bytes(&seed)))
    }

    pub fn from_pkcs8_pem(text: &str) -> Result<Self> {
        if text.contains("BEGIN ENCRYPTED PRIVATE KEY") {
            return Err(Error::UnsupportedEncryptedKey);
        }
        SigningKey::from_pkcs8_pem(text)
            .map(Self::new)
            .map_err(|_| Error::InvalidInput)
    }

    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self> {
        SigningKey::from_pkcs8_der(bytes)
            .map(Self::new)
            .map_err(|_| Error::InvalidInput)
    }

    pub fn to_pkcs8_pem(&self) -> Result<String> {
        self.key
            .to_pkcs8_pem(LineEnding::LF)
            .map(|pem| pem.to_string())
            .map_err(|_| Error::InvalidInput)
    }

    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.key
            .to_pkcs8_der()
            .map(|der| Zeroizing::new(der.as_bytes().to_vec()))
            .map_err(|_| Error::InvalidInput)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn device_id(&self) -> String {
        hex(&device_id(&self.public_key()))
    }

    fn new(key: SigningKey) -> Self {
        Self {
            key: Arc::new(key),
            tls: Arc::new(Mutex::new(None)),
        }
    }
    pub(crate) fn tls_identity(&self) -> Result<Arc<TlsIdentity>> {
        let mut cached = self.tls.lock().map_err(|_| Error::Unavailable)?;
        if let Some(material) = cached.as_ref() {
            if time::OffsetDateTime::now_utc() < material.renew_at {
                return Ok(material.clone());
            }
        }
        let material = Arc::new(TlsIdentity::generate(self, cached.as_deref())?);
        *cached = Some(material.clone());
        Ok(material)
    }
    #[cfg(test)]
    pub(crate) fn with_test_tls(&self, material: TlsIdentity) -> Self {
        Self {
            key: self.key.clone(),
            tls: Arc::new(Mutex::new(Some(Arc::new(material)))),
        }
    }

    pub fn transport_identity(&self) -> Result<DeviceTransportIdentity> {
        Ok(self.tls_identity()?.metadata(self))
    }
}

pub fn import_public_pem(text: &str) -> Result<[u8; 32]> {
    VerifyingKey::from_public_key_pem(text)
        .map(|key| key.to_bytes())
        .map_err(|_| Error::InvalidInput)
}
pub fn import_public_der(bytes: &[u8]) -> Result<[u8; 32]> {
    VerifyingKey::from_public_key_der(bytes)
        .map(|key| key.to_bytes())
        .map_err(|_| Error::InvalidInput)
}
pub fn device_id(public: &[u8; 32]) -> [u8; 32] {
    Sha256::digest([b"ornova/device/v0\0".as_slice(), public].concat()).into()
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    Ok(bytes)
}
pub(crate) fn random_id() -> Result<[u8; 16]> {
    loop {
        let id = random()?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

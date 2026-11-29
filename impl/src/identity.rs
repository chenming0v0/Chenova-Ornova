// SPDX-License-Identifier: AGPL-3.0-only
use ed25519_dalek::{
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey},
    Signature, Signer, SigningKey, VerifyingKey,
};
use pkcs8::LineEnding;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result};

#[derive(Clone)]
pub struct Identity(SigningKey);

impl Identity {
    pub fn generate() -> Result<Self> {
        let seed = Zeroizing::new(random::<32>()?);
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    pub fn from_pkcs8_pem(text: &str) -> Result<Self> {
        if text.contains("BEGIN ENCRYPTED PRIVATE KEY") {
            return Err(Error::UnsupportedEncryptedKey);
        }
        SigningKey::from_pkcs8_pem(text)
            .map(Self)
            .map_err(|_| Error::InvalidInput)
    }

    pub fn from_pkcs8_der(bytes: &[u8]) -> Result<Self> {
        SigningKey::from_pkcs8_der(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidInput)
    }

    pub fn to_pkcs8_pem(&self) -> Result<String> {
        self.0
            .to_pkcs8_pem(LineEnding::LF)
            .map(|pem| pem.to_string())
            .map_err(|_| Error::InvalidInput)
    }

    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.0
            .to_pkcs8_der()
            .map(|der| Zeroizing::new(der.as_bytes().to_vec()))
            .map_err(|_| Error::InvalidInput)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub fn device_id(&self) -> String {
        hex(&device_id(&self.public_key()))
    }

    pub(crate) fn sign(&self, bytes: &[u8]) -> [u8; 64] {
        self.0.sign(bytes).to_bytes()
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
pub(crate) fn verify(public: &[u8; 32], data: &[u8], signature: &[u8]) -> Result<()> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| Error::Authentication)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::Authentication)?;
    key.verify_strict(data, &signature)
        .map_err(|_| Error::Authentication)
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

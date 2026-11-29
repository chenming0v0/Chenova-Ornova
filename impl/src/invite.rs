// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    identity::{device_id, random, random_id},
    Error, Identity, Result,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const PREFIX: &str = "ornova://invite/v0#";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub kind: String,
    pub family: u8,
    pub ip: IpAddr,
    pub port: u16,
}
impl Candidate {
    pub fn address(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    mode: String,
    context_id: String,
    responder_device_id: String,
    ed25519_public_key: String,
    admission_secret: String,
    expires_at: u64,
    candidates: Vec<Candidate>,
    versions: Vec<[u8; 2]>,
    suites: Vec<u16>,
    granted_features: u32,
}
impl Drop for Document {
    fn drop(&mut self) {
        self.admission_secret.zeroize();
    }
}

#[derive(Clone)]
pub struct Invitation {
    pub(crate) context: [u8; 16],
    pub(crate) responder: [u8; 32],
    pub(crate) secret: Zeroizing<[u8; 32]>,
    pub(crate) expires_at: u64,
    pub(crate) candidates: Vec<Candidate>,
}
impl Invitation {
    pub fn create(identity: &Identity, address: SocketAddr, lifetime: u64) -> Result<Self> {
        if lifetime == 0 || lifetime > 600 {
            return Err(Error::InvalidInput);
        }
        let invite = Self {
            context: random_id()?,
            responder: identity.public_key(),
            secret: Zeroizing::new(random()?),
            expires_at: unix_time()?
                .checked_add(lifetime)
                .ok_or(Error::InvalidInput)?,
            candidates: vec![Candidate {
                kind: "host".into(),
                family: if address.is_ipv4() { 4 } else { 6 },
                ip: address.ip(),
                port: address.port(),
            }],
        };
        invite.validate()?;
        Ok(invite)
    }
    pub fn from_uri(uri: &str) -> Result<Self> {
        if uri.len() > 4096 {
            return Err(Error::InvalidInput);
        }
        let encoded = uri.strip_prefix(PREFIX).ok_or(Error::InvalidInput)?;
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| Error::InvalidInput)?,
        );
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::InvalidInput)?;
        Self::from_json(text)
    }
    pub fn from_json(json: &str) -> Result<Self> {
        if json.len() > 3072 {
            return Err(Error::InvalidInput);
        }
        // 派生结构体反序列化拒绝重复字段，不经过会覆盖重复键的 Value。
        let doc: Document = serde_json::from_str(json).map_err(|_| Error::InvalidInput)?;
        if doc.schema != "ornova.invite.v0" || doc.mode != "direct" {
            return Err(Error::InvalidInput);
        }
        if doc.versions != [[0, 1]] {
            return Err(Error::UnsupportedVersion);
        }
        if doc.suites != [1] {
            return Err(Error::UnsupportedSuite);
        }
        if doc.granted_features != 1 {
            return Err(Error::MissingRequiredFeature);
        }
        let invite = Self {
            context: decode_array(&doc.context_id)?,
            responder: decode_array(&doc.ed25519_public_key)?,
            secret: Zeroizing::new(decode_array(&doc.admission_secret)?),
            expires_at: doc.expires_at,
            candidates: doc.candidates.clone(),
        };
        if decode_array::<32>(&doc.responder_device_id)? != device_id(&invite.responder) {
            return Err(Error::IdentityChanged);
        }
        invite.validate()?;
        Ok(invite)
    }
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        let doc = Document {
            schema: "ornova.invite.v0".into(),
            mode: "direct".into(),
            context_id: URL_SAFE_NO_PAD.encode(self.context),
            responder_device_id: URL_SAFE_NO_PAD.encode(device_id(&self.responder)),
            ed25519_public_key: URL_SAFE_NO_PAD.encode(self.responder),
            admission_secret: URL_SAFE_NO_PAD.encode(self.secret.as_slice()),
            expires_at: self.expires_at,
            candidates: self.candidates.clone(),
            versions: vec![[0, 1]],
            suites: vec![1],
            granted_features: 1,
        };
        serde_json::to_string(&doc).map_err(|_| Error::InvalidInput)
    }
    pub fn to_uri(&self) -> Result<String> {
        let json = Zeroizing::new(self.to_json()?);
        let uri = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(json.as_bytes()));
        if uri.len() > 4096 {
            return Err(Error::InvalidInput);
        }
        Ok(uri)
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.responder
    }
    pub fn context_id(&self) -> [u8; 16] {
        self.context
    }
    pub fn candidates(&self) -> &[Candidate] {
        &self.candidates
    }
    pub fn validate(&self) -> Result<()> {
        if unix_time()? >= self.expires_at {
            return Err(Error::InvitationExpired);
        }
        if self.context == [0; 16]
            || *self.secret == [0; 32]
            || self.candidates.is_empty()
            || self.candidates.len() > 8
        {
            return Err(Error::InvalidInput);
        }
        VerifyingKey::from_bytes(&self.responder).map_err(|_| Error::InvalidInput)?;
        for (index, candidate) in self.candidates.iter().enumerate() {
            if !matches!(candidate.kind.as_str(), "host" | "srflx")
                || candidate.family != if candidate.ip.is_ipv4() { 4 } else { 6 }
                || !valid_address(candidate.address())
                || self.candidates[..index]
                    .iter()
                    .any(|old| old.address() == candidate.address())
            {
                return Err(Error::InvalidInput);
            }
        }
        Ok(())
    }
    pub(crate) fn add_reflexive(&mut self, address: SocketAddr) -> Result<()> {
        if !valid_address(address) {
            return Err(Error::InvalidInput);
        }
        if self.candidates.iter().any(|c| c.address() == address) {
            return Ok(());
        }
        if self.candidates.len() >= 8 {
            return Err(Error::InvalidInput);
        }
        self.candidates.push(Candidate {
            kind: "srflx".into(),
            family: if address.is_ipv4() { 4 } else { 6 },
            ip: address.ip(),
            port: address.port(),
        });
        Ok(())
    }
}
pub(crate) fn valid_address(address: SocketAddr) -> bool {
    !address.ip().is_unspecified()
        && !address.ip().is_multicast()
        && address.port() != 0
        && !matches!(address.ip(), IpAddr::V6(ip) if ip.is_unicast_link_local())
        && address.ip() != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
}
pub fn unix_time() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Unavailable)
}
fn decode_array<const N: usize>(text: &str) -> Result<[u8; N]> {
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| Error::InvalidInput)?,
    );
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidInput)
}

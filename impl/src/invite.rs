// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    identity::{device_id, hex, random, random_id},
    DeviceTransportIdentity, Error, Grant, Identity, PeerTrust, Result,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

const PREFIX: &str = "ornova://invite/v1#";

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
    transport_profile: String,
    auth_mode: String,
    root_certificate_der: String,
    root_certificate_sha256: String,
    server_name: String,
    granted_features: Vec<String>,
}
impl Drop for Document {
    fn drop(&mut self) {
        self.admission_secret.zeroize();
    }
}

#[derive(Clone)]
pub struct Invitation {
    pub(crate) transport: DeviceTransportIdentity,
    pub(crate) auth_mode: String,
    pub(crate) grant: Grant,
    pub(crate) context: [u8; 16],
    pub(crate) responder: [u8; 32],
    pub(crate) secret: Zeroizing<[u8; 32]>,
    pub(crate) expires_at: u64,
    pub(crate) candidates: Vec<Candidate>,
}
impl Invitation {
    pub fn create(identity: &Identity, address: SocketAddr, lifetime: u64) -> Result<Self> {
        Self::create_with_grant(identity, address, lifetime, Grant::DiagnosticEcho)
    }
    pub fn create_with_grant(
        identity: &Identity,
        address: SocketAddr,
        lifetime: u64,
        grant: Grant,
    ) -> Result<Self> {
        if lifetime == 0 || lifetime > 600 {
            return Err(Error::InvalidInput);
        }
        let invite = Self {
            transport: identity.transport_identity()?,
            auth_mode: "enroll_then_mtls".into(),
            grant,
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
        if uri.len() > 24 * 1024 {
            return Err(Error::InvalidInput);
        }
        if uri.starts_with("ornova://invite/v0#") {
            return Err(Error::UnsupportedVersion);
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
        if json.len() > 16 * 1024 {
            return Err(Error::InvalidInput);
        }
        // 先识别历史版本；正式结构仍直接反序列化，拒绝重复字段。
        #[derive(Deserialize)]
        struct Version {
            schema: String,
        }
        let version: Version = serde_json::from_str(json).map_err(|_| Error::InvalidInput)?;
        if version.schema != "ornova.invite.v1" {
            return Err(Error::UnsupportedVersion);
        }
        let doc: Document = serde_json::from_str(json).map_err(|_| Error::InvalidInput)?;
        if doc.mode != "direct" {
            return Err(Error::InvalidInput);
        }
        if doc.transport_profile != crate::transport::PROFILE {
            return Err(Error::UnsupportedVersion);
        }
        if !matches!(doc.auth_mode.as_str(), "enroll_then_mtls" | "mtls") {
            return Err(Error::InvalidInput);
        }
        let grant = Grant::parse(&doc.granted_features)?;
        let invite = Self {
            transport: DeviceTransportIdentity {
                profile: doc.transport_profile.clone(),
                root_certificate_der: doc.root_certificate_der.clone(),
                root_certificate_sha256: doc.root_certificate_sha256.clone(),
                server_name: doc.server_name.clone(),
            },
            auth_mode: doc.auth_mode.clone(),
            grant,
            context: decode_array(&doc.context_id)?,
            responder: decode_array(&doc.ed25519_public_key)?,
            secret: Zeroizing::new(decode_array(&doc.admission_secret)?),
            expires_at: doc.expires_at,
            candidates: doc.candidates.clone(),
        };
        if doc.responder_device_id != hex(&device_id(&invite.responder)) {
            return Err(Error::IdentityChanged);
        }
        invite.validate()?;
        Ok(invite)
    }
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        let doc = Document {
            schema: "ornova.invite.v1".into(),
            mode: "direct".into(),
            context_id: URL_SAFE_NO_PAD.encode(self.context),
            responder_device_id: hex(&device_id(&self.responder)),
            ed25519_public_key: URL_SAFE_NO_PAD.encode(self.responder),
            admission_secret: URL_SAFE_NO_PAD.encode(self.secret.as_slice()),
            expires_at: self.expires_at,
            candidates: self.candidates.clone(),
            transport_profile: self.transport.profile.clone(),
            auth_mode: self.auth_mode.clone(),
            root_certificate_der: self.transport.root_certificate_der.clone(),
            root_certificate_sha256: self.transport.root_certificate_sha256.clone(),
            server_name: self.transport.server_name.clone(),
            granted_features: self.grant.features(),
        };
        serde_json::to_string(&doc).map_err(|_| Error::InvalidInput)
    }
    pub fn to_uri(&self) -> Result<String> {
        let json = Zeroizing::new(self.to_json()?);
        let uri = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(json.as_bytes()));
        if uri.len() > 24 * 1024 {
            return Err(Error::InvalidInput);
        }
        Ok(uri)
    }
    pub fn transport_identity(&self) -> &DeviceTransportIdentity {
        &self.transport
    }
    pub fn grant(&self) -> Grant {
        self.grant
    }
    pub fn auth_mode(&self) -> &str {
        &self.auth_mode
    }
    pub(crate) fn peer_trust(&self) -> Result<PeerTrust> {
        self.transport.peer_trust(self.responder)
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
        self.peer_trust()?;
        VerifyingKey::from_bytes(&self.responder).map_err(|_| Error::InvalidInput)?;
        for (index, candidate) in self.candidates.iter().enumerate() {
            if !matches!(candidate.kind.as_str(), "host" | "srflx" | "relay")
                || (candidate.kind == "relay"
                    && (self.grant != Grant::MediaSession
                        || self.auth_mode != "mtls"
                        || !candidate.ip.is_ipv4()))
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
pub(crate) fn decode_array<const N: usize>(text: &str) -> Result<[u8; N]> {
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

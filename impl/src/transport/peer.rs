// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    identity::{device_id, hex},
    Error, Result,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

pub const PROFILE: &str = "quic-v1-x509/1";
pub const MAX_ROOT: usize = 2048;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceTransportIdentity {
    pub profile: String,
    pub root_certificate_der: String,
    pub root_certificate_sha256: String,
    pub server_name: String,
}
impl DeviceTransportIdentity {
    pub fn peer_trust(&self, expected_public_key: [u8; 32]) -> Result<PeerTrust> {
        if self.profile != PROFILE {
            return Err(Error::UnsupportedVersion);
        }
        if self.root_certificate_der.len() > MAX_ROOT * 4 / 3 + 4 {
            return Err(Error::InvalidInput);
        }
        let der = URL_SAFE_NO_PAD
            .decode(&self.root_certificate_der)
            .map_err(|_| Error::InvalidInput)?;
        if self.root_certificate_sha256 != hex(&Sha256::digest(&der))
            || self.server_name != server_name(&expected_public_key)
        {
            return Err(Error::IdentityChanged);
        }
        PeerTrust::from_root(expected_public_key, &der)
    }
}

#[derive(Clone)]
pub struct PeerTrust {
    pub(crate) public_key: [u8; 32],
    pub(crate) root: CertificateDer<'static>,
    pub(crate) name: String,
}
impl PeerTrust {
    pub fn from_root(expected_public_key: [u8; 32], root_der: &[u8]) -> Result<Self> {
        if root_der.is_empty() || root_der.len() > MAX_ROOT {
            return Err(Error::InvalidInput);
        }
        let (rest, cert) = parse_x509_certificate(root_der).map_err(|_| Error::Authentication)?;
        let spki = cert.public_key();
        let ca = cert
            .basic_constraints()
            .map_err(|_| Error::Authentication)?
            .ok_or(Error::Authentication)?;
        let usage = cert
            .key_usage()
            .map_err(|_| Error::Authentication)?
            .ok_or(Error::Authentication)?;
        let expected_subject = hex(&device_id(&expected_public_key));
        let mut names = cert.subject().iter_common_name();
        if !rest.is_empty()
            || !cert.validity().is_valid()
            || spki.algorithm.algorithm.to_id_string() != "1.3.101.112"
            || spki.algorithm.parameters.is_some()
            || spki.subject_public_key.unused_bits != 0
            || spki.subject_public_key.data.as_ref() != expected_public_key
            || !ca.critical
            || !ca.value.ca
            || ca.value.path_len_constraint != Some(0)
            || !usage.value.key_cert_sign()
            || !usage.value.crl_sign()
            || cert.subject() != cert.issuer()
            || names.next().and_then(|n| n.as_str().ok()) != Some(expected_subject.as_str())
            || names.next().is_some()
        {
            return Err(Error::IdentityChanged);
        }
        let root = CertificateDer::from(root_der.to_vec());
        // 信任锚解析使用 rustls；后续完整链与签名验证仍由标准验证器完成。
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.clone()).map_err(|_| Error::Authentication)?;
        Ok(Self {
            public_key: expected_public_key,
            root,
            name: server_name(&expected_public_key),
        })
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
    pub fn server_name(&self) -> &str {
        &self.name
    }
    pub(crate) fn roots(&self) -> Result<rustls::RootCertStore> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(self.root.clone())
            .map_err(|_| Error::Authentication)?;
        Ok(roots)
    }
}
pub fn server_name(public: &[u8; 32]) -> String {
    let id = hex(&device_id(public));
    format!("d-{}.{}.devices.ornova.invalid", &id[..32], &id[32..])
}

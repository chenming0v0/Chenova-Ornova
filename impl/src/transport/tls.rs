// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    media_profile::STREAM_V2_ALPN,
    peer::{server_name, DeviceTransportIdentity, PeerTrust, PROFILE},
    Grant, MediaControlProfile,
};
use crate::{identity::hex, Error, Identity, Result, PROTOCOL};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use time::OffsetDateTime;

pub(crate) const ENROLL_ALPN: &[u8] = b"ornova-enroll/1";
pub(crate) struct TlsIdentity {
    pub(crate) root: CertificateDer<'static>,
    pub(crate) leaf: CertificateDer<'static>,
    pub(crate) key: PrivateKeyDer<'static>,
    pub(crate) renew_at: OffsetDateTime,
}
impl TlsIdentity {
    pub(crate) fn generate(identity: &Identity, previous: Option<&Self>) -> Result<Self> {
        let pkcs8 = identity.to_pkcs8_der()?;
        let root_key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(pkcs8.as_slice()),
            &PKCS_ED25519,
        )
        .map_err(|_| Error::InvalidInput)?;
        let now = OffsetDateTime::now_utc();
        let mut root =
            CertificateParams::new(Vec::<String>::new()).map_err(|_| Error::Unavailable)?;
        root.distinguished_name = DistinguishedName::new();
        root.distinguished_name
            .push(DnType::CommonName, identity.device_id());
        root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        root.not_before = now - time::Duration::minutes(5);
        root.not_after = now + time::Duration::days(3650);
        let root_der = match previous {
            Some(previous) => previous.root.clone(),
            None => root
                .self_signed(&root_key)
                .map_err(|_| Error::Unavailable)?
                .der()
                .clone(),
        };
        let issuer = Issuer::new(root, root_key);
        let leaf_key = KeyPair::generate_for(&PKCS_ED25519).map_err(|_| Error::Unavailable)?;
        let mut leaf = CertificateParams::new(vec![server_name(&identity.public_key())])
            .map_err(|_| Error::Unavailable)?;
        leaf.distinguished_name = DistinguishedName::new();
        leaf.distinguished_name
            .push(DnType::CommonName, identity.device_id());
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        leaf.not_before = now - time::Duration::minutes(5);
        leaf.not_after = now + time::Duration::days(30);
        let signed = leaf
            .signed_by(&leaf_key, &issuer)
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            root: root_der,
            leaf: signed.der().clone(),
            key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
            renew_at: now + time::Duration::days(29),
        })
    }
    pub(crate) fn metadata(&self, identity: &Identity) -> DeviceTransportIdentity {
        DeviceTransportIdentity {
            profile: PROFILE.into(),
            root_certificate_der: URL_SAFE_NO_PAD.encode(self.root.as_ref()),
            root_certificate_sha256: hex(&Sha256::digest(self.root.as_ref())),
            server_name: server_name(&identity.public_key()),
        }
    }
    fn chain(&self) -> Vec<CertificateDer<'static>> {
        vec![self.leaf.clone()]
    }
}
fn transport(media: bool) -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config.keep_alive_interval(Some(Duration::from_secs(15)));
    config.max_idle_timeout(Some(
        Duration::from_secs(60).try_into().expect("固定时限有效"),
    ));
    config.max_concurrent_bidi_streams(1u32.into());
    config.max_concurrent_uni_streams(0u32.into());
    config.stream_receive_window(64_000u32.into());
    config.receive_window(128_000u32.into());
    config.send_window(128_000);
    config.datagram_receive_buffer_size(None);
    if media {
        config.max_concurrent_bidi_streams(17u32.into());
        config.receive_window(1_048_576u32.into());
        config.send_window(1_048_576);
        config.datagram_receive_buffer_size(Some(64 * super::media::MEDIA_DATAGRAM_CAP));
        config.datagram_send_buffer_size(64 * super::media::MEDIA_DATAGRAM_CAP);
        config.initial_mtu(1200);
        config.min_mtu(1200);
        // 1452是IPv6普通1500路径的UDP载荷；只有探测确认后才能使用。
        let mut discovery = quinn::MtuDiscoveryConfig::default();
        discovery.upper_bound(super::media::MEDIA_DATAGRAM_CAP as u16);
        // 1400字节上游包加10字节封套接近边界，不能提前20字节停止探测。
        discovery.minimum_change(1);
        config.mtu_discovery_config(Some(discovery));
    }
    Arc::new(config)
}
#[cfg(test)]
pub(crate) fn client(
    identity: &Identity,
    peer: &PeerTrust,
    enrollment: bool,
) -> Result<quinn::ClientConfig> {
    client_with_grant(identity, peer, enrollment, super::Grant::DiagnosticEcho)
}
#[cfg(test)]
pub(crate) fn client_with_grant(
    identity: &Identity,
    peer: &PeerTrust,
    enrollment: bool,
    grant: Grant,
) -> Result<quinn::ClientConfig> {
    client_with_grant_profile(
        identity,
        peer,
        enrollment,
        grant,
        MediaControlProfile::Legacy,
    )
}
pub(crate) fn client_with_grant_profile(
    identity: &Identity,
    peer: &PeerTrust,
    enrollment: bool,
    grant: Grant,
    profile: MediaControlProfile,
) -> Result<quinn::ClientConfig> {
    let material = identity.tls_identity()?;
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| Error::Unavailable)?
    .with_root_certificates(peer.roots()?);
    let mut crypto = if enrollment {
        builder.with_no_client_auth()
    } else {
        builder
            .with_client_auth_cert(material.chain(), material.key.clone_key())
            .map_err(|_| Error::Authentication)?
    };
    crypto.alpn_protocols = protocols(enrollment, grant, profile);
    crypto.enable_early_data = false;
    crypto.resumption = rustls::client::Resumption::disabled();
    let mut config = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto).map_err(|_| Error::Unavailable)?,
    ));
    config.transport_config(transport(
        !enrollment && grant == super::Grant::MediaSession,
    ));
    Ok(config)
}
#[cfg(test)]
pub(crate) fn server(identity: &Identity, peer: Option<&PeerTrust>) -> Result<quinn::ServerConfig> {
    server_with_grant(identity, peer, super::Grant::DiagnosticEcho)
}
#[cfg(test)]
pub(crate) fn server_with_grant(
    identity: &Identity,
    peer: Option<&PeerTrust>,
    grant: Grant,
) -> Result<quinn::ServerConfig> {
    server_with_grant_profile(identity, peer, grant, MediaControlProfile::Legacy)
}
pub(crate) fn server_with_grant_profile(
    identity: &Identity,
    peer: Option<&PeerTrust>,
    grant: Grant,
    profile: MediaControlProfile,
) -> Result<quinn::ServerConfig> {
    let material = identity.tls_identity()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Unavailable)?;
    let builder = match peer {
        Some(peer) => builder.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(peer.roots()?),
                provider,
            )
            .build()
            .map_err(|_| Error::Authentication)?,
        ),
        None => builder.with_no_client_auth(),
    };
    let mut crypto = builder
        .with_single_cert(material.chain(), material.key.clone_key())
        .map_err(|_| Error::Authentication)?;
    crypto.alpn_protocols = protocols(peer.is_none(), grant, profile);
    crypto.max_early_data_size = 0;
    crypto.send_tls13_tickets = 0;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(crypto).map_err(|_| Error::Unavailable)?,
    ));
    config.transport_config(transport(
        peer.is_some() && grant == super::Grant::MediaSession,
    ));
    Ok(config)
}
fn protocols(enrollment: bool, grant: Grant, profile: MediaControlProfile) -> Vec<Vec<u8>> {
    if enrollment {
        vec![ENROLL_ALPN.to_vec()]
    } else if grant == Grant::MediaSession && profile == MediaControlProfile::StreamV2 {
        vec![STREAM_V2_ALPN.to_vec(), PROTOCOL.as_bytes().to_vec()]
    } else {
        vec![PROTOCOL.as_bytes().to_vec()]
    }
}
pub(crate) fn check_client_name(connection: &quinn::Connection, peer: &PeerTrust) -> Result<()> {
    let identity = connection.peer_identity().ok_or(Error::Authentication)?;
    let chain = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| Error::Authentication)?;
    let leaf = chain.first().ok_or(Error::Authentication)?;
    let parsed =
        rustls::server::ParsedCertificate::try_from(leaf).map_err(|_| Error::Authentication)?;
    let name = ServerName::try_from(peer.name.clone()).map_err(|_| Error::Authentication)?;
    rustls::client::verify_server_name(&parsed, &name).map_err(|_| Error::IdentityChanged)
}

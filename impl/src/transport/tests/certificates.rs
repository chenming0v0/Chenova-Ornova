// SPDX-License-Identifier: AGPL-3.0-only
use super::support::*;
use crate::{
    transport::{
        peer::server_name,
        tls::{self, TlsIdentity},
    },
    Identity, PROTOCOL,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{sync::Arc, time::Duration};

fn leaf(identity: &Identity, defect: &str) -> Identity {
    let key = identity.to_pkcs8_der().unwrap();
    let root_key = KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(key.as_slice()),
        &PKCS_ED25519,
    )
    .unwrap();
    let mut root = CertificateParams::new(Vec::<String>::new()).unwrap();
    root.distinguished_name = DistinguishedName::new();
    root.distinguished_name
        .push(DnType::CommonName, identity.device_id());
    root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let issuer = Issuer::new(root, root_key);
    let leaf_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let name = if defect == "san" {
        "wrong.devices.ornova.invalid".into()
    } else {
        server_name(&identity.public_key())
    };
    let mut params = CertificateParams::new(vec![name]).unwrap();
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = match defect {
        "server-eku" => vec![ExtendedKeyUsagePurpose::ClientAuth],
        "client-eku" => vec![ExtendedKeyUsagePurpose::ServerAuth],
        _ => vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ],
    };
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(30);
    if defect == "expired" {
        params.not_before = now - time::Duration::days(2);
        params.not_after = now - time::Duration::days(1);
    }
    if defect == "future" {
        params.not_before = now + time::Duration::days(1);
    }
    let cert = params.signed_by(&leaf_key, &issuer).unwrap();
    identity.with_test_tls(TlsIdentity {
        root: identity.tls_identity().unwrap().root.clone(),
        leaf: cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        renew_at: now + time::Duration::days(29),
    })
}
async fn tls_attempt(
    host: &Identity,
    client: &Identity,
    expected_host: &Identity,
    no_client: bool,
    old_alpn: bool,
) -> bool {
    let peer = trust(client);
    let server = endpoint(Some(tls::server(host, Some(&peer)).unwrap()));
    let sender = endpoint(None);
    let host_trust = trust(expected_host);
    let config = if no_client || old_alpn {
        let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(host_trust.roots().unwrap())
        .with_no_client_auth();
        crypto.alpn_protocols = vec![if old_alpn {
            b"ornova/0.1".to_vec()
        } else {
            PROTOCOL.as_bytes().to_vec()
        }];
        quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
        ))
    } else {
        tls::client(client, &host_trust, false).unwrap()
    };
    let connecting = sender
        .connect_with(config, server.local_addr().unwrap(), &host_trust.name)
        .unwrap();
    let accept = async {
        let connection = server.accept().await.unwrap().await.ok()?;
        tls::check_client_name(&connection, &peer).ok()?;
        Some(connection)
    };
    let result = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(connecting, accept)
    })
    .await;
    let accepted = matches!(&result, Ok((Ok(_), Some(_))));
    server.close(0u32.into(), b"test complete");
    sender.close(0u32.into(), b"test complete");
    accepted
}
#[test]
fn real_tls_rejects_invalid_server_and_client_certificates() {
    runtime().block_on(async {
        let host = Identity::generate().unwrap();
        let client = Identity::generate().unwrap();
        assert!(tls_attempt(&host, &client, &host, false, false).await);
        for defect in ["san", "expired", "future", "server-eku"] {
            assert!(
                !tls_attempt(&leaf(&host, defect), &client, &host, false, false).await,
                "server {defect}"
            );
        }
        for defect in ["san", "expired", "future", "client-eku"] {
            assert!(
                !tls_attempt(&host, &leaf(&client, defect), &host, false, false).await,
                "client {defect}"
            );
        }
        assert!(!tls_attempt(&host, &client, &Identity::generate().unwrap(), false, false).await);
        assert!(!tls_attempt(&host, &client, &host, true, false).await);
        assert!(!tls_attempt(&host, &client, &host, false, true).await);
        assert!(
            tls_attempt(
                &leaf(&host, "valid"),
                &leaf(&client, "valid"),
                &host,
                false,
                false
            )
            .await
        );
    });
}
#[test]
fn old_pkcs8_and_rotated_leaf_connect_without_identity_change() {
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    let legacy_key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let encoded = legacy_key.to_pkcs8_pem(pkcs8::LineEnding::LF).unwrap();
    let original =
        Identity::from_pkcs8_pem(include_str!("../../../tests/fixtures/legacy-ed25519.pem"))
            .unwrap();
    assert_eq!(
        Identity::from_pkcs8_pem(&encoded).unwrap().public_key(),
        original.public_key()
    );
    let restored = Identity::from_pkcs8_pem(&original.to_pkcs8_pem().unwrap()).unwrap();
    assert_eq!(original.public_key(), restored.public_key());
    runtime().block_on(async {
        assert!(
            tls_attempt(
                &restored,
                &Identity::generate().unwrap(),
                &original,
                false,
                false
            )
            .await
        );
    });
}
#[test]
fn certificate_private_key_mismatch_is_rejected() {
    let identity = Identity::generate().unwrap();
    let material = identity.tls_identity().unwrap();
    let other = Identity::generate().unwrap();
    let mismatch = identity.with_test_tls(TlsIdentity {
        root: material.root.clone(),
        leaf: material.leaf.clone(),
        key: other.tls_identity().unwrap().key.clone_key(),
        renew_at: time::OffsetDateTime::now_utc() + time::Duration::days(29),
    });
    assert!(tls::client(&mismatch, &trust(&other), false).is_err());
    assert!(tls::server(&mismatch, Some(&trust(&other))).is_err());
}

#[test]
fn cached_leaf_renewal_keeps_root_and_shared_identity() {
    let identity = Identity::generate().unwrap();
    let material = identity.tls_identity().unwrap();
    let renewed = identity.with_test_tls(TlsIdentity {
        root: material.root.clone(),
        leaf: material.leaf.clone(),
        key: material.key.clone_key(),
        renew_at: time::OffsetDateTime::now_utc() - time::Duration::seconds(1),
    });
    let clone = renewed.clone();
    let current = renewed.tls_identity().unwrap();
    assert_eq!(current.root, material.root);
    assert_ne!(current.leaf, material.leaf);
    assert_eq!(clone.tls_identity().unwrap().leaf, current.leaf);
    runtime().block_on(async {
        assert!(
            tls_attempt(
                &renewed,
                &Identity::generate().unwrap(),
                &identity,
                false,
                false
            )
            .await
        );
    });
}

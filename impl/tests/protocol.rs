// SPDX-License-Identifier: AGPL-3.0-only
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ornova::{Error, Identity, Invitation};
use std::time::Duration;

#[test]
fn legacy_pkcs8_identity_roundtrip_and_shared_certificates() {
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
    // 旧实现使用的 dalek PKCS#8 编码，固定种子仅为公开测试材料。
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let pem = key.to_pkcs8_pem(pkcs8::LineEnding::LF).unwrap();
    let original = Identity::from_pkcs8_pem(&pem).unwrap();
    assert_eq!(original.public_key(), key.verifying_key().to_bytes());
    let fixture = Identity::from_pkcs8_pem(include_str!("fixtures/legacy-ed25519.pem")).unwrap();
    assert_eq!(fixture.public_key(), original.public_key());
    fixture.transport_identity().unwrap();
    let restored = Identity::from_pkcs8_der(&original.to_pkcs8_der().unwrap()).unwrap();
    assert_eq!(original.public_key(), restored.public_key());
    assert_eq!(original.device_id(), restored.device_id());
    assert_eq!(original.device_id().len(), 64);
    let metadata = original.transport_identity().unwrap();
    let cloned = original.clone().transport_identity().unwrap();
    assert_eq!(metadata.root_certificate_der, cloned.root_certificate_der);
    metadata.peer_trust(original.public_key()).unwrap();
    restored
        .transport_identity()
        .unwrap()
        .peer_trust(original.public_key())
        .unwrap();
    assert!(Identity::from_pkcs8_pem("not PEM").is_err());
    assert!(matches!(
        Identity::from_pkcs8_pem("-----BEGIN ENCRYPTED PRIVATE KEY-----"),
        Err(Error::UnsupportedEncryptedKey)
    ));
    let public = key.verifying_key();
    assert_eq!(
        ornova::identity::import_public_der(public.to_public_key_der().unwrap().as_bytes())
            .unwrap(),
        original.public_key()
    );
}
#[test]
fn invitation_v1_strict_fields_root_hash_name_and_expiry() {
    let host = Identity::generate().unwrap();
    let invitation = Invitation::create(&host, "127.0.0.1:1234".parse().unwrap(), 600).unwrap();
    assert_eq!(
        Invitation::from_uri(&invitation.to_uri().unwrap())
            .unwrap()
            .public_key(),
        host.public_key()
    );
    let json = invitation.to_json().unwrap();
    assert!(matches!(
        Invitation::from_json(&json.replacen('{', "{\"schema\":\"ornova.invite.v1\",", 1)),
        Err(Error::InvalidInput)
    ));
    let original: serde_json::Value = serde_json::from_str(&json).unwrap();
    for (field, value) in [
        (
            "root_certificate_sha256",
            serde_json::json!("00".repeat(32)),
        ),
        ("server_name", serde_json::json!("evil.invalid")),
        ("responder_device_id", serde_json::json!("11".repeat(32))),
        (
            "ed25519_public_key",
            serde_json::json!(URL_SAFE_NO_PAD.encode(Identity::generate().unwrap().public_key())),
        ),
        ("unknown", serde_json::json!(true)),
        ("granted_features", serde_json::json!(["media"])),
        ("expires_at", serde_json::json!(1)),
    ] {
        let mut document = original.clone();
        document[field] = value;
        assert!(
            Invitation::from_json(&document.to_string()).is_err(),
            "{field}"
        );
    }
    assert!(matches!(
        Invitation::from_uri("ornova://invite/v0#anything"),
        Err(Error::UnsupportedVersion)
    ));
    assert!(matches!(
        Invitation::from_json("{\"schema\":\"ornova.invite.v0\"}"),
        Err(Error::UnsupportedVersion)
    ));
    assert!(ornova::DirectSession::connect_pinned(
        Identity::generate().unwrap(),
        &invitation.to_uri().unwrap(),
        Duration::from_millis(1),
        Some([9; 32])
    )
    .is_err());
}

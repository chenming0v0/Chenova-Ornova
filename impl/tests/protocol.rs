// SPDX-License-Identifier: AGPL-3.0-only
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ornova::{
    crypto::CipherState,
    handshake::{Initiator, Responder},
    identity::device_id,
    wire::{self, Header},
    Error, Identity, Invitation,
};
use std::{net::SocketAddr, time::Duration};

fn pair() -> (CipherState, CipherState) {
    let alice = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let invite = Invitation::create(&bob, "127.0.0.1:39000".parse().unwrap(), 600).unwrap();
    let initiator = Initiator::start(&alice, invite.clone(), [1; 16]).unwrap();
    let responder =
        Responder::receive_hello(&bob, &invite, initiator.hello(), Some(alice.public_key()))
            .unwrap();
    let finish = initiator.receive_hello(responder.hello()).unwrap();
    let (bob, h4) = responder.complete(finish.finish_packet()).unwrap();
    (finish.complete(&h4).unwrap(), bob)
}

#[test]
fn identity_import_and_wrong_key_type() {
    let original = Identity::generate().unwrap();
    let restored = Identity::from_pkcs8_pem(&original.to_pkcs8_pem().unwrap()).unwrap();
    assert_eq!(original.public_key(), restored.public_key());
    assert_eq!(original.device_id(), restored.device_id());
    assert_eq!(original.device_id().len(), 64);
    assert_eq!(
        Identity::from_pkcs8_der(&original.to_pkcs8_der().unwrap())
            .unwrap()
            .public_key(),
        original.public_key()
    );
    assert!(Identity::from_pkcs8_pem("not PEM").is_err());
    assert!(matches!(
        Identity::from_pkcs8_pem("-----BEGIN ENCRYPTED PRIVATE KEY-----"),
        Err(Error::UnsupportedEncryptedKey)
    ));
    let mut wrong = original.to_pkcs8_der().unwrap().to_vec();
    let oid = wrong
        .windows(3)
        .position(|v| v == [0x2b, 0x65, 0x70])
        .unwrap();
    wrong[oid + 2] = 0x6e;
    assert!(Identity::from_pkcs8_der(&wrong).is_err());
    let mut mismatch = original.to_pkcs8_der().unwrap().to_vec();
    let last = mismatch.len() - 1;
    mismatch[last] ^= 1;
    assert!(Identity::from_pkcs8_der(&mismatch).is_err());
    use ed25519_dalek::pkcs8::EncodePublicKey;
    let public = ed25519_dalek::VerifyingKey::from_bytes(&original.public_key()).unwrap();
    assert_eq!(
        ornova::identity::import_public_der(public.to_public_key_der().unwrap().as_bytes())
            .unwrap(),
        original.public_key()
    );
    assert_eq!(
        ornova::identity::import_public_pem(
            &public.to_public_key_pem(pkcs8::LineEnding::LF).unwrap()
        )
        .unwrap(),
        original.public_key()
    );
}

#[test]
fn invitation_expiry_duplicate_fields_and_identity_binding() {
    let bob = Identity::generate().unwrap();
    let invitation =
        Invitation::create(&bob, "127.0.0.1:1234".parse::<SocketAddr>().unwrap(), 600).unwrap();
    assert_eq!(
        Invitation::from_uri(&invitation.to_uri().unwrap())
            .unwrap()
            .public_key(),
        bob.public_key()
    );
    let json = invitation.to_json().unwrap();
    let duplicate = json.replacen('{', "{\"schema\":\"ornova.invite.v0\",", 1);
    assert!(matches!(
        Invitation::from_json(&duplicate),
        Err(Error::InvalidInput)
    ));
    let mut data: serde_json::Value = serde_json::from_str(&json).unwrap();
    data["expires_at"] = 1.into();
    assert!(matches!(
        Invitation::from_json(&data.to_string()),
        Err(Error::InvitationExpired)
    ));
    data = serde_json::from_str(&json).unwrap();
    data["responder_device_id"] = URL_SAFE_NO_PAD.encode([7; 32]).into();
    assert!(matches!(
        Invitation::from_json(&data.to_string()),
        Err(Error::IdentityChanged)
    ));
    assert_eq!(
        URL_SAFE_NO_PAD.encode(device_id(&bob.public_key())),
        serde_json::from_str::<serde_json::Value>(&json).unwrap()["responder_device_id"]
    );
}

#[test]
fn wire_lengths_versions_and_trailing_data() {
    let header = Header {
        kind: wire::DATA,
        encrypted: true,
        session_id: [1; 16],
        packet_no: 0x0102030405060708,
        payload_len: 16,
    };
    let bytes = header.encode().unwrap();
    assert_eq!(&bytes[32..40], &[1, 2, 3, 4, 5, 6, 7, 8]);
    let packet = [bytes.as_slice(), &[0; 16]].concat();
    assert_eq!(Header::parse(&packet).unwrap().0, header);
    for end in 0..packet.len() {
        assert!(Header::parse(&packet[..end]).is_err());
    }
    let mut invalid = packet.clone();
    invalid.push(0);
    assert!(Header::parse(&invalid).is_err());
    let mut invalid = packet.clone();
    invalid[4] = 1;
    assert!(matches!(
        Header::parse(&invalid),
        Err(Error::UnsupportedVersion)
    ));
    let mut invalid = packet;
    invalid[7] = 2;
    assert!(Header::parse(&invalid).is_err());
}

#[test]
fn wrong_identity_tampered_hellos_and_finish() {
    let alice = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let other = Identity::generate().unwrap();
    let invite = Invitation::create(&bob, "127.0.0.1:39000".parse().unwrap(), 600).unwrap();
    let client = Initiator::start(&alice, invite.clone(), [1; 16]).unwrap();
    assert!(matches!(
        Responder::receive_hello(&other, &invite, client.hello(), None),
        Err(Error::IdentityChanged)
    ));
    assert!(matches!(
        Responder::receive_hello(&bob, &invite, client.hello(), Some(other.public_key())),
        Err(Error::IdentityChanged)
    ));
    for offset in [40, 56, 120, 152, 184, 197, 198, 262] {
        let mut h1 = client.hello().to_vec();
        h1[offset] ^= 1;
        assert!(Responder::receive_hello(&bob, &invite, &h1, None).is_err());
    }
    let responder = Responder::receive_hello(&bob, &invite, client.hello(), None).unwrap();
    let mut h2 = responder.hello().to_vec();
    h2[80] ^= 1;
    assert!(client.validate_hello(&h2).is_err());
    let finish = client.receive_hello(responder.hello()).unwrap();
    let mut h3 = finish.finish_packet().to_vec();
    h3[45] ^= 1;
    assert!(responder.verify_finish(&h3).is_err());
    let (_, mut h4) = responder.complete(finish.finish_packet()).unwrap();
    h4[45] ^= 1;
    assert!(finish.complete(&h4).is_err());
}

#[test]
fn aead_tamper_replay_reorder_and_cross_session() {
    let (mut alice, mut bob) = pair();
    let first = alice.seal(wire::DATA, b"one").unwrap();
    let second = alice.seal(wire::DATA, b"two").unwrap();
    for offset in [6, 16, 32, 40, first.len() - 1] {
        let mut tampered = first.clone();
        tampered[offset] ^= 1;
        assert!(bob.open(&tampered).is_err());
    }
    assert_eq!(bob.open(&second).unwrap().1, b"two");
    assert_eq!(bob.open(&first).unwrap().1, b"one");
    assert!(matches!(bob.open(&first), Err(Error::Replay)));
    let reply = bob.seal(wire::DATA, b"return").unwrap();
    assert_eq!(alice.open(&reply).unwrap().1, b"return");
    let (_, mut another) = pair();
    assert!(another.open(&second).is_err());
    let stale = alice.seal(wire::DATA, b"stale").unwrap();
    for _ in 0..65 {
        let packet = alice.seal(wire::PING, &[1; 16]).unwrap();
        bob.open(&packet).unwrap();
    }
    assert!(matches!(bob.open(&stale), Err(Error::Replay)));
    assert!(alice.seal(wire::DATA, &[0; 1145]).is_err());
    let max = alice.seal(wire::DATA, &[0; 1144]).unwrap();
    assert_eq!(max.len(), 1200);
    assert_eq!(bob.open(&max).unwrap().1.len(), 1144);
}

#[test]
fn caller_pin_rejected_before_network() {
    let alice = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let invite = Invitation::create(&bob, "127.0.0.1:39000".parse().unwrap(), 600).unwrap();
    assert!(matches!(
        ornova::DirectSession::connect_pinned(
            alice,
            &invite.to_uri().unwrap(),
            Duration::from_millis(1),
            Some([9; 32])
        ),
        Err(Error::IdentityChanged)
    ));
}

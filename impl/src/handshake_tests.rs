// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::invite::{unix_time, Candidate};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

struct FixedRng(u8);
impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        u32::from_be_bytes([self.0; 4])
    }
    fn next_u64(&mut self) -> u64 {
        u64::from_be_bytes([self.0; 8])
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(self.0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for FixedRng {}
fn vector(name: &str) -> Vec<u8> {
    let json: serde_json::Value =
        serde_json::from_str(include_str!("../../spec/vectors/v0.json")).unwrap();
    json[name]
        .as_str()
        .unwrap()
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
fn identity(seed: u8) -> Identity {
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    Identity::from_pkcs8_der(key.to_pkcs8_der().unwrap().as_bytes()).unwrap()
}
fn invitation() -> Invitation {
    Invitation {
        context: [6; 16],
        responder: identity(2).public_key(),
        secret: Zeroizing::new([5; 32]),
        expires_at: unix_time().unwrap() + 600,
        candidates: vec![Candidate {
            kind: "host".into(),
            family: 4,
            ip: "127.0.0.1".parse().unwrap(),
            port: 39000,
        }],
    }
}
#[test]
fn independent_golden_transcript_keys_finish_and_data() {
    let initiator = Initiator {
        invite: invitation(),
        session: [7; 16],
        ephemeral: EphemeralSecret::random_from_rng(FixedRng(3)),
        h1: vector("h1"),
    };
    let finish = initiator.receive_hello(&vector("h2")).unwrap();
    assert_eq!(finish.transcript.as_slice(), vector("transcript"));
    assert_eq!(finish.finish_packet(), vector("h3"));
    let mut cipher = finish.complete(&vector("h4")).unwrap();
    assert_eq!(
        cipher.seal(wire::DATA, b"golden diagnostic").unwrap(),
        vector("data_i2r")
    );
    let responder = Responder::receive_hello(
        &identity(2),
        &invitation(),
        &vector("h1"),
        Some(identity(1).public_key()),
    )
    .unwrap();
    let client = Initiator {
        invite: invitation(),
        session: [7; 16],
        ephemeral: EphemeralSecret::random_from_rng(FixedRng(3)),
        h1: vector("h1"),
    };
    let finish = client.receive_hello(responder.hello()).unwrap();
    let (_, h4) = responder.complete(finish.finish_packet()).unwrap();
    finish.complete(&h4).unwrap();
}
#[test]
fn authenticated_invalid_signature_zero_dh_and_features_rejected() {
    let invite = invitation();
    for (offset, expected) in [
        (198, "authentication_failed"),
        (194, "missing_required_feature"),
        (184, "unsupported_version"),
    ] {
        let mut h1 = vector("h1");
        h1[offset] ^= 1;
        let end = h1.len() - 32;
        let tag = mac(&invite.secret, &[b"ornova/h1-admit/v0\0", &h1[..end]]);
        h1[end..].copy_from_slice(&tag);
        let error = Responder::receive_hello(&identity(2), &invite, &h1, None)
            .err()
            .unwrap();
        assert_eq!(error.code(), expected);
    }
    let mut h1 = vector("h1");
    h1[152..184].fill(0);
    let sig = identity(1).sign(&[b"ornova/h1/v0\0".as_slice(), &h1[..198]].concat());
    h1[198..262].copy_from_slice(&sig);
    let tag = mac(&invite.secret, &[b"ornova/h1-admit/v0\0", &h1[..262]]);
    h1[262..].copy_from_slice(&tag);
    assert!(matches!(
        Responder::receive_hello(&identity(2), &invite, &h1, None),
        Err(Error::Authentication)
    ));
}

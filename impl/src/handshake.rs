// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    crypto::{hash, mac, verify_mac, CipherState, SessionKeys},
    identity::{random, verify},
    invite::Invitation,
    wire::{self, Header, HEADER_LEN},
    Error, Identity, Result,
};
use rand_core::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey};

const U1_LEN: usize = 158;
const U2_LEN: usize = 104;

pub struct Initiator {
    invite: Invitation,
    session: [u8; 16],
    ephemeral: EphemeralSecret,
    h1: Vec<u8>,
}
pub struct InitiatorFinish {
    session: [u8; 16],
    keys: SessionKeys,
    transcript: [u8; 32],
    h3: Vec<u8>,
}
pub struct Responder {
    session: [u8; 16],
    peer: [u8; 32],
    h1: Vec<u8>,
    h2: Vec<u8>,
    transcript: [u8; 32],
    keys: SessionKeys,
}

impl Initiator {
    pub fn start(identity: &Identity, invite: Invitation, session: [u8; 16]) -> Result<Self> {
        invite.validate()?;
        let ephemeral = EphemeralSecret::random_from_rng(OsRng);
        let mut h1 = wire::plain(wire::CLIENT_HELLO, session, U1_LEN + 96)?;
        h1.extend_from_slice(&invite.context);
        h1.extend_from_slice(&identity.public_key());
        h1.extend_from_slice(&invite.responder);
        h1.extend_from_slice(&random::<32>()?);
        h1.extend_from_slice(PublicKey::from(&ephemeral).as_bytes());
        h1.extend_from_slice(&[1, 0, 1, 1, 0, 1]);
        h1.extend_from_slice(&1u32.to_be_bytes());
        h1.extend_from_slice(&1u32.to_be_bytes());
        let signature = identity.sign(&[b"ornova/h1/v0\0".as_slice(), &h1].concat());
        h1.extend_from_slice(&signature);
        let tag = mac(&invite.secret, &[b"ornova/h1-admit/v0\0", &h1]);
        h1.extend_from_slice(&tag);
        Ok(Self {
            invite,
            session,
            ephemeral,
            h1,
        })
    }
    pub fn hello(&self) -> &[u8] {
        &self.h1
    }
    pub fn receive_hello(self, h2: &[u8]) -> Result<InitiatorFinish> {
        self.validate_hello(h2)?;
        let (_, body) = Header::parse(h2)?;
        let peer = PublicKey::from(<[u8; 32]>::try_from(&body[64..96]).unwrap());
        let shared = self.ephemeral.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(Error::Authentication);
        }
        let transcript = hash(&[b"ornova/transcript/v0\0", &self.h1, h2]);
        let keys = SessionKeys::derive(shared.as_bytes(), &transcript, true)?;
        let h3 = keys.finish(wire::CLIENT_FINISH, self.session, &transcript)?;
        Ok(InitiatorFinish {
            session: self.session,
            keys,
            transcript,
            h3,
        })
    }
    pub fn validate_hello(&self, h2: &[u8]) -> Result<()> {
        self.invite.validate()?;
        let (header, body) = Header::parse(h2)?;
        if header.kind != wire::SERVER_HELLO
            || header.encrypted
            || header.session_id != self.session
            || body.len() != U2_LEN + 96
        {
            return Err(Error::Authentication);
        }
        verify_mac(
            &self.invite.secret,
            &[b"ornova/h2-admit/v0\0", &h2[..h2.len() - 32]],
            &h2[h2.len() - 32..],
        )?;
        if body[..32] != hash(&[&self.h1]) {
            return Err(Error::Authentication);
        }
        if body[96..98] != [0, 1] {
            return Err(Error::UnsupportedVersion);
        }
        if body[98..100] != [0, 1] {
            return Err(Error::UnsupportedSuite);
        }
        if body[100..104] != 1u32.to_be_bytes() {
            return Err(Error::MissingRequiredFeature);
        }
        verify(
            &self.invite.responder,
            &[
                b"ornova/h2/v0\0".as_slice(),
                &self.h1,
                &h2[..HEADER_LEN + U2_LEN],
            ]
            .concat(),
            &body[U2_LEN..U2_LEN + 64],
        )
    }
}
impl InitiatorFinish {
    pub fn finish_packet(&self) -> &[u8] {
        &self.h3
    }
    pub fn verify_finish(&self, h4: &[u8]) -> Result<()> {
        self.keys
            .verify_finish(h4, wire::SERVER_FINISH, self.session, &self.transcript)
    }
    pub fn complete(self, h4: &[u8]) -> Result<CipherState> {
        self.verify_finish(h4)?;
        Ok(CipherState::new(self.keys, self.session))
    }
}
impl Responder {
    pub fn receive_hello(
        identity: &Identity,
        invite: &Invitation,
        h1: &[u8],
        expected_peer: Option<[u8; 32]>,
    ) -> Result<Self> {
        invite.validate()?;
        let (header, body) = Header::parse(h1)?;
        if header.kind != wire::CLIENT_HELLO
            || header.encrypted
            || body.len() != U1_LEN + 96
            || body[..16] != invite.context
        {
            return Err(Error::Authentication);
        }
        verify_mac(
            &invite.secret,
            &[b"ornova/h1-admit/v0\0", &h1[..h1.len() - 32]],
            &h1[h1.len() - 32..],
        )?;
        let peer: [u8; 32] = body[16..48].try_into().unwrap();
        if body[48..80] != identity.public_key()
            || identity.public_key() != invite.responder
            || expected_peer.is_some_and(|expected| expected != peer)
        {
            return Err(Error::IdentityChanged);
        }
        if body[144..147] != [1, 0, 1] {
            return Err(Error::UnsupportedVersion);
        }
        if body[147..150] != [1, 0, 1] {
            return Err(Error::UnsupportedSuite);
        }
        if body[150..154] != 1u32.to_be_bytes() || body[154..158] != 1u32.to_be_bytes() {
            return Err(Error::MissingRequiredFeature);
        }
        verify(
            &peer,
            &[b"ornova/h1/v0\0".as_slice(), &h1[..HEADER_LEN + U1_LEN]].concat(),
            &body[U1_LEN..U1_LEN + 64],
        )?;
        let ephemeral = EphemeralSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&ephemeral);
        let shared = ephemeral.diffie_hellman(&PublicKey::from(
            <[u8; 32]>::try_from(&body[112..144]).unwrap(),
        ));
        if !shared.was_contributory() {
            return Err(Error::Authentication);
        }
        let mut h2 = wire::plain(wire::SERVER_HELLO, header.session_id, U2_LEN + 96)?;
        h2.extend_from_slice(&hash(&[h1]));
        h2.extend_from_slice(&random::<32>()?);
        h2.extend_from_slice(public.as_bytes());
        h2.extend_from_slice(&[0, 1, 0, 1]);
        h2.extend_from_slice(&1u32.to_be_bytes());
        let signature = identity.sign(&[b"ornova/h2/v0\0".as_slice(), h1, &h2].concat());
        h2.extend_from_slice(&signature);
        let tag = mac(&invite.secret, &[b"ornova/h2-admit/v0\0", &h2]);
        h2.extend_from_slice(&tag);
        let transcript = hash(&[b"ornova/transcript/v0\0", h1, &h2]);
        let keys = SessionKeys::derive(shared.as_bytes(), &transcript, false)?;
        Ok(Self {
            session: header.session_id,
            peer,
            h1: h1.to_vec(),
            h2,
            transcript,
            keys,
        })
    }
    pub fn original_hello(&self) -> &[u8] {
        &self.h1
    }
    pub fn hello(&self) -> &[u8] {
        &self.h2
    }
    pub fn peer_public_key(&self) -> [u8; 32] {
        self.peer
    }
    pub fn session_id(&self) -> [u8; 16] {
        self.session
    }
    pub fn verify_finish(&self, h3: &[u8]) -> Result<()> {
        self.keys
            .verify_finish(h3, wire::CLIENT_FINISH, self.session, &self.transcript)
    }
    pub fn complete(self, h3: &[u8]) -> Result<(CipherState, Vec<u8>)> {
        self.verify_finish(h3)?;
        let h4 = self
            .keys
            .finish(wire::SERVER_FINISH, self.session, &self.transcript)?;
        Ok((CipherState::new(self.keys, self.session), h4))
    }
}

#[cfg(test)]
#[path = "handshake_tests.rs"]
mod tests;

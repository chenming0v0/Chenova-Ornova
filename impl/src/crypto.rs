// SPDX-License-Identifier: AGPL-3.0-only
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit, Nonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    replay::ReplayWindow,
    wire::{Header, HEADER_LEN, MAX_DATAGRAM},
    Error, Result,
};

pub const PACKET_LIMIT: u64 = 1 << 32;

pub(crate) fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}
pub(crate) fn mac(secret: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC accepts 32 bytes");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}
pub(crate) fn verify_mac(secret: &[u8; 32], parts: &[&[u8]], expected: &[u8]) -> Result<()> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("HMAC accepts 32 bytes");
    for part in parts {
        mac.update(part);
    }
    mac.verify_slice(expected)
        .map_err(|_| Error::Authentication)
}

pub struct SessionKeys {
    tx: Zeroizing<[u8; 32]>,
    rx: Zeroizing<[u8; 32]>,
    tx_prefix: [u8; 4],
    rx_prefix: [u8; 4],
}
impl SessionKeys {
    pub(crate) fn derive(
        shared: &[u8; 32],
        transcript: &[u8; 32],
        initiator: bool,
    ) -> Result<Self> {
        let hkdf = Hkdf::<Sha256>::new(Some(transcript), shared);
        let mut i2r = Zeroizing::new([0; 32]);
        let mut r2i = Zeroizing::new([0; 32]);
        let mut ni = [0; 4];
        let mut nr = [0; 4];
        for (domain, output) in [
            (b"ornova/key/i2r/v0\0".as_slice(), i2r.as_mut_slice()),
            (b"ornova/key/r2i/v0\0".as_slice(), r2i.as_mut_slice()),
            (b"ornova/nonce/i2r/v0\0".as_slice(), ni.as_mut_slice()),
            (b"ornova/nonce/r2i/v0\0".as_slice(), nr.as_mut_slice()),
        ] {
            hkdf.expand(&[domain, transcript].concat(), output)
                .map_err(|_| Error::Authentication)?;
        }
        let (tx, rx, tx_prefix, rx_prefix) = if initiator {
            (i2r, r2i, ni, nr)
        } else {
            (r2i, i2r, nr, ni)
        };
        Ok(Self {
            tx,
            rx,
            tx_prefix,
            rx_prefix,
        })
    }
    fn seal(&self, header: Header, plaintext: &[u8]) -> Result<Vec<u8>> {
        let aad = header.encode()?;
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.tx_prefix);
        nonce[4..].copy_from_slice(&header.packet_no.to_be_bytes());
        let cipher = ChaCha20Poly1305::new_from_slice(self.tx.as_slice())
            .map_err(|_| Error::Authentication)?;
        let body = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Authentication)?;
        Ok([aad.as_slice(), &body].concat())
    }
    fn open(&self, header: Header, packet: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.rx_prefix);
        nonce[4..].copy_from_slice(&header.packet_no.to_be_bytes());
        let cipher = ChaCha20Poly1305::new_from_slice(self.rx.as_slice())
            .map_err(|_| Error::Authentication)?;
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &packet[HEADER_LEN..],
                    aad: &packet[..HEADER_LEN],
                },
            )
            .map_err(|_| Error::Authentication)
    }
    pub(crate) fn finish(
        &self,
        kind: u8,
        session: [u8; 16],
        transcript: &[u8; 32],
    ) -> Result<Vec<u8>> {
        self.seal(
            Header {
                kind,
                encrypted: true,
                session_id: session,
                packet_no: 0,
                payload_len: 48,
            },
            transcript,
        )
    }
    pub(crate) fn verify_finish(
        &self,
        packet: &[u8],
        kind: u8,
        session: [u8; 16],
        transcript: &[u8; 32],
    ) -> Result<()> {
        let (header, _) = Header::parse(packet)?;
        if !header.encrypted
            || header.kind != kind
            || header.packet_no != 0
            || header.session_id != session
        {
            return Err(Error::Authentication);
        }
        if self.open(header, packet)?.as_slice() != transcript {
            return Err(Error::Authentication);
        }
        Ok(())
    }
}

pub struct CipherState {
    keys: SessionKeys,
    session: [u8; 16],
    next_tx: u64,
    replay: ReplayWindow,
}
impl CipherState {
    pub(crate) fn new(keys: SessionKeys, session: [u8; 16]) -> Self {
        let mut replay = ReplayWindow::default();
        replay.commit(0);
        Self {
            keys,
            session,
            next_tx: 1,
            replay,
        }
    }
    pub fn seal(&mut self, kind: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.next_tx >= PACKET_LIMIT {
            return Err(Error::SessionExpired);
        }
        if plaintext.len() > MAX_DATAGRAM - HEADER_LEN - 16 {
            return Err(Error::DatagramTooLarge);
        }
        let header = Header {
            kind,
            encrypted: true,
            session_id: self.session,
            packet_no: self.next_tx,
            payload_len: (plaintext.len() + 16) as u16,
        };
        let packet = self.keys.seal(header, plaintext)?;
        self.next_tx += 1;
        Ok(packet)
    }
    pub fn open(&mut self, packet: &[u8]) -> Result<(u8, Vec<u8>)> {
        let (header, _) = Header::parse(packet)?;
        if !header.encrypted || header.session_id != self.session {
            return Err(Error::Authentication);
        }
        if header.packet_no >= PACKET_LIMIT {
            return Err(Error::SessionExpired);
        }
        if !self.replay.permits(header.packet_no) {
            return Err(Error::Replay);
        }
        let plaintext = self.keys.open(header, packet)?;
        self.replay.commit(header.packet_no);
        Ok((header.kind, plaintext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packet_limit_never_wraps_and_direction_keys_differ() {
        let keys = SessionKeys::derive(&[1; 32], &[2; 32], true).unwrap();
        assert_ne!(keys.tx, keys.rx);
        assert_ne!(keys.tx_prefix, keys.rx_prefix);
        let mut state = CipherState::new(keys, [3; 16]);
        state.next_tx = PACKET_LIMIT - 1;
        state.seal(crate::wire::DATA, b"last").unwrap();
        assert!(matches!(
            state.seal(crate::wire::DATA, b"overflow"),
            Err(Error::SessionExpired)
        ));
    }
}

// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    grant::{diagnostic_features, is_diagnostic},
    PeerTrust,
};
use crate::{invite::decode_array, Error, Invitation, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollRequest {
    pub context_id: String,
    pub admission_secret: String,
    pub client_identity_key: String,
    pub client_root_der: String,
    pub request_id: String,
    #[serde(default = "diagnostic_features", skip_serializing_if = "is_diagnostic")]
    pub requested_features: Vec<String>,
}
impl Drop for EnrollRequest {
    fn drop(&mut self) {
        self.admission_secret.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollAccepted {
    pub context_id: String,
    pub request_id: String,
    pub next_alpn: String,
    #[serde(default = "diagnostic_features", skip_serializing_if = "is_diagnostic")]
    pub granted_features: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Authorize {
    pub context_id: String,
    pub admission_secret: String,
    pub session_id: String,
    pub requested_features: Vec<String>,
}
impl Drop for Authorize {
    fn drop(&mut self) {
        self.admission_secret.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Authorized {
    pub session_id: String,
    pub peer_device_id: String,
    pub granted_features: Vec<String>,
}

pub(crate) enum State {
    Available,
    Reserved(Box<Reservation>),
    Consumed,
}
pub(crate) struct Reservation {
    peer: PeerTrust,
    request: EnrollRequest,
    connection: usize,
}
pub(crate) struct Admission {
    pub invite: Invitation,
    pub expected: Option<[u8; 32]>,
    pub trusted: Option<PeerTrust>,
    pub state: State,
}
impl Admission {
    fn credentials(&self, context: &str, secret: &str) -> Result<()> {
        self.invite.validate()?;
        if decode_array::<16>(context)? != self.invite.context
            || decode_array::<32>(secret)? != *self.invite.secret
        {
            return Err(Error::AuthorizationDenied);
        }
        Ok(())
    }
    pub fn reserve(
        &mut self,
        request: EnrollRequest,
        connection: usize,
    ) -> Result<(PeerTrust, EnrollAccepted)> {
        self.credentials(&request.context_id, &request.admission_secret)?;
        if request.requested_features != self.invite.grant().features() {
            return Err(Error::AuthorizationDenied);
        }
        if self.invite.auth_mode() != "enroll_then_mtls" {
            return Err(Error::InvalidState);
        }
        if decode_array::<16>(&request.request_id)? == [0; 16] {
            return Err(Error::InvalidInput);
        }
        let key = decode_array(&request.client_identity_key)?;
        if self.expected.is_some_and(|expected| expected != key) {
            return Err(Error::IdentityChanged);
        }
        if request.client_root_der.len() > 2736 {
            return Err(Error::InvalidInput);
        }
        let der = URL_SAFE_NO_PAD
            .decode(&request.client_root_der)
            .map_err(|_| Error::InvalidInput)?;
        let peer = PeerTrust::from_root(key, &der)?;
        let reply = EnrollAccepted {
            context_id: request.context_id.clone(),
            request_id: request.request_id.clone(),
            next_alpn: crate::PROTOCOL.into(),
            granted_features: self.invite.grant().features(),
        };
        match &self.state {
            State::Available => {
                self.state = State::Reserved(Box::new(Reservation {
                    peer: peer.clone(),
                    request,
                    connection,
                }))
            }
            State::Reserved(old) if old.request == request && old.connection == connection => {}
            _ => return Err(Error::InvitationUsed),
        }
        Ok((peer, reply))
    }
    pub fn peer(&self) -> Result<PeerTrust> {
        match &self.state {
            State::Reserved(reservation) => Ok(reservation.peer.clone()),
            State::Available => self.trusted.clone().ok_or(Error::AuthorizationDenied),
            State::Consumed => Err(Error::InvitationUsed),
        }
    }
    pub fn consume(&mut self, request: &Authorize, peer: &PeerTrust) -> Result<[u8; 16]> {
        self.credentials(&request.context_id, &request.admission_secret)?;
        if request.requested_features != self.invite.grant().features() {
            return Err(Error::AuthorizationDenied);
        }
        let session = decode_array(&request.session_id)?;
        if session == [0; 16] {
            return Err(Error::InvalidInput);
        }
        let expected = self.peer()?;
        if expected.public_key != peer.public_key || expected.root != peer.root {
            return Err(Error::IdentityChanged);
        }
        self.state = State::Consumed;
        Ok(session)
    }
}

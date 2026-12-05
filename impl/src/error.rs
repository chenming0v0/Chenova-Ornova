// SPDX-License-Identifier: AGPL-3.0-only
use std::{fmt, io};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Cancelled,
    InvitationUsed,
    InvalidState,
    AuthorizationDenied,
    InvalidInput,
    IdentityChanged,
    InvitationExpired,
    Authentication,
    UnsupportedVersion,
    UnsupportedMessage,
    UnsupportedEncryptedKey,
    MissingRequiredFeature,
    DatagramTooLarge,
    HandshakeTimeout,
    PunchTimeout,
    StunTimeout,
    DiscoveryDeadline,
    UnsupportedStunAuth,
    UnsupportedStunRedirect,
    StunError(u16),
    SessionExpired,
    Closed,
    Unavailable,
    Timeout,
    Io(io::Error),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::InvitationUsed => "invitation_used",
            Self::InvalidState => "invalid_state",
            Self::AuthorizationDenied => "authorization_denied",
            Self::InvalidInput | Self::DatagramTooLarge => "invalid_input",
            Self::IdentityChanged => "identity_changed",
            Self::InvitationExpired => "invitation_expired",
            Self::Authentication => "authentication_failed",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UnsupportedMessage => "unsupported",
            Self::UnsupportedEncryptedKey => "unsupported_encrypted_key",
            Self::MissingRequiredFeature => "missing_required_feature",
            Self::HandshakeTimeout => "handshake_timeout",
            Self::PunchTimeout => "punch_timeout",
            Self::StunTimeout => "stun_timeout",
            Self::DiscoveryDeadline => "discovery_deadline",
            Self::UnsupportedStunAuth => "unsupported_stun_auth",
            Self::UnsupportedStunRedirect => "unsupported_stun_redirect",
            Self::StunError(_) => "stun_error",
            Self::SessionExpired => "session_expired",
            Self::Closed => "closed",
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::Io(_) => "io",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            _ => Self::Io(error),
        }
    }
}

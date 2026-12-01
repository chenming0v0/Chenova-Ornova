// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]

mod candidates;
pub mod error;
pub mod identity;
pub mod invite;
mod io;
pub mod stun;
pub mod transport;

pub use error::{Error, Result};
pub use identity::Identity;
pub use invite::Invitation;
pub use transport::{
    CancelHandle, DeviceTransportIdentity, DirectListener, DirectSession, Grant, MediaAcceptor,
    MediaControlProfile, MediaDatagrams, MediaRecvStream, MediaSendStream, MediaSession,
    MediaStream, PeerTrust,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "ornova/0.2";
pub const TRANSPORT: &str = "quic-v1";
pub const MAX_MESSAGE: usize = 512;

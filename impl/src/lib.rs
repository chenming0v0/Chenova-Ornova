// SPDX-License-Identifier: AGPL-3.0-only
#![forbid(unsafe_code)]

pub mod crypto;
pub mod error;
pub mod handshake;
pub mod identity;
pub mod invite;
pub mod punch;
pub mod replay;
pub mod stun;
pub mod transport;
pub mod wire;

pub use error::{Error, Result};
pub use identity::Identity;
pub use invite::Invitation;
pub use transport::{DirectListener, DirectSession};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL: &str = "ornova/0.1";
pub const MAX_MESSAGE: usize = 512;

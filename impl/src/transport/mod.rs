// SPDX-License-Identifier: AGPL-3.0-only
mod connect;
mod listener;
mod session;

pub use listener::DirectListener;
pub use session::DirectSession;

use crate::{Error, Result};
use std::{
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

pub(crate) const RETRIES_MS: [u64; 5] = [0, 500, 1500, 3500, 7500];
pub(crate) fn deadline(timeout: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .ok_or(Error::InvalidInput)
}
pub(crate) fn receive(
    socket: &UdpSocket,
    end: Instant,
    buffer: &mut [u8],
) -> Result<(usize, SocketAddr)> {
    let remaining = end.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(Error::Timeout);
    }
    socket.set_read_timeout(Some(remaining.min(Duration::from_millis(50))))?;
    match socket.recv_from(buffer) {
        Err(error) if crate::wire::discard_receive_error(&error) => Err(Error::Timeout),
        result => result.map_err(Into::into),
    }
}
pub(crate) fn send(socket: &UdpSocket, peer: SocketAddr, bytes: &[u8]) -> Result<()> {
    if socket.send_to(bytes, peer)? != bytes.len() {
        return Err(Error::Unavailable);
    }
    Ok(())
}

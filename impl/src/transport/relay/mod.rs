// SPDX-License-Identifier: AGPL-3.0-only
//! 标准TURN只承载已加密QUIC UDP，业务权限继续由现有mTLS和媒体租约执行。
mod allocation;
mod lease;
mod queue;
mod session;
mod wire;

use crate::{Error, Result};
pub use allocation::TurnAllocation;
pub use lease::AllocationLease;
use std::{net::SocketAddr, time::Instant};
use zeroize::Zeroizing;

pub const MAX_QUIC_UDP: usize = 1452;
pub const CHANNEL_HEADER: usize = 4;
pub const INDICATION_OVERHEAD_IPV4: usize = 44;

/// 只能由已登录、已验证的实例凭据响应构造；不得序列化或记录Debug。
pub struct TurnConfig {
    pub server: SocketAddr,
    pub bind: SocketAddr,
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub realm: String,
    pub credential_deadline: Instant,
    pub session_deadline: Instant,
    pub max_peer_udp_payload: usize,
    pub relay_dont_fragment: bool,
}
impl TurnConfig {
    pub(super) fn validate(&self) -> Result<()> {
        if !self.server.is_ipv4()
            || !self.bind.is_ipv4()
            || !crate::invite::valid_address(self.server)
            || self.username.is_empty()
            || self.password.is_empty()
            || self.realm.is_empty()
            || self.username.len() > 512
            || self.password.len() > 512
            || Instant::now() >= self.credential_deadline
            || Instant::now() >= self.session_deadline
        {
            return Err(Error::InvalidInput);
        }
        if self.max_peer_udp_payload < MAX_QUIC_UDP || !self.relay_dont_fragment {
            return Err(Error::DatagramTooLarge);
        }
        Ok(())
    }
}

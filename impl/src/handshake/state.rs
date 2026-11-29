// SPDX-License-Identifier: AGPL-3.0-or-later
//! 握手状态与角色定义。

use crate::types::ByeReason;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// 会话握手状态机（spec 03 §2）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeState {
    Idle,
    HelloSent,
    HelloAcked,
    KxSent,
    KxConfirmed,
    Established,
    Failed(ByeReason),
}

impl HandshakeState {
    pub fn is_established(self) -> bool {
        matches!(self, Self::Established)
    }

    pub fn is_failed(self) -> bool {
        matches!(self, Self::Failed(_))
    }

    pub fn is_terminal(self) -> bool {
        self.is_established() || self.is_failed()
    }

    /// 该状态是否等待对端报文（决定是否套握手超时）
    pub fn waits_for_peer(self) -> bool {
        matches!(self, Self::HelloSent | Self::HelloAcked | Self::KxSent)
    }
}

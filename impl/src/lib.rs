// SPDX-License-Identifier: AGPL-3.0-or-later
//! 辰转星（Ornova）P2P 协议 v0 的纯逻辑实现。
//!
//! 本 crate 不包含任何网络 IO 与异步运行时：报文收发由上层（Oreach engine /
//! Onexus server）负责，这里只提供线格式编解码、密钥协商、握手状态机与发现报文。

pub mod codec;
pub mod consts;
pub mod crypto;
pub mod discovery;
pub mod error;
pub mod handshake;
pub mod types;

pub use consts::{MAGIC, PROTOCOL_VERSION};
pub use error::{Error, Result};

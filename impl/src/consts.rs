// SPDX-License-Identifier: AGPL-3.0-or-later
//! 协议常量（与 spec/ 文档一一对应）。

/// 报文魔数：`ORN\x01`
pub const MAGIC: [u8; 4] = [0x4F, 0x52, 0x4E, 0x01];

/// 当前协议版本
pub const PROTOCOL_VERSION: u8 = 0;

/// UDP 单个报文载荷上限（保守取 IPv6 最小 MTU 1280 - 头开销）
pub const MAX_PAYLOAD: usize = 1416;

/// 握手单步超时
pub const STEP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// 握手单步最大重试次数
pub const STEP_RETRIES: u8 = 3;

/// 会话心跳间隔
pub const HEARTBEAT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// 心跳判死阈值
pub const HEARTBEAT_DEAD: std::time::Duration = std::time::Duration::from_secs(30);

/// HKDF 派生 info 标签
pub const HKDF_INFO: &[u8] = b"ornova-session-v0";

/// transcript 域分隔标签
pub const TRANSCRIPT_DOMAIN: &[u8] = b"ornova-t0";

/// 局域网发现端口
pub const DISCOVERY_PORT: u16 = 47832;

/// 局域网发现广播间隔
pub const DISCOVERY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// 信令：单设备候选地址上限（与 openapi `maxItems` 一致）
pub const MAX_CANDIDATES: usize = 16;

/// 信令：注册票据有效期（秒）
pub const TICKET_TTL_SECS: u64 = 300;

/// 空 AEAD 附加数据长度（报文头）
pub const HEADER_LEN: usize = 12;

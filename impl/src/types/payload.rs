// SPDX-License-Identifier: AGPL-3.0-or-later
//! 各报文载荷与信令 JSON 类型。

use sha2::{Digest, Sha256};

/// 设备身份指纹：SHA-256(公钥) 前 16 字节
pub type Fingerprint = [u8; 16];

pub fn fingerprint_of(public: &[u8; 32]) -> Fingerprint {
    let digest = Sha256::digest(public);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// HELLO 载荷：版本区间 + 完整身份公钥 + 会话内临时编号
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloPayload {
    pub min_version: u8,
    pub max_version: u8,
    pub identity_pub: [u8; 32],
    pub ephemeral_id: u32,
}

impl HelloPayload {
    pub const LEN: usize = 38;

    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.identity_pub)
    }
}

/// HELLO_ACK 载荷：协商版本 + 响应方身份公钥 + 临时编号
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloAckPayload {
    pub agreed_version: u8,
    pub identity_pub: [u8; 32],
    pub ephemeral_id: u32,
}

impl HelloAckPayload {
    pub const LEN: usize = 37;

    pub fn fingerprint(&self) -> Fingerprint {
        fingerprint_of(&self.identity_pub)
    }
}

/// KX 载荷：临时 X25519 公钥 + 发送方对 transcript 的签名
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KxPayload {
    pub ephemeral_pub: [u8; 32],
    pub signature: [u8; 64],
}

impl KxPayload {
    pub const LEN: usize = 96;
}

/// KX_CONFIRM 载荷：响应方临时公钥 + 响应方签名
pub type KxConfirmPayload = KxPayload;

/// BYE 原因码
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ByeReason {
    VersionMismatch = 0x01,
    Timeout = 0x02,
    BadSignature = 0x03,
    FingerprintMismatch = 0x04,
    FragmentUnsupported = 0x05,
    Shutdown = 0x06,
}

impl ByeReason {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0x01 => Self::VersionMismatch,
            0x02 => Self::Timeout,
            0x03 => Self::BadSignature,
            0x04 => Self::FingerprintMismatch,
            0x05 => Self::FragmentUnsupported,
            0x06 => Self::Shutdown,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::VersionMismatch => "版本不兼容",
            Self::Timeout => "握手超时",
            Self::BadSignature => "签名校验失败",
            Self::FingerprintMismatch => "对端指纹不符",
            Self::FragmentUnsupported => "不支持分片",
            Self::Shutdown => "主动关闭",
        }
    }
}

/// BYE 载荷
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByePayload {
    pub reason: ByeReason,
}

/// 发现 ACK 载荷（复用 JSON 结构，便于扩展）
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BeaconAck {
    pub name: String,
    pub fingerprint: String,
    pub port: u16,
}

/// 信令：注册请求
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RegisterRequest {
    pub device_id: String,
    pub ed25519_pub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub udp_port: u16,
}

/// 信令：注册响应
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RegisterResponse {
    pub ticket: String,
    pub expires_in: u64,
    pub observed_addr: String,
    pub server_time: String,
}

/// 信令：寻址请求
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AddressRequest {
    pub ticket: String,
    pub target_device_id: String,
}

/// 信令：设备信息
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub ed25519_pub: String,
    pub candidates: Vec<String>,
}

/// 信令：寻址响应
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AddressResponse {
    pub target: DeviceInfo,
}

/// 信令：候选地址上报
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CandidateRequest {
    pub ticket: String,
    pub candidates: Vec<String>,
}

/// 信令：会话登记
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SessionRequest {
    pub ticket: String,
    pub peer_device_id: String,
    pub session_id: String,
}

/// 信令：会话登记响应
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SessionResponse {
    pub ok: bool,
}

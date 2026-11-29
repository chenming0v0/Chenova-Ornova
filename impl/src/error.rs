// SPDX-License-Identifier: AGPL-3.0-or-later
//! 协议错误类型。

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("报文过短：需要至少 {0} 字节")]
    TooShort(usize),
    #[error("魔数不匹配")]
    BadMagic,
    #[error("不支持的协议版本：{0}")]
    UnsupportedVersion(u8),
    #[error("未知报文类型：0x{0:02X}")]
    UnknownMsgType(u8),
    #[error("载荷长度不符：头部声明 {declared}，实际 {actual}")]
    LengthMismatch { declared: usize, actual: usize },
    #[error("载荷超过上限：{0} > {1}")]
    PayloadTooLarge(usize, usize),
    #[error("载荷格式错误：{0}")]
    BadPayload(&'static str),
    #[error("签名校验失败")]
    BadSignature,
    #[error("状态机错误：{0}")]
    State(&'static str),
    #[error("加解密失败")]
    Crypto,
    #[error("JSON 序列化/反序列化失败：{0}")]
    Json(#[from] serde_json::Error),
    #[error("Base64 解码失败")]
    Base64,
    #[error("密钥文件格式错误：{0}")]
    KeyFile(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

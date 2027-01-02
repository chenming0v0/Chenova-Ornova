// SPDX-License-Identifier: AGPL-3.0-only
use super::Grant;
use crate::{Error, Result, PROTOCOL};

pub(super) const STREAM_V2_ALPN: &[u8] = b"oreach-media-control/2";

/// 媒体控制协议的本端支持范围；会话 getter 返回 TLS 实际协商结果。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MediaControlProfile {
    #[default]
    Legacy,
    /// 仅供已装配 Oreach v2 控制协议的媒体调用显式选择，允许回退 Legacy。
    StreamV2,
}
impl MediaControlProfile {
    pub(super) fn negotiated(connection: &quinn::Connection, grant: Grant) -> Result<Self> {
        let data = connection.handshake_data().ok_or(Error::Authentication)?;
        let data = data
            .downcast::<quinn::crypto::rustls::HandshakeData>()
            .map_err(|_| Error::Authentication)?;
        match data.protocol.as_deref() {
            Some(protocol) if protocol == PROTOCOL.as_bytes() => Ok(Self::Legacy),
            Some(STREAM_V2_ALPN) if grant == Grant::MediaSession => Ok(Self::StreamV2),
            _ => Err(Error::Authentication),
        }
    }
}

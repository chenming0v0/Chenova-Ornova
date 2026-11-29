// SPDX-License-Identifier: AGPL-3.0-only
pub(crate) fn discard_receive_error(error: &std::io::Error) -> bool {
    // Windows 截断数据报或异步 ICMP 错误不终止标准 STUN 发现。
    matches!(error.raw_os_error(), Some(10040 | 10054))
        || matches!(error.kind(), std::io::ErrorKind::Interrupted)
}

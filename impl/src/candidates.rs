// SPDX-License-Identifier: AGPL-3.0-only
//! 仅发送标准 STUN Binding Indication；成功与身份由 QUIC/TLS 和业务授权确认。
use std::{
    net::{SocketAddr, UdpSocket},
    time::Duration,
};

pub(crate) async fn indications(socket: Option<UdpSocket>, candidates: Vec<SocketAddr>) {
    let Some(socket) = socket else {
        return;
    };
    if candidates.is_empty() {
        return;
    }
    // 每 250ms 轮转一个目的地址，共 32 包；从不读取或修改共享 socket 属性。
    for index in 0..32 {
        if let Ok(id) = crate::identity::random() {
            let packet = crate::stun::encode_binding_indication(id);
            let _ = socket.send_to(&packet, candidates[index % candidates.len().min(4)]);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

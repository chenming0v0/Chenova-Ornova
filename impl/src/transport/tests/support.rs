// SPDX-License-Identifier: AGPL-3.0-only
use crate::{transport::PeerTrust, Identity};
use std::{net::UdpSocket, sync::Arc};

pub fn endpoint(config: Option<quinn::ServerConfig>) -> quinn::Endpoint {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        config,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}
pub fn trust(identity: &Identity) -> PeerTrust {
    identity
        .transport_identity()
        .unwrap()
        .peer_trust(identity.public_key())
        .unwrap()
}
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

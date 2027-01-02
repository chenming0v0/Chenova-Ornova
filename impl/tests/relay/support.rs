// SPDX-License-Identifier: AGPL-3.0-only
use ornova::{
    transport::relay::{TurnAllocation, TurnConfig, MAX_QUIC_UDP},
    CancelHandle, DirectSession, Grant, Identity, Invitation, MediaControlProfile, MediaSession,
    MediaStream,
};
use std::{
    net::{SocketAddr, UdpSocket},
    thread,
    time::{Duration, Instant},
};
pub const WAIT: Duration = Duration::from_secs(12);
pub fn cloud() {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
}
pub fn config(seconds: u64) -> TurnConfig {
    cloud();
    TurnConfig {
        server: std::env::var("ORNOVA_TEST_TURN").unwrap().parse().unwrap(),
        bind: "127.0.0.1:0".parse().unwrap(),
        username: "relay87".to_owned().into(),
        password: std::env::var("ORNOVA_TEST_TURN_PASSWORD").unwrap().into(),
        realm: "ornova-test".into(),
        credential_deadline: Instant::now() + Duration::from_secs(60),
        session_deadline: Instant::now() + Duration::from_secs(seconds),
        max_peer_udp_payload: MAX_QUIC_UDP,
        relay_dont_fragment: true,
    }
}
pub fn allocation(seconds: u64) -> TurnAllocation {
    TurnAllocation::allocate(config(seconds), CancelHandle::new(), WAIT).unwrap()
}
pub fn invitation(host: &Identity, address: SocketAddr) -> Invitation {
    let invite = Invitation::create_with_grant(host, address, 60, Grant::MediaSession).unwrap();
    let mut document: serde_json::Value = serde_json::from_str(&invite.to_json().unwrap()).unwrap();
    document["auth_mode"] = "mtls".into();
    document["candidates"][0]["kind"] = "relay".into();
    Invitation::from_json(&document.to_string()).unwrap()
}
pub fn pair(seconds: u64) -> (DirectSession, DirectSession, [SocketAddr; 2]) {
    pair_with_profiles(seconds, None, None)
}
pub fn pair_with_profiles(
    seconds: u64,
    host_profile: Option<MediaControlProfile>,
    client_profile: Option<MediaControlProfile>,
) -> (DirectSession, DirectSession, [SocketAddr; 2]) {
    let a = allocation(seconds);
    let b = allocation(seconds);
    let addresses = [a.local_addr(), b.local_addr()];
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let invite = invitation(&host, addresses[0]);
    let trust = client
        .transport_identity()
        .unwrap()
        .peer_trust(client.public_key())
        .unwrap();
    let host_key = host.public_key();
    let host_invite = invite.clone();
    let incoming = thread::spawn(move || {
        match host_profile {
            Some(profile) => {
                a.accept_with_profile(host, host_invite, trust, addresses[1], WAIT, profile)
            }
            None => a.accept(host, host_invite, trust, addresses[1], WAIT),
        }
        .unwrap()
    });
    let c = match client_profile {
        Some(profile) => b.connect_with_profile(
            client,
            invite,
            addresses[0],
            [0x87; 16],
            host_key,
            WAIT,
            profile,
        ),
        None => b.connect(client, invite, addresses[0], [0x87; 16], host_key, WAIT),
    }
    .unwrap();
    let h = incoming.join().unwrap();
    assert!(h.is_relay() && c.is_relay());
    assert_eq!(h.local_addr().unwrap(), addresses[0]);
    assert_eq!(c.local_addr().unwrap(), addresses[1]);
    assert!(h.rtt() > Duration::ZERO && c.rtt() > Duration::ZERO);
    (h, c, addresses)
}
pub fn wait(mut condition: impl FnMut() -> bool, timeout: Duration) {
    let end = Instant::now() + timeout;
    while !condition() {
        assert!(Instant::now() < end, "云端条件超时");
        thread::sleep(Duration::from_millis(20));
    }
}
pub fn capacity(session: &MediaSession) {
    wait(|| session.max_datagram_size().unwrap() >= 1410, WAIT);
}
pub fn released(address: SocketAddr) {
    wait(|| UdpSocket::bind(address).is_ok(), Duration::from_secs(4));
}
pub fn read(stream: &mut MediaStream, size: usize) -> Vec<u8> {
    let mut value = Vec::new();
    while value.len() < size {
        value.extend(stream.read(WAIT).unwrap().unwrap());
    }
    assert_eq!(value.len(), size);
    value
}

// SPDX-License-Identifier: AGPL-3.0-only
mod support;
use ornova::{
    CancelHandle, DirectListener, DirectSession, Grant, Identity, transport::relay::TurnAllocation,
};
use std::{
    thread,
    time::{Duration, Instant},
};
use support::*;

#[test]
fn turn_two_mtls_identities_bidirectional_stream_and_1400_media() {
    let (mut h, mut c, addresses) = pair(60);
    let host = h.media().unwrap();
    let client = c.media().unwrap();
    capacity(&host);
    capacity(&client);
    let mut at_host = host.take_datagrams().unwrap();
    let mut at_client = client.take_datagrams().unwrap();
    client.send_datagram(&[]).unwrap();
    assert!(at_host.read_datagram(WAIT).unwrap().is_empty());
    host.send_datagram(&[]).unwrap();
    assert!(at_client.read_datagram(WAIT).unwrap().is_empty());
    for size in [1320, 1400] {
        // 包含生产媒体10字节封套预算；逐字节验证完整UDP包，不切片。
        let packet: Vec<u8> = (0..size + 10).map(|i| (i % 251) as u8).collect();
        client.send_datagram(&packet).unwrap();
        assert_eq!(at_host.read_datagram(WAIT).unwrap(), packet);
        host.send_datagram(&packet).unwrap();
        assert_eq!(at_client.read_datagram(WAIT).unwrap(), packet);
    }
    let mut accept = host.take_acceptor().unwrap();
    let mut outgoing = client.open_bi(WAIT).unwrap();
    outgoing.write(b"client-stream-87").unwrap();
    outgoing.finish().unwrap();
    let mut incoming = accept.accept_bi(WAIT).unwrap();
    assert_eq!(read(&mut incoming, 16), b"client-stream-87");
    assert!(incoming.read(WAIT).unwrap().is_none());
    incoming.write(b"host-stream-87").unwrap();
    incoming.finish().unwrap();
    assert_eq!(read(&mut outgoing, 14), b"host-stream-87");
    assert!(outgoing.read(WAIT).unwrap().is_none());
    h.close().unwrap();
    c.close().unwrap();
    for address in addresses {
        released(address);
    }
}
#[test]
fn turn_rejects_insufficient_peer_mtu_and_fragmenting_relay() {
    cloud();
    let mut undersized = config(30);
    undersized.max_peer_udp_payload -= 1;
    assert!(TurnAllocation::allocate(undersized, CancelHandle::new(), WAIT).is_err());

    let mut fragmenting = config(30);
    fragmenting.relay_dont_fragment = false;
    assert!(TurnAllocation::allocate(fragmenting, CancelHandle::new(), WAIT).is_err());
}

#[test]
fn turn_credentials_and_business_deadlines_fail_closed() {
    let mut bad = config(30);
    bad.password = "incorrect-password".to_owned().into();
    assert!(TurnAllocation::allocate(bad, CancelHandle::new(), WAIT).is_err());
    let mut expired = config(30);
    expired.credential_deadline = Instant::now();
    assert!(TurnAllocation::allocate(expired, CancelHandle::new(), WAIT).is_err());
    let short = allocation(2);
    let lease = short.lease();
    let cancel = short.cancel_handle();
    let address = short.local_addr();
    wait(|| cancel.is_cancelled(), Duration::from_secs(4));
    assert!(
        lease
            .confirm_until(Instant::now() + Duration::from_secs(60))
            .is_err()
    );
    drop(short);
    released(address);
}
#[test]
fn turn_cancellation_and_drop_release_allocation() {
    let a = allocation(30);
    let address = a.local_addr();
    a.cancel_handle().cancel();
    drop(a);
    released(address);
    let b = allocation(30);
    let address = b.local_addr();
    drop(b);
    released(address);
}
#[test]
fn turn_wrong_peer_cannot_enter_quic_even_with_same_identity() {
    let a = allocation(30);
    let b = allocation(30);
    let other = allocation(30);
    let addresses = [a.local_addr(), b.local_addr(), other.local_addr()];
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let invite = invitation(&host, addresses[0]);
    let host_key = host.public_key();
    let trust = client
        .transport_identity()
        .unwrap()
        .peer_trust(client.public_key())
        .unwrap();
    let h_invite = invite.clone();
    let pending =
        thread::spawn(move || a.accept(host, h_invite, trust, addresses[1], WAIT).unwrap());
    assert!(
        other
            .connect(
                client.clone(),
                invite.clone(),
                addresses[0],
                [0x87; 16],
                host_key,
                Duration::from_secs(2)
            )
            .is_err()
    );
    let mut c = b
        .connect(client, invite, addresses[0], [0x87; 16], host_key, WAIT)
        .unwrap();
    let mut h = pending.join().unwrap();
    c.send(b"correct-peer").unwrap();
    assert_eq!(h.recv(WAIT).unwrap(), b"correct-peer");
    h.close().unwrap();
    c.close().unwrap();
}
#[test]
fn turn_refresh_survives_credential_window_without_extending_media() {
    // 云端coturn将本用例的分配上限缩至60秒；业务租约仍为100秒。
    let a = allocation(100);
    let b = allocation(100);
    let a_addr = a.local_addr();
    let b_addr = b.local_addr();
    let a_cancel = a.cancel_handle();
    let b_cancel = b.cancel_handle();
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let invite = invitation(&host, a_addr);
    let key = host.public_key();
    let trust = client
        .transport_identity()
        .unwrap()
        .peer_trust(client.public_key())
        .unwrap();
    let h_invite = invite.clone();
    let pending = thread::spawn(move || a.accept(host, h_invite, trust, b_addr, WAIT).unwrap());
    let c = b
        .connect(client, invite, a_addr, [0x87; 16], key, WAIT)
        .unwrap()
        .into_media()
        .unwrap();
    let h = pending.join().unwrap().into_media().unwrap();
    let mut incoming = h.take_datagrams().unwrap();
    let started = Instant::now();
    // 越过云端60秒Allocation上限后仍传输；100秒业务期限不靠TURN Refresh延长。
    while started.elapsed() < Duration::from_secs(70) {
        c.send_datagram(b"real-turn-refresh").unwrap();
        assert_eq!(incoming.read_datagram(WAIT).unwrap(), b"real-turn-refresh");
        thread::sleep(Duration::from_secs(1));
    }
    wait(
        || a_cancel.is_cancelled() && b_cancel.is_cancelled(),
        Duration::from_secs(40),
    );
    assert!(c.send_datagram(b"expired").is_err());
    h.close().unwrap();
    c.close().unwrap();
    released(a_addr);
    released(b_addr);
}
#[test]
fn turn_server_loss_closes_quic_and_bridge() {
    let (mut h, mut c, _) = pair(100);
    let pid = std::env::var("ORNOVA_TEST_TURN_PID").unwrap();
    assert!(
        std::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    wait(
        || h.cancel_handle().is_cancelled() && c.cancel_handle().is_cancelled(),
        Duration::from_secs(75),
    );
    h.close().unwrap();
    c.close().unwrap();
}
#[test]
fn direct_media_regression_still_uses_native_udp() {
    cloud();
    let mut listener = DirectListener::bind_with_grant(
        Identity::generate().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
        None,
        Grant::MediaSession,
    )
    .unwrap();
    let invite = listener.invite().unwrap();
    let pending = thread::spawn(move || {
        DirectSession::connect_with_grant_cancellable(
            Identity::generate().unwrap(),
            &invite,
            WAIT,
            None,
            CancelHandle::new(),
            Grant::MediaSession,
        )
        .unwrap()
    });
    let mut h = listener.accept(WAIT).unwrap();
    let mut c = pending.join().unwrap();
    assert!(!h.is_relay() && !c.is_relay());
    let client = c.media().unwrap();
    let host = h.media().unwrap();
    capacity(&client);
    let mut reader = host.take_datagrams().unwrap();
    client.send_datagram(&[87; 1410]).unwrap();
    assert_eq!(reader.read_datagram(WAIT).unwrap(), [87; 1410]);
    h.close().unwrap();
    c.close().unwrap();
}

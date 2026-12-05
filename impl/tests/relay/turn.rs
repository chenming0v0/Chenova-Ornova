// SPDX-License-Identifier: AGPL-3.0-only
mod loss;
mod support;
use ornova::{
    transport::relay::TurnAllocation, CancelHandle, DirectListener, DirectSession, Error, Grant,
    Identity, MediaControlProfile,
};
use std::{
    thread,
    time::{Duration, Instant},
};
use support::*;

fn identity_tag(identity: &Identity) -> String {
    identity
        .public_key()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

#[test]
fn turn_two_mtls_identities_bidirectional_stream_and_1400_media() {
    profile_matrix();
    let (mut h, mut c, addresses) = pair(60);
    assert_eq!(h.media_control_profile(), MediaControlProfile::Legacy);
    assert_eq!(c.media_control_profile(), MediaControlProfile::Legacy);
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

fn profile_matrix() {
    use MediaControlProfile::{Legacy, StreamV2};
    // 接入现有 hosted TURN 场景，普通测试仍按既有规则跳过服务依赖。
    for (host_profile, client_profile, expected) in [
        (Some(Legacy), Some(Legacy), Legacy),
        (Some(Legacy), Some(StreamV2), Legacy),
        (Some(StreamV2), Some(Legacy), Legacy),
        (Some(StreamV2), Some(StreamV2), StreamV2),
        (None, Some(StreamV2), Legacy),
        (Some(StreamV2), None, Legacy),
    ] {
        let (h, c, addresses) = pair_with_profiles(60, host_profile, client_profile);
        assert_eq!(h.media_control_profile(), expected);
        assert_eq!(c.media_control_profile(), expected);
        assert_eq!(h.session_id(), c.session_id());
        let host = h.into_media().unwrap();
        let client = c.into_media().unwrap();
        assert_eq!(host.media_control_profile(), expected);
        assert_eq!(client.clone().media_control_profile(), expected);
        let mut accept = client.take_acceptor().unwrap();
        let mut outgoing = host.open_bi(WAIT).unwrap();
        outgoing.write(b"profile offer").unwrap();
        let mut incoming = accept.accept_bi(WAIT).unwrap();
        assert_eq!(read(&mut incoming, 13), b"profile offer");
        incoming.write(b"profile reply").unwrap();
        assert_eq!(read(&mut outgoing, 13), b"profile reply");
        host.close().unwrap();
        client.close().unwrap();
        for address in addresses {
            released(address);
        }
    }
}

#[test]
fn turn_relay_socket_boundary_1452_1453_bidirectional() {
    cloud();
    let a = allocation(60);
    let b = allocation(60);
    let addresses = [a.local_addr(), b.local_addr()];
    let host_identity = Identity::generate().unwrap();
    let client_identity = Identity::generate().unwrap();
    let host_identity_tag = identity_tag(&host_identity);
    let client_identity_tag = identity_tag(&client_identity);
    let invite = invitation(&host_identity, addresses[0]);
    let host_key = host_identity.public_key();
    let trust = client_identity
        .transport_identity()
        .unwrap()
        .peer_trust(client_identity.public_key())
        .unwrap();
    let host_invite = invite.clone();
    let pending = thread::spawn(move || {
        a.accept(host_identity, host_invite, trust, addresses[1], WAIT)
            .unwrap()
    });
    let mut c = b
        .connect(
            client_identity,
            invite,
            addresses[0],
            [0x87; 16],
            host_key,
            WAIT,
        )
        .unwrap();
    let mut h = pending.join().unwrap();
    assert!(h.is_relay() && c.is_relay());
    assert_eq!(h.local_addr().unwrap(), addresses[0]);
    assert_eq!(c.local_addr().unwrap(), addresses[1]);
    assert!(h.rtt() > Duration::ZERO && c.rtt() > Duration::ZERO);
    let host = h.media().unwrap();
    let client = c.media().unwrap();
    wait(
        || host.max_datagram_size().unwrap() == 1414 && client.max_datagram_size().unwrap() == 1414,
        WAIT,
    );
    let max_application_payload = host.max_datagram_size().unwrap();
    assert_eq!(max_application_payload, 1414);
    let mut at_host = host.take_datagrams().unwrap();
    let mut at_client = client.take_datagrams().unwrap();

    let client_payload = vec![0xC1; max_application_payload];
    client.send_datagram(&client_payload).unwrap();
    let client_received = at_host.read_datagram(WAIT).unwrap();
    assert_eq!(client_received, client_payload);
    assert!(matches!(
        client.send_datagram(&vec![0xC1; max_application_payload + 1]),
        Err(Error::DatagramTooLarge)
    ));

    let host_payload = vec![0xD1; max_application_payload];
    host.send_datagram(&host_payload).unwrap();
    let host_received = at_client.read_datagram(WAIT).unwrap();
    assert_eq!(host_received, host_payload);
    assert!(matches!(
        host.send_datagram(&vec![0xD1; max_application_payload + 1]),
        Err(Error::DatagramTooLarge)
    ));

    let evidence = serde_json::json!({
        "schema": "ornova-relay-quic-session-v1",
        "run_sha": std::env::var("GITHUB_SHA").expect("GitHub run SHA"),
        "result": "passed",
        "max_application_datagram_bytes": max_application_payload,
        "rejected_application_datagram_bytes": max_application_payload + 1,
        "directions": [
            {
                "name": "client_to_host",
                "sender_identity": client_identity_tag.clone(),
                "sender_relay_address": addresses[1].to_string(),
                "relay_peer_address": addresses[0].to_string(),
                "receiver_identity": host_identity_tag.clone(),
                "receiver_relay_address": addresses[0].to_string(),
                "accepted_application_bytes": client_payload.len(),
                "received_application_bytes": client_received.len(),
                "rejected_application_bytes": max_application_payload + 1,
                "rejection": "DatagramTooLarge"
            },
            {
                "name": "host_to_client",
                "sender_identity": host_identity_tag,
                "sender_relay_address": addresses[0].to_string(),
                "relay_peer_address": addresses[1].to_string(),
                "receiver_identity": client_identity_tag,
                "receiver_relay_address": addresses[1].to_string(),
                "accepted_application_bytes": host_payload.len(),
                "received_application_bytes": host_received.len(),
                "rejected_application_bytes": max_application_payload + 1,
                "rejection": "DatagramTooLarge"
            }
        ]
    });
    println!("\nrelay_quic_session_evidence={evidence}");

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
    assert!(lease
        .confirm_until(Instant::now() + Duration::from_secs(60))
        .is_err());
    drop(short);
    released(address);
}
#[test]
fn turn_cancellation_and_drop_release_allocation() {
    // local_addr是coturn分配的relay端口；600秒分配期内4秒释放可验证服务端回收。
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
    assert!(other
        .connect(
            client.clone(),
            invite.clone(),
            addresses[0],
            [0x87; 16],
            host_key,
            Duration::from_secs(2)
        )
        .is_err());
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
fn turn_allocation_permission_channel_refresh_keeps_media_lease_independent() {
    // 本用例的 hosted coturn 临时缩短三种标准状态期限，以便真实跨越刷新边界。
    let a = allocation(360);
    let b = allocation(360);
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
    let mut at_host = h.take_datagrams().unwrap();
    let mut at_client = c.take_datagrams().unwrap();
    let started = Instant::now();
    // 345秒跨越60秒allocation、125秒permission及330秒ChannelBind期限。
    // 持续双向媒体验证成熟TURN客户端刷新；360秒媒体租约仍须独立结束。
    while started.elapsed() < Duration::from_secs(345) {
        c.send_datagram(b"real-turn-refresh-forward").unwrap();
        assert_eq!(
            at_host.read_datagram(WAIT).unwrap(),
            b"real-turn-refresh-forward"
        );
        h.send_datagram(b"real-turn-refresh-reverse").unwrap();
        assert_eq!(
            at_client.read_datagram(WAIT).unwrap(),
            b"real-turn-refresh-reverse"
        );
        thread::sleep(Duration::from_secs(1));
    }
    wait(
        || a_cancel.is_cancelled() && b_cancel.is_cancelled(),
        Duration::from_secs(30),
    );
    assert!(c.send_datagram(b"expired").is_err());
    h.close().unwrap();
    c.close().unwrap();
    released(a_addr);
    released(b_addr);
}
#[test]
fn turn_server_loss_closes_quic_and_bridge() {
    loss::server_loss_closes_quic_and_bridge();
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

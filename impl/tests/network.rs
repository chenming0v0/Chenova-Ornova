// SPDX-License-Identifier: AGPL-3.0-only
use ornova::{
    punch::{probe, PunchContext},
    stun, DirectListener, DirectSession, Error, Identity, Invitation,
};
use std::{
    net::UdpSocket,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

#[test]
fn two_endpoints_real_udp_echo_and_close() {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let host_id = host.device_id();
    let client_id = client.device_id();
    let mut listener = DirectListener::bind(host, "127.0.0.1:0".parse().unwrap(), None).unwrap();
    let invite = listener.invite().unwrap();
    let server = thread::spawn(move || {
        let mut session = listener.accept(Duration::from_secs(5)).unwrap();
        assert_eq!(session.peer_device_id(), client_id);
        assert!(matches!(listener.invite(), Err(Error::Closed)));
        for _ in 0..3 {
            let data = session.recv(Duration::from_secs(5)).unwrap();
            session.send(&data).unwrap();
        }
        assert!(matches!(
            session.recv(Duration::from_secs(5)),
            Err(Error::Closed)
        ));
    });
    let mut session = DirectSession::connect(client, &invite, Duration::from_secs(5)).unwrap();
    assert_eq!(session.peer_device_id(), host_id);
    for data in [b"hello".as_slice(), "真实消息".as_bytes(), &[7; 512]] {
        session.send(data).unwrap();
        assert_eq!(session.recv(Duration::from_secs(5)).unwrap(), data);
    }
    assert!(matches!(
        session.send(&[0; 513]),
        Err(Error::DatagramTooLarge)
    ));
    session.close().unwrap();
    server.join().unwrap();
}

#[test]
fn same_socket_stun_then_bidirectional_probe_then_handshake() {
    let alice = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let client_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let a = client_socket.local_addr().unwrap();
    let b = server_socket.local_addr().unwrap();
    let stun_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    stun_socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let stun_address = stun_socket.local_addr().unwrap();
    let fixture = thread::spawn(move || {
        for _ in 0..2 {
            let mut bytes = [0; 1201];
            let (length, source) = stun_socket.recv_from(&mut bytes).unwrap();
            stun_socket
                .send_to(
                    &stun::binding_response(&bytes[..length], source).unwrap(),
                    source,
                )
                .unwrap();
        }
    });
    assert_eq!(
        stun::discover(&client_socket, stun_address, Duration::from_secs(3)).unwrap(),
        a
    );
    assert_eq!(
        stun::discover(&server_socket, stun_address, Duration::from_secs(3)).unwrap(),
        b
    );
    fixture.join().unwrap();
    let invite = Invitation::create(&bob, b, 600).unwrap();
    let session_id = [8; 16];
    let client_context =
        PunchContext::from_invitation(&invite, session_id, alice.public_key()).unwrap();
    let server_context =
        PunchContext::for_responder(&invite, session_id, alice.public_key()).unwrap();
    let server_invite = invite.clone();
    let server = thread::spawn(move || {
        assert_eq!(
            probe(
                &server_socket,
                &server_context,
                &[a],
                Duration::from_secs(5)
            )
            .unwrap(),
            a
        );
        let mut listener =
            DirectListener::from_socket(bob, server_socket, server_invite, None).unwrap();
        let mut session = listener.accept(Duration::from_secs(5)).unwrap();
        assert_eq!(session.local_addr().unwrap(), b);
        let data = session.recv(Duration::from_secs(5)).unwrap();
        session.send(&data).unwrap();
        let _ = session.recv(Duration::from_secs(5));
    });
    let peer = probe(
        &client_socket,
        &client_context,
        &[b],
        Duration::from_secs(5),
    )
    .unwrap();
    let mut session = DirectSession::connect_socket(
        alice,
        invite,
        client_socket,
        peer,
        session_id,
        Duration::from_secs(5),
        None,
    )
    .unwrap();
    assert_eq!(session.local_addr().unwrap(), a);
    session.send(b"same socket").unwrap();
    assert_eq!(
        session.recv(Duration::from_secs(5)).unwrap(),
        b"same socket"
    );
    session.close().unwrap();
    server.join().unwrap();
}

#[test]
fn lost_h2_h4_tampered_and_replayed_data_through_udp_proxy() {
    let mut listener = DirectListener::bind(
        Identity::generate().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
    )
    .unwrap();
    let host_address = listener.local_addr().unwrap();
    let proxy = UdpSocket::bind("127.0.0.1:0").unwrap();
    proxy
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let proxy_address = proxy.local_addr().unwrap();
    let mut document: serde_json::Value = serde_json::from_str(
        &Invitation::from_uri(&listener.invite().unwrap())
            .unwrap()
            .to_json()
            .unwrap(),
    )
    .unwrap();
    document["candidates"][0]["port"] = proxy_address.port().into();
    let invite = Invitation::from_json(&document.to_string())
        .unwrap()
        .to_uri()
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let proxy_stop = stop.clone();
    let dropped = Arc::new(AtomicUsize::new(0));
    let proxy_dropped = dropped.clone();
    let forwarding = thread::spawn(move || {
        let mut client = None;
        let mut h2_lost = false;
        let mut h4_lost = false;
        let mut data_replayed = false;
        let mut buffer = [0; 1201];
        while !proxy_stop.load(Ordering::Acquire) {
            let (length, source) = match proxy.recv_from(&mut buffer) {
                Ok(value) => value,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue
                }
                Err(error) => panic!("{error}"),
            };
            if source != host_address {
                client = Some(source);
            }
            let target = if source == host_address {
                client.unwrap()
            } else {
                host_address
            };
            let kind = buffer[6];
            if source == host_address && ((kind == 0x11 && !h2_lost) || (kind == 0x13 && !h4_lost))
            {
                if kind == 0x11 {
                    h2_lost = true;
                } else {
                    h4_lost = true;
                }
                proxy_dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if source != host_address && kind == 0x20 && !data_replayed {
                let mut tampered = buffer[..length].to_vec();
                tampered[length - 1] ^= 1;
                proxy.send_to(&tampered, target).unwrap();
                proxy.send_to(&buffer[..length], target).unwrap();
                data_replayed = true;
            }
            proxy.send_to(&buffer[..length], target).unwrap();
        }
    });
    let server = thread::spawn(move || {
        let mut session = listener.accept(Duration::from_secs(8)).unwrap();
        // 应用尚未收包时，后台接收器仍须重发丢失的 H4。
        thread::sleep(Duration::from_millis(1200));
        let data = session.recv(Duration::from_secs(5)).unwrap();
        assert_eq!(data, b"once");
        session.send(&data).unwrap();
        assert!(matches!(
            session.recv(Duration::from_millis(250)),
            Err(Error::Timeout)
        ));
        session.send(b"replay rejected").unwrap();
        let _ = session.recv(Duration::from_secs(5));
    });
    let mut session = DirectSession::connect(
        Identity::generate().unwrap(),
        &invite,
        Duration::from_secs(8),
    )
    .unwrap();
    session.send(b"once").unwrap();
    assert_eq!(session.recv(Duration::from_secs(5)).unwrap(), b"once");
    assert_eq!(
        session.recv(Duration::from_secs(5)).unwrap(),
        b"replay rejected"
    );
    session.close().unwrap();
    server.join().unwrap();
    stop.store(true, Ordering::Release);
    forwarding.join().unwrap();
    assert_eq!(dropped.load(Ordering::Relaxed), 2);
}

#[test]
fn unreachable_peer_has_bounded_failure() {
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let invite = Invitation::create(
        &Identity::generate().unwrap(),
        sink.local_addr().unwrap(),
        600,
    )
    .unwrap();
    let start = std::time::Instant::now();
    let result = DirectSession::connect(
        Identity::generate().unwrap(),
        &invite.to_uri().unwrap(),
        Duration::from_millis(150),
    );
    assert!(matches!(result, Err(Error::PunchTimeout)));
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn short_accept_timeouts_preserve_authenticated_pending_state() {
    use ornova::handshake::Initiator;
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let mut listener = DirectListener::bind(host, "127.0.0.1:0".parse().unwrap(), None).unwrap();
    let address = listener.local_addr().unwrap();
    let invite = Invitation::from_uri(&listener.invite().unwrap()).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let initiator = Initiator::start(&client, invite, [4; 16]).unwrap();
    socket.send_to(initiator.hello(), address).unwrap();
    assert!(matches!(
        listener.accept(Duration::from_millis(100)),
        Err(Error::Timeout)
    ));
    let mut bytes = [0; 1201];
    let (length, _) = socket.recv_from(&mut bytes).unwrap();
    let h2 = bytes[..length].to_vec();
    socket.send_to(initiator.hello(), address).unwrap();
    assert!(matches!(
        listener.accept(Duration::from_millis(150)),
        Err(Error::Timeout)
    ));
    let (length, _) = socket.recv_from(&mut bytes).unwrap();
    assert_eq!(bytes[..length], h2);
    let finish = initiator.receive_hello(&h2).unwrap();
    socket.send_to(finish.finish_packet(), address).unwrap();
    let mut session = listener.accept(Duration::from_secs(2)).unwrap();
    let (length, _) = socket.recv_from(&mut bytes).unwrap();
    finish.complete(&bytes[..length]).unwrap();
    session.close().unwrap();
}

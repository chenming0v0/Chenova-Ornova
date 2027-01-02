// SPDX-License-Identifier: AGPL-3.0-only
use ornova::{stun, CancelHandle, DirectListener, DirectSession, Error, Identity, Invitation};
use std::{
    net::UdpSocket,
    sync::{Arc, Barrier},
    thread,
    time::{Duration, Instant},
};
const BUDGET: Duration = Duration::from_secs(10);

fn accept_poll(listener: &mut DirectListener) -> DirectSession {
    let deadline = Instant::now() + BUDGET;
    loop {
        match listener.accept(Duration::from_millis(2)) {
            Ok(session) => return session,
            Err(Error::Timeout) if Instant::now() < deadline => {}
            Err(error) => panic!("accept: {error}"),
        }
    }
}
#[test]
fn enrollment_mtls_echo_listener_drop_and_reliable_backpressure() {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let client_key = client.public_key();
    let host_key = host.public_key();
    let mut listener = DirectListener::bind(host, "127.0.0.1:0".parse().unwrap(), None).unwrap();
    let invite = listener.invite().unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut session = accept_poll(&mut listener);
        assert_eq!(session.peer_public_key(), client_key);
        assert!(matches!(
            listener.discover(address, Duration::from_millis(1)),
            Err(Error::InvalidState)
        ));
        drop(listener);
        for _ in 0..84 {
            let data = session.recv(BUDGET).unwrap();
            session.send(&data).unwrap();
        }
        let terminal = session.recv(BUDGET);
        assert!(
            matches!(&terminal, Err(Error::Closed)),
            "listener close must return Error::Closed, got {terminal:?}"
        );
    });
    let mut session = DirectSession::connect(client, &invite, BUDGET).unwrap();
    assert_eq!(session.peer_public_key(), host_key);
    for data in [b"hello".as_slice(), "真实消息".as_bytes(), &[7; 512], &[]] {
        session.send(data).unwrap();
        assert_eq!(session.recv(BUDGET).unwrap(), data);
    }
    assert!(matches!(
        session.send(&[0; 513]),
        Err(Error::DatagramTooLarge)
    ));
    for index in 0..80u8 {
        session.send(&[index]).unwrap();
    }
    for index in 0..80u8 {
        assert_eq!(session.recv(BUDGET).unwrap(), [index]);
    }
    session.close().unwrap();
    server.join().unwrap();
    UdpSocket::bind(address).unwrap();
}
#[test]
fn same_socket_stun_enrollment_and_mtls_keep_port() {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    let aa = a.local_addr().unwrap();
    let ba = b.local_addr().unwrap();
    let fixture = UdpSocket::bind("127.0.0.1:0").unwrap();
    fixture.set_read_timeout(Some(BUDGET)).unwrap();
    let fixture_addr = fixture.local_addr().unwrap();
    let fixture = thread::spawn(move || {
        for _ in 0..2 {
            let mut bytes = [0; 2048];
            let (len, source) = fixture.recv_from(&mut bytes).unwrap();
            fixture
                .send_to(
                    &stun::binding_response(&bytes[..len], source).unwrap(),
                    source,
                )
                .unwrap();
        }
    });
    assert_eq!(stun::discover(&a, fixture_addr, BUDGET).unwrap(), aa);
    let invite = Invitation::create(&host, ba, 600).unwrap();
    let mut listener = DirectListener::from_socket(host, b, invite.clone(), None).unwrap();
    assert_eq!(listener.discover(fixture_addr, BUDGET).unwrap(), ba);
    fixture.join().unwrap();
    listener.set_punch_candidates(vec![aa]).unwrap();
    let server = thread::spawn(move || {
        let mut session = accept_poll(&mut listener);
        assert_eq!(session.local_addr().unwrap(), ba);
        let data = session.recv(BUDGET).unwrap();
        session.send(&data).unwrap();
        let _ = session.recv(BUDGET);
    });
    let mut session =
        DirectSession::connect_socket(client, invite, a, ba, [8; 16], BUDGET, None).unwrap();
    assert_eq!(session.local_addr().unwrap(), aa);
    session.send(b"same port").unwrap();
    assert_eq!(session.recv(BUDGET).unwrap(), b"same port");
    session.close().unwrap();
    server.join().unwrap();
}
#[test]
fn trusted_and_enrollment_modes_consume_concurrent_invitation_once() {
    for enrollment in [false, true] {
        let host = Identity::generate().unwrap();
        let client = Identity::generate().unwrap();
        let peer = client
            .transport_identity()
            .unwrap()
            .peer_trust(client.public_key())
            .unwrap();
        let mut listener = if enrollment {
            DirectListener::bind(host, "127.0.0.1:0".parse().unwrap(), None).unwrap()
        } else {
            DirectListener::bind_trusted(host, "127.0.0.1:0".parse().unwrap(), None, peer).unwrap()
        };
        let invite = listener.invite().unwrap();
        let barrier = Arc::new(Barrier::new(3));
        let server = thread::spawn(move || {
            let mut session = accept_poll(&mut listener);
            let data = session.recv(BUDGET).unwrap();
            session.send(&data).unwrap();
            let _ = session.recv(BUDGET);
        });
        let mut joins = Vec::new();
        for _ in 0..2 {
            let gate = barrier.clone();
            let client = if enrollment {
                Identity::generate().unwrap()
            } else {
                client.clone()
            };
            let invite = invite.clone();
            joins.push(thread::spawn(move || {
                gate.wait();
                match DirectSession::connect(client, &invite, Duration::from_secs(3)) {
                    Ok(mut session) => {
                        session.send(b"one winner").unwrap();
                        assert_eq!(session.recv(BUDGET).unwrap(), b"one winner");
                        true
                    }
                    Err(_) => false,
                }
            }));
        }
        barrier.wait();
        assert_eq!(
            joins
                .into_iter()
                .map(|j| usize::from(j.join().unwrap()))
                .sum::<usize>(),
            1
        );
        server.join().unwrap();
    }
}
#[test]
fn cancellation_releases_connect_accept_and_recv_within_one_second() {
    let mut listener = DirectListener::bind(
        Identity::generate().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
    )
    .unwrap();
    let address = listener.local_addr().unwrap();
    let cancel = listener.cancel_handle();
    let waiting = thread::spawn(move || {
        assert!(matches!(listener.accept(BUDGET), Err(Error::Cancelled)));
    });
    thread::sleep(Duration::from_millis(50));
    let start = Instant::now();
    cancel.cancel();
    waiting.join().unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
    UdpSocket::bind(address).unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let invite = Invitation::create(
        &Identity::generate().unwrap(),
        sink.local_addr().unwrap(),
        600,
    )
    .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = socket.local_addr().unwrap();
    let cancel = CancelHandle::new();
    let signal = cancel.clone();
    let waiting = thread::spawn(move || {
        DirectSession::connect_socket_cancellable(
            Identity::generate().unwrap(),
            invite,
            socket,
            sink.local_addr().unwrap(),
            [1; 16],
            BUDGET,
            None,
            signal,
        )
    });
    thread::sleep(Duration::from_millis(50));
    let start = Instant::now();
    cancel.cancel();
    assert!(matches!(waiting.join().unwrap(), Err(Error::Cancelled)));
    assert!(start.elapsed() < Duration::from_secs(1));
    UdpSocket::bind(local).unwrap();
}
#[test]
fn blackhole_has_bounded_punch_timeout() {
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = sink.local_addr().unwrap();
    let invite = Invitation::create(&Identity::generate().unwrap(), peer, 600).unwrap();
    let start = Instant::now();
    assert!(matches!(
        DirectSession::connect_socket(
            Identity::generate().unwrap(),
            invite,
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            peer,
            [1; 16],
            Duration::from_millis(150),
            None
        ),
        Err(Error::PunchTimeout)
    ));
    assert!(start.elapsed() < Duration::from_secs(1));
}

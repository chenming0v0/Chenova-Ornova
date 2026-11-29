// SPDX-License-Identifier: AGPL-3.0-only
// 真实双端网络测试，仅在云端运行。
use ornova::{
    CancelHandle, DirectListener, DirectSession, Error, Grant, Identity, MediaSession, MediaStream,
};
use std::{
    net::UdpSocket,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
const BUDGET: Duration = Duration::from_secs(5);

fn pair(trusted: bool) -> (MediaSession, MediaSession) {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let mut listener = if trusted {
        let peer = client
            .transport_identity()
            .unwrap()
            .peer_trust(client.public_key())
            .unwrap();
        DirectListener::bind_trusted_with_grant(
            host,
            "127.0.0.1:0".parse().unwrap(),
            None,
            peer,
            Grant::MediaSession,
        )
        .unwrap()
    } else {
        DirectListener::bind_with_grant(
            host,
            "127.0.0.1:0".parse().unwrap(),
            None,
            Some(client.public_key()),
            Grant::MediaSession,
        )
        .unwrap()
    };
    let uri = listener.invite().unwrap();
    assert!(matches!(
        DirectSession::connect(client.clone(), &uri, BUDGET),
        Err(Error::AuthorizationDenied)
    ));
    let connect = thread::spawn(move || {
        DirectSession::connect_with_grant_cancellable(
            client,
            &uri,
            BUDGET,
            None,
            CancelHandle::new(),
            Grant::MediaSession,
        )
        .unwrap()
    });
    let mut host = listener.accept(BUDGET).unwrap();
    assert_eq!(host.grant(), Grant::MediaSession);
    assert!(matches!(
        listener.accept(BUDGET),
        Err(Error::InvitationUsed)
    ));
    drop(listener);
    let mut client = connect.join().unwrap();
    // 同一个媒体授权会话仍兼容旧诊断send/recv。
    client.send(b"diagnostic compatibility").unwrap();
    assert_eq!(host.recv(BUDGET).unwrap(), b"diagnostic compatibility");
    (host.into_media().unwrap(), client.into_media().unwrap())
}
fn read_all(stream: &mut MediaStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.read(BUDGET).unwrap() {
        bytes.extend(chunk);
    }
    bytes
}
#[test]
fn both_auth_modes_parallel_streams_fin_and_reverse_open() {
    for trusted in [false, true] {
        let (host, client) = pair(trusted);
        let mut accept = host.take_acceptor().unwrap();
        assert!(matches!(host.take_acceptor(), Err(Error::InvalidState)));
        let server = thread::spawn(move || {
            let mut workers = Vec::new();
            for _ in 0..8 {
                let mut stream = accept.accept_bi(BUDGET).unwrap();
                workers.push(thread::spawn(move || {
                    let bytes = read_all(&mut stream);
                    stream.write(&bytes).unwrap();
                    stream.finish().unwrap();
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        let mut workers = Vec::new();
        for id in 0..8 {
            let client = client.clone();
            workers.push(thread::spawn(move || {
                let mut stream = client.open_bi(BUDGET).unwrap();
                let bytes = [id, 0, 255, 2];
                stream.write(&bytes).unwrap();
                stream.finish().unwrap();
                assert_eq!(read_all(&mut stream), bytes);
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        server.join().unwrap();
        let mut reverse = client.take_acceptor().unwrap();
        let mut sender = host.open_bi(BUDGET).unwrap();
        sender.write(b"reverse").unwrap();
        sender.finish().unwrap();
        assert_eq!(
            read_all(&mut reverse.accept_bi(BUDGET).unwrap()),
            b"reverse"
        );
        client.close().unwrap();
        host.close().unwrap();
    }
}
#[test]
fn datagram_boundaries_mtu_and_close_wake_waiters() {
    let (host, client) = pair(false);
    // 等默认路径探测完成后再测max+1，避免探测期间上界上升造成竞态。
    let deadline = Instant::now() + BUDGET;
    let max = loop {
        let max = client.max_datagram_size().unwrap();
        if max == 1414 {
            break max;
        }
        assert!(Instant::now() < deadline, "PMTU未到达默认1452路径: {max}");
        thread::sleep(Duration::from_millis(10));
    };
    let mut packets = host.take_datagrams().unwrap();
    assert!(matches!(host.take_datagrams(), Err(Error::InvalidState)));
    for len in [0, 1, 10, 1024, max] {
        let bytes = vec![(len % 251) as u8; len];
        client.send_datagram(&bytes).unwrap();
        assert_eq!(packets.read_datagram(BUDGET).unwrap(), bytes);
    }
    assert!(matches!(
        client.send_datagram(&vec![0; max + 1]),
        Err(Error::DatagramTooLarge)
    ));
    let waiter = thread::spawn(move || packets.read_datagram(BUDGET));
    let start = Instant::now();
    host.close().unwrap();
    assert!(waiter.join().unwrap().is_err());
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(host.is_closed());
    assert!(host.send_datagram(b"closed").is_err());
    client.close().unwrap();
}
#[test]
fn split_stream_cancel_and_session_close_break_backpressure() {
    let (host, client) = pair(false);
    let mut accept = host.take_acceptor().unwrap();
    let mut outgoing = client.open_bi(BUDGET).unwrap();
    outgoing.write(b"header").unwrap();
    let incoming = accept.accept_bi(BUDGET).unwrap();
    let cancel = incoming.cancel_handle();
    let (mut tx, mut rx) = incoming.split();
    assert_eq!(rx.read(BUDGET).unwrap().unwrap(), b"header");
    let wait = thread::spawn(move || rx.read(BUDGET));
    cancel.cancel();
    assert!(matches!(wait.join().unwrap(), Err(Error::Cancelled)));
    assert!(matches!(tx.write(b"cancelled"), Err(Error::Cancelled)));
    // 一个stream取消不能关闭其他stream。
    let mut next = client.open_bi(BUDGET).unwrap();
    next.write(b"next").unwrap();
    let mut other = accept.accept_bi(BUDGET).unwrap();
    assert_eq!(other.read(BUDGET).unwrap().unwrap(), b"next");
    let (started, seen) = mpsc::sync_channel(1);
    let writer = thread::spawn(move || {
        started.send(()).unwrap();
        loop {
            if next.write(&[7; 16384]).is_err() {
                break;
            }
        }
    });
    seen.recv_timeout(BUDGET).unwrap();
    // 对端不消费后续数据，使有界流控产生回压。
    thread::sleep(Duration::from_millis(100));
    let start = Instant::now();
    client.close().unwrap();
    writer.join().unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
    host.close().unwrap();
}
#[test]
fn diagnostic_grant_has_no_media_handle_and_rejects_media_entry() {
    let mut listener = DirectListener::bind(
        Identity::generate().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
    )
    .unwrap();
    let uri = listener.invite().unwrap();
    assert!(matches!(
        DirectSession::connect_with_grant_cancellable(
            Identity::generate().unwrap(),
            &uri,
            BUDGET,
            None,
            CancelHandle::new(),
            Grant::MediaSession
        ),
        Err(Error::AuthorizationDenied)
    ));
    let connector = thread::spawn(move || {
        DirectSession::connect(Identity::generate().unwrap(), &uri, BUDGET).unwrap()
    });
    let host = listener.accept(BUDGET).unwrap();
    let mut client = connector.join().unwrap();
    assert!(matches!(host.media(), Err(Error::AuthorizationDenied)));
    assert!(matches!(client.media(), Err(Error::AuthorizationDenied)));
    client.close().unwrap();
}
#[test]
fn stream_quota_is_bounded_and_cancel_wakes_pending_accept() {
    let (host, client) = pair(false);
    let mut streams = Vec::new();
    for _ in 0..ornova::transport::MEDIA_MAX_STREAMS {
        streams.push(client.open_bi(BUDGET).unwrap());
    }
    assert!(matches!(client.open_bi(BUDGET), Err(Error::Unavailable)));
    let mut accept = host.take_acceptor().unwrap();
    let waiting = thread::spawn(move || accept.accept_bi(BUDGET));
    let start = Instant::now();
    host.cancel_handle().cancel();
    assert!(matches!(waiting.join().unwrap(), Err(Error::Cancelled)));
    assert!(start.elapsed() < Duration::from_secs(1));
    client.close().unwrap();
    host.close().unwrap();
}

#[test]
fn full_incoming_queue_resumes_and_remote_close_wakes_datagrams() {
    let (host, client) = pair(false);
    let mut outgoing = Vec::new();
    for id in 0..12 {
        let mut stream = client.open_bi(BUDGET).unwrap();
        stream.write(&[id]).unwrap();
        stream.finish().unwrap();
        outgoing.push(stream);
    }
    let mut accept = host.take_acceptor().unwrap();
    for id in 0..12 {
        let mut stream = accept.accept_bi(BUDGET).unwrap();
        assert_eq!(read_all(&mut stream), [id]);
        stream.finish().unwrap();
        assert!(read_all(&mut outgoing[id as usize]).is_empty());
    }
    let mut packets = client.take_datagrams().unwrap();
    let waiting = thread::spawn(move || packets.read_datagram(BUDGET));
    host.close().unwrap();
    assert!(waiting.join().unwrap().is_err());
    assert!(client.is_closed());
    client.close().unwrap();
}

#[test]
fn dropping_last_media_owner_releases_udp_port() {
    let mut listener = DirectListener::bind_with_grant(
        Identity::generate().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
        None,
        Grant::MediaSession,
    )
    .unwrap();
    let address = listener.local_addr().unwrap();
    let uri = listener.invite().unwrap();
    let pending = thread::spawn(move || {
        DirectSession::connect_with_grant_cancellable(
            Identity::generate().unwrap(),
            &uri,
            BUDGET,
            None,
            CancelHandle::new(),
            Grant::MediaSession,
        )
        .unwrap()
    });
    let direct = listener.accept(BUDGET).unwrap();
    drop(listener);
    let media = direct.into_media().unwrap();
    let copy = media.clone();
    drop(media);
    assert!(copy.max_datagram_size().is_ok());
    drop(copy);
    UdpSocket::bind(address).unwrap();
    pending.join().unwrap().close().unwrap();
}

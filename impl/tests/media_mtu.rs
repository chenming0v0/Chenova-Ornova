// SPDX-License-Identifier: AGPL-3.0-only
// 真实QUIC与限长UDP路径，仅GitHub托管云端运行。
use ornova::{
    CancelHandle, DirectListener, DirectSession, Error, Grant, Identity, Invitation, MediaSession,
};
use std::{
    net::UdpSocket,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
const BUDGET: Duration = Duration::from_secs(15);

struct Path {
    stop: Arc<AtomicBool>,
    // 索引0为client→host，1为host→client；限额为外层UDP载荷。
    limit: Arc<[AtomicUsize; 2]>,
    dropped: Arc<[AtomicUsize; 2]>,
    largest: Arc<[AtomicUsize; 2]>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Drop for Path {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap();
    }
}
fn pair(ipv6: bool, limits: [usize; 2]) -> (MediaSession, MediaSession, Path) {
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    let address = if ipv6 { "[::1]:0" } else { "127.0.0.1:0" };
    let mut listener = DirectListener::bind_with_grant(
        Identity::generate().unwrap(),
        address.parse().unwrap(),
        None,
        None,
        Grant::MediaSession,
    )
    .unwrap();
    let host_address = listener.local_addr().unwrap();
    let proxy = UdpSocket::bind(address).unwrap();
    proxy
        .set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    let proxy_address = proxy.local_addr().unwrap();
    let mut doc: serde_json::Value = serde_json::from_str(
        &Invitation::from_uri(&listener.invite().unwrap())
            .unwrap()
            .to_json()
            .unwrap(),
    )
    .unwrap();
    doc["candidates"][0]["port"] = proxy_address.port().into();
    let invite = Invitation::from_json(&doc.to_string())
        .unwrap()
        .to_uri()
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let limit = Arc::new(limits.map(AtomicUsize::new));
    let dropped = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let largest = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let (s, l, d, m) = (
        stop.clone(),
        limit.clone(),
        dropped.clone(),
        largest.clone(),
    );
    let worker = thread::spawn(move || {
        let mut client = None;
        let mut buffer = [0; 65536];
        while !s.load(Ordering::Acquire) {
            let (len, source) = match proxy.recv_from(&mut buffer) {
                Ok(packet) => packet,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue
                }
                Err(e) => panic!("{e}"),
            };
            let direction = usize::from(source == host_address);
            if direction == 0 {
                client = Some(source);
            }
            if len > l[direction].load(Ordering::Acquire) {
                d[direction].fetch_add(1, Ordering::Relaxed);
                continue;
            }
            m[direction].fetch_max(len, Ordering::Relaxed);
            let destination = if direction == 0 {
                host_address
            } else {
                client.unwrap()
            };
            proxy.send_to(&buffer[..len], destination).unwrap();
        }
    });
    let path = Path {
        stop,
        limit,
        dropped,
        largest,
        worker: Some(worker),
    };
    let pending = thread::spawn(move || {
        DirectSession::connect_with_grant_cancellable(
            Identity::generate().unwrap(),
            &invite,
            BUDGET,
            None,
            CancelHandle::new(),
            Grant::MediaSession,
        )
        .unwrap()
        .into_media()
        .unwrap()
    });
    let host = listener.accept(BUDGET).unwrap().into_media().unwrap();
    (host, pending.join().unwrap(), path)
}
fn wait_size(session: &MediaSession, limit: usize) -> usize {
    let deadline = Instant::now() + BUDGET;
    loop {
        let size = session.max_datagram_size().unwrap();
        // 固定Quinn默认CID=8，保守QUIC+DATAGRAM开销38字节。
        assert!(size <= limit - 38);
        if size == limit - 38 {
            return size;
        }
        assert!(
            Instant::now() < deadline,
            "路径{limit}未完成探测，当前DATAGRAM={size}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}
fn exercise(ipv6: bool, limits: [usize; 2]) {
    let (host, client, path) = pair(ipv6, limits);
    let sizes = [wait_size(&client, limits[0]), wait_size(&host, limits[1])];
    let mut received = [
        host.take_datagrams().unwrap(),
        client.take_datagrams().unwrap(),
    ];
    for (direction, session) in [&client, &host].into_iter().enumerate() {
        for len in [0, 10, 1088, sizes[direction]] {
            let packet: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            session.send_datagram(&packet).unwrap();
            assert_eq!(received[direction].read_datagram(BUDGET).unwrap(), packet);
        }
        assert!(matches!(
            session.send_datagram(&vec![0; limits[direction] - 38 + 1]),
            Err(Error::DatagramTooLarge)
        ));
        if limits[direction] == 1452 {
            for raw_len in [1320, 1400] {
                let packet = vec![0x73; raw_len + 10];
                session.send_datagram(&packet).unwrap();
                assert_eq!(received[direction].read_datagram(BUDGET).unwrap(), packet);
            }
        } else {
            assert!(matches!(
                session.send_datagram(&[0; 1410]),
                Err(Error::DatagramTooLarge)
            ));
            assert!(path.dropped[direction].load(Ordering::Relaxed) > 0);
        }
        assert!(path.largest[direction].load(Ordering::Relaxed) <= limits[direction]);
    }
    println!("mtu_evidence ipv6={ipv6} udp_limits={limits:?} datagram_limits={sizes:?} media_presented=false");
    client.close().unwrap();
    host.close().unwrap();
}
#[test]
fn default_1500_ipv4_and_ipv6_carry_full_upstream_packets() {
    exercise(false, [1452, 1452]);
    exercise(true, [1452, 1452]);
}
#[test]
fn lowered_paths_keep_exact_packets_and_reject_1400_plus_envelope() {
    exercise(false, [1400, 1400]);
    exercise(false, [1200, 1200]);
}
#[test]
fn asymmetric_path_does_not_cap_receive_by_reverse_send_mtu() {
    exercise(false, [1452, 1200]);
}
#[test]
fn live_path_shrink_returns_real_smaller_limit() {
    let (host, client, path) = pair(false, [1452, 1452]);
    assert_eq!(wait_size(&client, 1452), 1414);
    let mut receiver = host.take_datagrams().unwrap();
    client.send_datagram(&[7; 1410]).unwrap();
    assert_eq!(receiver.read_datagram(BUDGET).unwrap(), [7; 1410]);
    path.limit[0].store(1200, Ordering::Release);
    let deadline = Instant::now() + BUDGET;
    while client.max_datagram_size().unwrap() > 1162 {
        // 大包真实丢失，小包被确认，让Quinn标准黑洞检测得到证据。
        match client.send_datagram(&[8; 1410]) {
            Ok(()) | Err(Error::DatagramTooLarge) => (),
            Err(e) => panic!("{e}"),
        }
        client.send_datagram(&[9; 16]).unwrap();
        assert_eq!(receiver.read_datagram(BUDGET).unwrap(), [9; 16]);
        assert!(Instant::now() < deadline, "Quinn未检测到路径收缩");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(matches!(
        client.send_datagram(&[0; 1410]),
        Err(Error::DatagramTooLarge)
    ));
    assert!(path.dropped[0].load(Ordering::Relaxed) > 0);
    client.close().unwrap();
    host.close().unwrap();
}

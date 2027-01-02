// SPDX-License-Identifier: AGPL-3.0-only
use ornova::{DirectListener, DirectSession, Identity, Invitation};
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
fn quic_recovers_bidirectional_initial_loss_and_rejects_corrupt_duplicate_packets() {
    for drop_server in [true, false] {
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
        let invite = Invitation::from_json(&document.to_string()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicUsize::new(0));
        let altered = Arc::new(AtomicUsize::new(0));
        let forwarded_stop = stop.clone();
        let forwarded_ready = ready.clone();
        let forwarded_dropped = dropped.clone();
        let forwarded_altered = altered.clone();
        let forwarding = thread::spawn(move || {
            let mut client = None;
            let mut buffer = [0; 65535];
            while !forwarded_stop.load(Ordering::Acquire) {
                let (length, source) = match proxy.recv_from(&mut buffer) {
                    Ok(value) => value,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) =>
                    {
                        continue
                    }
                    Err(error) => panic!("{error}"),
                };
                assert!(!buffer[..length].starts_with(b"ORNV"));
                let from_server = source == host_address;
                if !from_server {
                    client = Some(source);
                }
                let target = if from_server {
                    client.unwrap()
                } else {
                    host_address
                };
                // 标准 indication 可直接丢弃，不参与握手成功判定。
                if length >= 20 && buffer[..2] == [0, 0x11] {
                    continue;
                }
                if from_server == drop_server && forwarded_dropped.load(Ordering::Relaxed) < 2 {
                    forwarded_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if !from_server
                    && forwarded_ready.load(Ordering::Acquire)
                    && forwarded_altered.load(Ordering::Relaxed) == 0
                {
                    let mut damaged = buffer[..length].to_vec();
                    damaged[length - 1] ^= 1;
                    proxy.send_to(&damaged, target).unwrap();
                    proxy.send_to(&buffer[..length], target).unwrap();
                    forwarded_altered.fetch_add(1, Ordering::Relaxed);
                }
                proxy.send_to(&buffer[..length], target).unwrap();
            }
        });
        let server = thread::spawn(move || {
            let mut session = listener.accept(Duration::from_secs(15)).unwrap();
            assert_eq!(session.recv(Duration::from_secs(5)).unwrap(), b"once");
            session.send(b"once").unwrap();
            assert!(matches!(
                session.recv(Duration::from_millis(200)),
                Err(ornova::Error::Timeout)
            ));
            session.send(b"no duplicate").unwrap();
            let _ = session.recv(Duration::from_secs(5));
        });
        let result = DirectSession::connect_socket(
            Identity::generate().unwrap(),
            invite,
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            proxy_address,
            [7; 16],
            Duration::from_secs(15),
            None,
        );
        if let Ok(mut session) = result {
            ready.store(true, Ordering::Release);
            session.send(b"once").unwrap();
            assert_eq!(session.recv(Duration::from_secs(5)).unwrap(), b"once");
            assert_eq!(
                session.recv(Duration::from_secs(5)).unwrap(),
                b"no duplicate"
            );
            session.close().unwrap();
        } else {
            stop.store(true, Ordering::Release);
            forwarding.join().unwrap();
            panic!("标准 QUIC 未恢复握手丢包");
        }
        server.join().unwrap();
        stop.store(true, Ordering::Release);
        forwarding.join().unwrap();
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
        assert_eq!(altered.load(Ordering::Relaxed), 1);
    }
}

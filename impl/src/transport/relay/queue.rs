// SPDX-License-Identifier: AGPL-3.0-only
use super::MAX_QUIC_UDP;
use crate::CancelHandle;
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, UdpPoller,
};
use std::{
    collections::VecDeque,
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll, Waker},
};
use tokio::sync::Notify;

const CAPACITY: usize = 64;
pub(super) struct Packet {
    pub bytes: Vec<u8>,
    pub peer: SocketAddr,
}
#[derive(Default)]
struct Queues {
    send: VecDeque<Packet>,
    recv: VecDeque<Packet>,
    reader: Option<Waker>,
    writers: Vec<Weak<Mutex<Option<Waker>>>>,
    peer: Option<SocketAddr>,
    closed: bool,
}
pub(super) struct Bridge {
    queues: Mutex<Queues>,
    pub pending: Notify,
    pub cancel: CancelHandle,
}
impl Bridge {
    pub fn new(cancel: CancelHandle) -> Arc<Self> {
        Arc::new(Self {
            queues: Mutex::new(Queues::default()),
            pending: Notify::new(),
            cancel,
        })
    }
    pub fn set_peer(&self, peer: SocketAddr) {
        self.queues.lock().unwrap().peer = Some(peer);
    }
    pub fn pop(&self) -> Option<Packet> {
        let mut q = self.queues.lock().unwrap();
        let packet = q.send.pop_front();
        if packet.is_some() {
            Self::wake_writers(&mut q);
        }
        packet
    }
    pub fn receive(&self, bytes: &[u8], peer: SocketAddr) {
        let mut q = self.queues.lock().unwrap();
        if q.closed
            || self.cancel.is_cancelled()
            || q.peer != Some(peer)
            || bytes.is_empty()
            || bytes.len() > MAX_QUIC_UDP
            || q.recv.len() >= CAPACITY
        {
            return;
        }
        q.recv.push_back(Packet {
            bytes: bytes.to_vec(),
            peer,
        });
        if let Some(w) = q.reader.take() {
            w.wake();
        }
    }
    fn wake_writers(q: &mut Queues) {
        q.writers.retain(|slot| {
            if let Some(slot) = slot.upgrade() {
                if let Some(w) = slot.lock().unwrap().take() {
                    w.wake();
                }
                true
            } else {
                false
            }
        });
    }
    pub fn close(&self) {
        self.cancel.cancel();
        let mut q = self.queues.lock().unwrap();
        q.closed = true;
        q.send.clear();
        q.recv.clear();
        if let Some(w) = q.reader.take() {
            w.wake();
        }
        Self::wake_writers(&mut q);
        self.pending.notify_one();
    }
}
pub(super) struct Socket {
    pub bridge: Arc<Bridge>,
    pub local: SocketAddr,
    // Endpoint拥有socket时也拥有TURN运行时；运行时只持有Bridge，避免Arc环。
    pub _owner: Mutex<super::allocation::Owner>,
}
impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TurnUdpSocket")
    }
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "TURN allocation closed")
}
impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let wake = Arc::new(Mutex::new(None));
        let mut q = self.bridge.queues.lock().unwrap();
        q.writers.retain(|w| w.strong_count() != 0);
        q.writers.push(Arc::downgrade(&wake));
        drop(q);
        Box::pin(Poller { socket: self, wake })
    }
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut q = self.bridge.queues.lock().unwrap();
        if q.closed || self.bridge.cancel.is_cancelled() {
            return Err(closed());
        }
        if q.peer != Some(transmit.destination)
            || transmit.contents.len() > MAX_QUIC_UDP
            || transmit
                .segment_size
                .is_some_and(|n| n == 0 || n < transmit.contents.len())
            || transmit.src_ip.is_some_and(|ip| ip != self.local.ip())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TURN datagram",
            ));
        }
        // 不转发ECN：TURN没有端到端ECN反馈，接收元数据也始终None。
        if q.send.len() >= CAPACITY {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        q.send.push_back(Packet {
            bytes: transmit.contents.to_vec(),
            peer: transmit.destination,
        });
        self.bridge.pending.notify_one();
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut q = self.bridge.queues.lock().unwrap();
        if q.closed || self.bridge.cancel.is_cancelled() {
            return Poll::Ready(Err(closed()));
        }
        let slots = bufs.len().min(meta.len());
        if slots == 0 {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        let mut count = 0;
        while count < slots {
            let Some(packet) = q.recv.pop_front() else {
                break;
            };
            if packet.bytes.len() > bufs[count].len() {
                continue;
            }
            bufs[count][..packet.bytes.len()].copy_from_slice(&packet.bytes);
            meta[count] = RecvMeta {
                addr: packet.peer,
                len: packet.bytes.len(),
                stride: packet.bytes.len(),
                ecn: None,
                dst_ip: Some(self.local.ip()),
            };
            count += 1;
        }
        if count > 0 {
            Poll::Ready(Ok(count))
        } else {
            q.reader = Some(cx.waker().clone());
            Poll::Pending
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn max_transmit_segments(&self) -> usize {
        1
    }
    fn max_receive_segments(&self) -> usize {
        1
    }
    // 构造前强制核对本地DF能力和已验证实例的所有UDP出口DF合同。
    fn may_fragment(&self) -> bool {
        false
    }
}
struct Poller {
    socket: Arc<Socket>,
    wake: Arc<Mutex<Option<Waker>>>,
}
impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TurnUdpPoller")
    }
}
impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let q = self.socket.bridge.queues.lock().unwrap();
        if q.closed || self.socket.bridge.cancel.is_cancelled() {
            return Poll::Ready(Err(closed()));
        }
        if q.send.len() < CAPACITY {
            return Poll::Ready(Ok(()));
        }
        // 与pop共用队列锁，登记waker与释放容量之间不存在漏唤醒窗口。
        *self.wake.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::super::allocation::TurnAllocation;
    use super::super::{TurnConfig, MAX_QUIC_UDP};
    use crate::CancelHandle;
    use quinn::{
        udp::{RecvMeta, Transmit},
        AsyncUdpSocket,
    };
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::{
        io::IoSliceMut,
        net::SocketAddr,
        sync::Arc,
        task::{Context, Poll, Waker},
        thread,
        time::{Duration, Instant},
    };

    fn hosted_isolated() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        assert_eq!(
            std::env::var("ORNOVA_TEST_ISOLATED_NET").as_deref(),
            Ok("1")
        );
        let host_namespace = std::env::var("ORNOVA_HOST_NETNS").expect("host namespace");
        let current_namespace = std::fs::read_link("/proc/self/ns/net")
            .expect("current namespace")
            .to_string_lossy()
            .into_owned();
        assert_ne!(current_namespace, host_namespace);
    }

    fn allocation() -> TurnAllocation {
        TurnAllocation::allocate(
            TurnConfig {
                server: std::env::var("ORNOVA_TEST_TURN")
                    .expect("TURN server")
                    .parse::<SocketAddr>()
                    .expect("TURN address"),
                bind: "127.0.0.1:0".parse().unwrap(),
                username: "relay87".to_owned().into(),
                password: std::env::var("ORNOVA_TEST_TURN_PASSWORD")
                    .expect("TURN password")
                    .into(),
                realm: "ornova-test".into(),
                credential_deadline: Instant::now() + Duration::from_secs(60),
                session_deadline: Instant::now() + Duration::from_secs(60),
                max_peer_udp_payload: MAX_QUIC_UDP,
                relay_dont_fragment: true,
            },
            CancelHandle::new(),
            Duration::from_secs(12),
        )
        .expect("TURN allocation")
    }

    fn receive(
        socket: &dyn AsyncUdpSocket,
        expected: &[u8],
        expected_peer: SocketAddr,
    ) -> (usize, SocketAddr, Vec<u8>) {
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            let mut bytes = vec![0; 2048];
            let mut meta = [RecvMeta::default()];
            let mut context = Context::from_waker(Waker::noop());
            let result = {
                let mut bufs = [IoSliceMut::new(&mut bytes)];
                socket.poll_recv(&mut context, &mut bufs, &mut meta)
            };
            match result {
                Poll::Ready(Ok(count)) => {
                    assert_eq!(count, 1);
                    let len = meta[0].len;
                    let peer = meta[0].addr;
                    assert_eq!(len, expected.len());
                    assert_eq!(peer, expected_peer);
                    assert_eq!(&bytes[..len], expected);
                    return (len, peer, bytes[..len].to_vec());
                }
                Poll::Ready(Err(error)) => panic!("adapter receive failed: {error}"),
                Poll::Pending => {
                    assert!(Instant::now() < deadline, "TURN relay receive timed out");
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    fn assert_no_packet(socket: &dyn AsyncUdpSocket, duration: Duration) {
        let deadline = Instant::now() + duration;
        loop {
            let mut bytes = [0; 2048];
            let mut meta = [RecvMeta::default()];
            let mut context = Context::from_waker(Waker::noop());
            let result = {
                let mut bufs = [IoSliceMut::new(&mut bytes)];
                socket.poll_recv(&mut context, &mut bufs, &mut meta)
            };
            match result {
                Poll::Ready(Ok(count)) => panic!("rejected datagram reached peer ({count})"),
                Poll::Ready(Err(error)) => panic!("adapter receive failed: {error}"),
                Poll::Pending => {
                    if Instant::now() >= deadline {
                        return;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    fn sha256(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn probe_direction(
        name: &str,
        sender: &Arc<dyn AsyncUdpSocket>,
        receiver: &Arc<dyn AsyncUdpSocket>,
        destination: SocketAddr,
        marker: u8,
    ) -> Value {
        let accepted = vec![marker; MAX_QUIC_UDP];
        let transmit = Transmit {
            destination,
            contents: &accepted,
            ecn: None,
            segment_size: None,
            src_ip: None,
        };
        sender.try_send(&transmit).expect("1452-byte adapter send");
        let (received_len, observed_peer, received) = receive(
            receiver.as_ref(),
            &accepted,
            sender.local_addr().expect("sender relay address"),
        );

        let rejected = vec![marker.wrapping_add(1); MAX_QUIC_UDP + 1];
        let rejected_transmit = Transmit {
            destination,
            contents: &rejected,
            ecn: None,
            segment_size: None,
            src_ip: None,
        };
        let error = sender
            .try_send(&rejected_transmit)
            .expect_err("1453-byte adapter send must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        let no_packet_window_ms = 100;
        assert_no_packet(
            receiver.as_ref(),
            Duration::from_millis(no_packet_window_ms),
        );

        json!({
            "name": name,
            "sender_relay_address": sender.local_addr().expect("sender relay address").to_string(),
            "relay_peer_address": destination.to_string(),
            "receiver_relay_address": receiver.local_addr().expect("receiver relay address").to_string(),
            "observed_peer_address": observed_peer.to_string(),
            "transmit_contents_len_bytes": transmit.contents.len(),
            "recv_meta_len_bytes": received_len,
            "received_payload_sha256": sha256(&received),
            "received_payload_matches": received == accepted,
            "rejected_transmit_contents_len_bytes": rejected_transmit.contents.len(),
            "adapter_rejection_kind": "InvalidInput",
            "rejected_payload_sha256": sha256(&rejected),
            "rejected_datagram_received": false,
            "no_datagram_wait_ms": no_packet_window_ms
        })
    }

    #[test]
    #[ignore = "仅允许 task121 的 GitHub-hosted 隔离 TURN job 精确调用"]
    fn hosted_turn_socket_boundary_probe() {
        hosted_isolated();
        assert_eq!(MAX_QUIC_UDP, 1452);
        let mut a = allocation();
        let mut b = allocation();
        let a_address = a.local_addr();
        let b_address = b.local_addr();
        a.prepare_peer(b_address, Duration::from_secs(12))
            .expect("A peer permission and ChannelBind");
        b.prepare_peer(a_address, Duration::from_secs(12))
            .expect("B peer permission and ChannelBind");
        let a_socket = a.into_socket().expect("A prepared TURN socket");
        let b_socket = b.into_socket().expect("B prepared TURN socket");

        let directions = [
            probe_direction("a_to_b", &a_socket, &b_socket, b_address, 0xA1),
            probe_direction("b_to_a", &b_socket, &a_socket, a_address, 0xB2),
        ];
        let evidence = json!({
            "schema": "ornova-relay-socket-boundary-v1",
            "run_sha": std::env::var("GITHUB_SHA").expect("GitHub run SHA"),
            "result": "passed",
            "observation_source": "AsyncUdpSocket::try_send(Transmit.contents) and poll_recv(RecvMeta.len)",
            "probe_semantics": "opaque UDP payload bytes at the relay adapter boundary; not a Quinn-encrypted packet capture",
            "outer_udp_payload_limit_bytes": MAX_QUIC_UDP,
            "directions": directions
        });
        println!("\nrelay_socket_boundary_evidence={evidence}");
    }
}

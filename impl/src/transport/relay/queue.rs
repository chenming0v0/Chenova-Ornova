// SPDX-License-Identifier: AGPL-3.0-only
use super::MAX_QUIC_UDP;
use crate::CancelHandle;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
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

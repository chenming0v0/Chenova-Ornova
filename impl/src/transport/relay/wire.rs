// SPDX-License-Identifier: AGPL-3.0-only
//! 仅适配现成UDP实现；TURN帧编码、认证、解码均由turn库负责。
use async_trait::async_trait;
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, Runtime,
};
use std::{
    collections::VecDeque,
    future::poll_fn,
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
};
use tokio::sync::Mutex;
use webrtc_util::{Conn, Error};

pub(super) struct Wire {
    socket: Arc<dyn AsyncUdpSocket>,
    server: SocketAddr,
    receive: Mutex<VecDeque<Vec<u8>>>,
    closed: AtomicBool,
    pub channels: AtomicU64,
}
impl Wire {
    pub fn new(bind: SocketAddr, server: SocketAddr) -> io::Result<Arc<Self>> {
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let socket = quinn::TokioRuntime.wrap_udp_socket(socket)?;
        if socket.may_fragment() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TURN requires DF UDP",
            ));
        }
        Ok(Arc::new(Self {
            socket,
            server,
            receive: Mutex::new(VecDeque::new()),
            closed: AtomicBool::new(false),
            channels: AtomicU64::new(0),
        }))
    }
}
fn unsupported() -> Error {
    io::Error::new(io::ErrorKind::Unsupported, "TURN UDP only").into()
}
#[async_trait]
impl Conn for Wire {
    async fn connect(&self, _: SocketAddr) -> Result<(), Error> {
        Err(unsupported())
    }
    async fn recv(&self, _: &mut [u8]) -> Result<usize, Error> {
        Err(unsupported())
    }
    async fn send(&self, _: &[u8]) -> Result<usize, Error> {
        Err(unsupported())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), Error> {
        let mut pending = self.receive.lock().await;
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::from(io::ErrorKind::NotConnected).into());
            }
            if let Some(packet) = pending.pop_front() {
                if packet.len() > buf.len() {
                    continue;
                }
                buf[..packet.len()].copy_from_slice(&packet);
                return Ok((packet.len(), self.server));
            }
            // Quinn原生socket可返回GRO；拆成原始UDP报文后才交TURN库。
            let mut bytes = vec![0; 65536];
            let mut meta = [RecvMeta::default()];
            poll_fn(|cx| {
                self.socket
                    .poll_recv(cx, &mut [IoSliceMut::new(&mut bytes)], &mut meta)
            })
            .await?;
            let m = meta[0];
            if m.addr != self.server || m.stride == 0 {
                continue;
            }
            pending.extend(bytes[..m.len].chunks(m.stride).map(<[u8]>::to_vec));
        }
    }
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize, Error> {
        if target != self.server {
            return Err(unsupported());
        }
        let mut poller = self.socket.clone().create_io_poller();
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::from(io::ErrorKind::NotConnected).into());
            }
            let transmit = Transmit {
                destination: target,
                contents: buf,
                ecn: None,
                segment_size: None,
                src_ip: None,
            };
            match self.socket.try_send(&transmit) {
                Ok(()) => {
                    if turn::proto::chandata::ChannelData::is_channel_data(buf) {
                        self.channels.fetch_add(1, Ordering::Release);
                    }
                    return Ok(buf.len());
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.socket.local_addr()?)
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.server)
    }
    async fn close(&self) -> Result<(), Error> {
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

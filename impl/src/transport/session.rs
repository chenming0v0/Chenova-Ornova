// SPDX-License-Identifier: AGPL-3.0-only
use super::send;
use crate::{
    crypto::CipherState,
    identity::{device_id, hex, random},
    wire, Error, Result, MAX_MESSAGE,
};
use std::{
    net::{SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(crate) struct FinishCache {
    request: Vec<u8>,
    response: Vec<u8>,
    expires: Instant,
    last_reply: Instant,
}
impl FinishCache {
    pub fn new(request: Vec<u8>, response: Vec<u8>) -> Self {
        Self {
            request,
            response,
            expires: Instant::now() + Duration::from_secs(60),
            last_reply: Instant::now(),
        }
    }
}
struct State {
    cipher: Option<CipherState>,
    started: Instant,
    last_tx: Instant,
    last_rx: Instant,
}
impl State {
    fn seal(&mut self, kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
        if self.started.elapsed() >= Duration::from_secs(3600)
            || self.last_rx.elapsed() >= Duration::from_secs(60)
        {
            self.cipher.take();
            return Err(Error::SessionExpired);
        }
        let packet = self
            .cipher
            .as_mut()
            .ok_or(Error::Closed)?
            .seal(kind, payload)?;
        self.last_tx = Instant::now();
        Ok(packet)
    }
}
pub struct DirectSession {
    socket: Option<UdpSocket>,
    peer: SocketAddr,
    peer_public: [u8; 32],
    session: [u8; 16],
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    incoming: Receiver<Result<Vec<u8>>>,
    worker: Option<JoinHandle<()>>,
}
impl DirectSession {
    pub(crate) fn start(
        socket: UdpSocket,
        peer: SocketAddr,
        peer_public: [u8; 32],
        session: [u8; 16],
        cipher: CipherState,
        cache: Option<FinishCache>,
    ) -> Result<Self> {
        socket.set_read_timeout(Some(Duration::from_millis(50)))?;
        socket.set_write_timeout(Some(Duration::from_secs(1)))?;
        let receiver_socket = socket.try_clone()?;
        let now = Instant::now();
        let state = Arc::new(Mutex::new(State {
            cipher: Some(cipher),
            started: now,
            last_tx: now,
            last_rx: now,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, incoming) = mpsc::sync_channel(64);
        let worker_state = state.clone();
        let worker_stop = stop.clone();
        let worker = thread::Builder::new()
            .name("ornova-recv".into())
            .spawn(move || {
                let result = receive_loop(
                    &receiver_socket,
                    peer,
                    &worker_state,
                    &worker_stop,
                    &tx,
                    cache,
                );
                if let Ok(mut state) = worker_state.lock() {
                    state.cipher.take();
                }
                worker_stop.store(true, Ordering::Release);
                if let Err(error) = result {
                    let _ = tx.try_send(Err(error));
                }
            })?;
        Ok(Self {
            socket: Some(socket),
            peer,
            peer_public,
            session,
            state,
            stop,
            incoming,
            worker: Some(worker),
        })
    }
    pub fn send(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_MESSAGE {
            return Err(Error::DatagramTooLarge);
        }
        if self.stop.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        let packet = self
            .state
            .lock()
            .map_err(|_| Error::Unavailable)?
            .seal(wire::DATA, payload)?;
        send(
            self.socket.as_ref().ok_or(Error::Closed)?,
            self.peer,
            &packet,
        )
    }
    pub fn recv(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        match self.incoming.recv_timeout(timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(Error::Timeout),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(Error::Closed),
        }
    }
    pub fn peer_device_id(&self) -> String {
        hex(&device_id(&self.peer_public))
    }
    pub fn session_id(&self) -> String {
        hex(&self.session)
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.socket
            .as_ref()
            .ok_or(Error::Closed)?
            .local_addr()
            .map_err(Into::into)
    }
    pub fn close(&mut self) -> Result<()> {
        let mut result = Ok(());
        if !self.stop.swap(true, Ordering::AcqRel) {
            if let Ok(mut state) = self.state.lock() {
                if let Ok(packet) = state.seal(wire::CLOSE, &0u16.to_be_bytes()) {
                    if let Some(socket) = &self.socket {
                        result = send(socket, self.peer, &packet);
                    }
                }
                state.cipher.take();
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.socket.take();
        result
    }
}
impl Drop for DirectSession {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
fn deliver(tx: &SyncSender<Result<Vec<u8>>>, payload: Vec<u8>) -> Result<()> {
    match tx.try_send(Ok(payload)) {
        Ok(()) | Err(TrySendError::Full(_)) => Ok(()),
        Err(TrySendError::Disconnected(_)) => Err(Error::Closed),
    }
}
fn receive_loop(
    socket: &UdpSocket,
    peer: SocketAddr,
    shared: &Mutex<State>,
    stop: &AtomicBool,
    tx: &SyncSender<Result<Vec<u8>>>,
    mut cache: Option<FinishCache>,
) -> Result<()> {
    let mut bytes = [0; 1201];
    while !stop.load(Ordering::Acquire) {
        {
            let mut state = shared.lock().map_err(|_| Error::Unavailable)?;
            if state.started.elapsed() >= Duration::from_secs(3600)
                || state.last_rx.elapsed() >= Duration::from_secs(60)
            {
                return Err(Error::SessionExpired);
            }
            if state.last_tx.elapsed() >= Duration::from_secs(15) {
                let packet = state.seal(wire::PING, &random::<16>()?)?;
                send(socket, peer, &packet)?;
            }
        }
        if cache
            .as_ref()
            .is_some_and(|value| Instant::now() >= value.expires)
        {
            cache = None;
        }
        let (length, source) = match socket.recv_from(&mut bytes) {
            Ok(value) => value,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue
            }
            Err(error) if crate::wire::discard_receive_error(&error) => continue,
            Err(error) => return Err(error.into()),
        };
        if source != peer {
            continue;
        }
        let packet = &bytes[..length];
        if let Some(cache) = &mut cache {
            if packet == cache.request {
                if cache.last_reply.elapsed() >= Duration::from_millis(100) {
                    send(socket, peer, &cache.response)?;
                    cache.last_reply = Instant::now();
                }
                continue;
            }
        }
        let mut state = shared.lock().map_err(|_| Error::Unavailable)?;
        let decoded = state.cipher.as_mut().ok_or(Error::Closed)?.open(packet);
        let (kind, payload) = match decoded {
            Ok(value) => value,
            Err(_) => continue,
        };
        state.last_rx = Instant::now();
        match kind {
            wire::DATA if payload.len() <= MAX_MESSAGE => deliver(tx, payload)?,
            wire::PING if payload.len() == 16 => {
                let reply = state.seal(wire::PONG, &payload)?;
                send(socket, peer, &reply)?;
            }
            wire::PONG if payload.len() == 16 => {}
            wire::CLOSE if payload.len() == 2 => return Err(Error::Closed),
            _ => {
                let _ = tx.try_send(Err(Error::UnsupportedMessage));
            }
        }
    }
    Ok(())
}

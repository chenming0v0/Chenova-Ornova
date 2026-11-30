// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    session::{self, Established, SessionParts},
    CancelHandle,
};
use crate::{Error, Result};
use std::{
    future::Future,
    net::UdpSocket,
    sync::{mpsc, Arc},
    task::{Context, Poll, Wake, Waker},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::sync::mpsc as queue;

enum Socket {
    Native(UdpSocket),
    Abstract(Arc<dyn quinn::AsyncUdpSocket>),
}

pub(crate) struct RuntimeOwner {
    cancel: CancelHandle,
    thread: Option<JoinHandle<()>>,
    done: mpsc::Receiver<()>,
}
impl RuntimeOwner {
    pub fn spawn<F, Fut>(
        socket: UdpSocket,
        server: Option<quinn::ServerConfig>,
        cancel: CancelHandle,
        operation: F,
    ) -> Result<(Self, queue::Receiver<Result<SessionParts>>)>
    where
        F: FnOnce(quinn::Endpoint) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Established>> + Send + 'static,
    {
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)?;
        socket.set_nonblocking(true)?;
        Self::spawn_socket(Socket::Native(socket), server, cancel, operation)
    }
    pub fn spawn_abstract<F, Fut>(
        socket: Arc<dyn quinn::AsyncUdpSocket>,
        server: Option<quinn::ServerConfig>,
        cancel: CancelHandle,
        operation: F,
    ) -> Result<(Self, queue::Receiver<Result<SessionParts>>)>
    where
        F: FnOnce(quinn::Endpoint) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Established>> + Send + 'static,
    {
        Self::spawn_socket(Socket::Abstract(socket), server, cancel, operation)
    }
    fn spawn_socket<F, Fut>(
        socket: Socket,
        server: Option<quinn::ServerConfig>,
        cancel: CancelHandle,
        operation: F,
    ) -> Result<(Self, queue::Receiver<Result<SessionParts>>)>
    where
        F: FnOnce(quinn::Endpoint) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Established>> + Send + 'static,
    {
        let (ready, receiver) = queue::channel(1);
        let (done_tx, done) = mpsc::sync_channel(1);
        let signal = cancel.clone();
        let thread = thread::Builder::new()
            .name("ornova-quic".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                match runtime {
                    Ok(runtime) => {
                        runtime.block_on(async {
                            let mut endpoint_config = quinn::EndpointConfig::default();
                            endpoint_config.supported_versions(vec![1]);
                            let endpoint = match match socket {
                                Socket::Native(socket) => quinn::Endpoint::new(endpoint_config, server, socket, Arc::new(quinn::TokioRuntime)),
                                Socket::Abstract(socket) => quinn::Endpoint::new_with_abstract_socket(endpoint_config, server, socket, Arc::new(quinn::TokioRuntime)),
                            } {
                                Ok(value) => value,
                                Err(error) => {
                                    let _ = ready.send(Err(error.into())).await;
                                    return;
                                }
                            };
                            let result = tokio::select! {
                                biased;
                                _ = signal.cancelled() => Err(Error::Cancelled),
                                value = operation(endpoint.clone()) => value,
                            };
                            match result {
                                Ok(established) => {
                                    let (parts, commands, events, media) =
                                        session::channels(&established, &endpoint);
                                    if ready.send(Ok(parts)).await.is_ok() {
                                        tokio::select! {
                                            biased;
                                            _ = signal.cancelled() => {},
                                            _ = session::serve(established, commands, events, media) => {},
                                        }
                                    }
                                }
                                Err(error) => {
                                    let _ = ready.send(Err(error)).await;
                                }
                            }
                            signal.cancel();
                            endpoint.close(0u32.into(), b"closed");
                            // 排空仅用于尽力发送标准关闭通知，永远不无限等待。
                            let _ = tokio::time::timeout(
                                Duration::from_millis(150),
                                endpoint.wait_idle(),
                            )
                            .await;
                        });
                        runtime.shutdown_timeout(Duration::from_millis(100));
                    }
                    Err(error) => {
                        let _ = ready.try_send(Err(error.into()));
                    }
                }
                let _ = done_tx.send(());
            })?;
        Ok((
            Self {
                cancel,
                thread: Some(thread),
                done,
            },
            receiver,
        ))
    }
    pub fn stop(&mut self) {
        self.cancel.cancel();
        if let Some(thread) = self.thread.take() {
            if self.done.recv_timeout(Duration::from_millis(800)).is_ok() || thread.is_finished() {
                let _ = thread.join();
            }
        }
    }
}
impl Drop for RuntimeOwner {
    fn drop(&mut self) {
        self.stop();
    }
}

pub(crate) fn receive<T>(
    receiver: &mut queue::Receiver<T>,
    timeout: Duration,
    cancel: &CancelHandle,
) -> Result<T> {
    receive_two(receiver, timeout, cancel, cancel, false)
}
pub(crate) fn receive_ready<T>(
    receiver: &mut queue::Receiver<T>,
    timeout: Duration,
    cancel: &CancelHandle,
) -> Result<T> {
    receive_two(receiver, timeout, cancel, cancel, true)
}
pub(crate) fn receive_two<T>(
    receiver: &mut queue::Receiver<T>,
    timeout: Duration,
    cancel: &CancelHandle,
    operation: &CancelHandle,
    prefer_ready: bool,
) -> Result<T> {
    receive_two_with_terminal(receiver, timeout, cancel, operation, prefer_ready, None)
}

pub(crate) fn receive_session_event<T>(
    receiver: &mut queue::Receiver<Result<T>>,
    timeout: Duration,
    cancel: &CancelHandle,
) -> Result<T> {
    receive_two_with_terminal(
        receiver,
        timeout,
        cancel,
        cancel,
        false,
        Some(is_closed_event::<T>),
    )?
}

fn is_closed_event<T>(event: &Result<T>) -> bool {
    matches!(event, Err(Error::Closed))
}

fn receive_two_with_terminal<T>(
    receiver: &mut queue::Receiver<T>,
    timeout: Duration,
    cancel: &CancelHandle,
    operation: &CancelHandle,
    prefer_ready: bool,
    terminal: Option<fn(&T) -> bool>,
) -> Result<T> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(Error::InvalidInput)?;
    let waker = Waker::from(Arc::new(WaitingThread(thread::current())));
    let mut context = Context::from_waker(&waker);
    loop {
        if !prefer_ready && (cancel.is_cancelled() || operation.is_cancelled()) {
            if let Some(is_terminal) = terminal {
                // 会话终态先入队再触发取消；这里只检查现有队列，不等待后续事件。
                while let Ok(value) = receiver.try_recv() {
                    if is_terminal(&value) {
                        return Ok(value);
                    }
                }
            }
            return Err(Error::Cancelled);
        }
        match receiver.poll_recv(&mut context) {
            Poll::Ready(Some(value)) => return Ok(value),
            Poll::Ready(None) => return Err(Error::Closed),
            Poll::Pending => {}
        }
        // Setup owner 在发送握手终态后会取消运行时，先取队列以保留具体错误。
        if prefer_ready && (cancel.is_cancelled() || operation.is_cancelled()) {
            return Err(Error::Cancelled);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Timeout);
        }
        // 队列就绪立即唤醒，媒体每包不增加固定轮询延迟；短等待仍检查取消。
        thread::park_timeout(remaining.min(Duration::from_millis(2)));
    }
}

struct WaitingThread(thread::Thread);
impl Wake for WaitingThread {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

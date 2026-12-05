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
                                    let (parts, commands, events, terminal, media) =
                                        session::channels(&established, &endpoint);
                                    if ready.send(Ok(parts)).await.is_ok() {
                                        tokio::select! {
                                            biased;
                                            _ = signal.cancelled() => {},
                                            _ = session::serve(established, commands, events, terminal, media) => {},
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
    receive_two_inner(receiver, timeout, cancel, operation, prefer_ready)
}

pub(crate) fn receive_session_event<T>(
    receiver: &mut queue::Receiver<T>,
    terminal: &mut queue::Receiver<Error>,
    pending_terminal: &mut Option<Error>,
    timeout: Duration,
    cancel: &CancelHandle,
) -> Result<T> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(Error::InvalidInput)?;
    let waker = Waker::from(Arc::new(WaitingThread(thread::current())));
    let mut context = Context::from_waker(&waker);
    loop {
        if cancel.is_cancelled() && pending_terminal.is_none() {
            match terminal.try_recv() {
                Ok(error) => *pending_terminal = Some(error),
                Err(_) => return Err(Error::Cancelled),
            }
        }
        match receiver.poll_recv(&mut context) {
            Poll::Ready(Some(value)) => return Ok(value),
            Poll::Ready(None) => {
                if pending_terminal.is_none() {
                    if let Ok(error) = terminal.try_recv() {
                        *pending_terminal = Some(error);
                    }
                }
                if let Some(error) = pending_terminal.take() {
                    return Err(error);
                }
                return if cancel.is_cancelled() {
                    Err(Error::Cancelled)
                } else {
                    Err(Error::Closed)
                };
            }
            Poll::Pending => {}
        }
        if pending_terminal.is_none() {
            if let Poll::Ready(Some(error)) = terminal.poll_recv(&mut context) {
                *pending_terminal = Some(error);
                // 终态由同一生产者在全部已接受 payload 后发布，再检查一次 FIFO。
                continue;
            }
        }
        if let Some(error) = pending_terminal.take() {
            return Err(error);
        }
        if cancel.is_cancelled() {
            match terminal.try_recv() {
                Ok(error) => {
                    *pending_terminal = Some(error);
                    continue;
                }
                Err(_) => return Err(Error::Cancelled),
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Timeout);
        }
        thread::park_timeout(remaining.min(Duration::from_millis(2)));
    }
}

fn receive_two_inner<T>(
    receiver: &mut queue::Receiver<T>,
    timeout: Duration,
    cancel: &CancelHandle,
    operation: &CancelHandle,
    prefer_ready: bool,
) -> Result<T> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(Error::InvalidInput)?;
    let waker = Waker::from(Arc::new(WaitingThread(thread::current())));
    let mut context = Context::from_waker(&waker);
    loop {
        if !prefer_ready && (cancel.is_cancelled() || operation.is_cancelled()) {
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

#[cfg(test)]
mod session_event_tests {
    use super::*;

    #[test]
    fn full_payload_queue_keeps_fifo_before_out_of_band_closed_terminal() {
        let (event_tx, mut events) = queue::channel(2);
        let (terminal_tx, mut terminal) = queue::channel(1);
        let cancel = CancelHandle::new();
        let mut pending_terminal = None;
        event_tx.try_send(b"first".to_vec()).unwrap();
        event_tx.try_send(b"second".to_vec()).unwrap();
        assert!(matches!(
            event_tx.try_send(b"overflow".to_vec()),
            Err(queue::error::TrySendError::Full(_))
        ));
        terminal_tx.try_send(Error::Closed).unwrap();
        cancel.cancel();

        assert_eq!(
            receive_session_event(
                &mut events,
                &mut terminal,
                &mut pending_terminal,
                Duration::from_secs(1),
                &cancel,
            )
            .unwrap(),
            b"first".to_vec()
        );
        assert_eq!(
            receive_session_event(
                &mut events,
                &mut terminal,
                &mut pending_terminal,
                Duration::from_secs(1),
                &cancel,
            )
            .unwrap(),
            b"second".to_vec()
        );
        assert!(matches!(
            receive_session_event(
                &mut events,
                &mut terminal,
                &mut pending_terminal,
                Duration::from_secs(1),
                &cancel,
            ),
            Err(Error::Closed)
        ));
    }

    #[test]
    fn empty_payload_queue_returns_remote_closed_terminal() {
        let (_event_tx, mut events) = queue::channel::<Vec<u8>>(1);
        let (terminal_tx, mut terminal) = queue::channel(1);
        let cancel = CancelHandle::new();
        let mut pending_terminal = None;
        terminal_tx.try_send(Error::Closed).unwrap();
        cancel.cancel();

        assert!(matches!(
            receive_session_event(
                &mut events,
                &mut terminal,
                &mut pending_terminal,
                Duration::from_secs(1),
                &cancel,
            ),
            Err(Error::Closed)
        ));
    }

    #[test]
    fn remote_non_closed_terminal_is_preserved() {
        let (_event_tx, mut events) = queue::channel::<Vec<u8>>(1);
        let (terminal_tx, mut terminal) = queue::channel(1);
        let cancel = CancelHandle::new();
        let mut pending_terminal = None;
        terminal_tx.try_send(Error::SessionExpired).unwrap();

        assert!(matches!(
            receive_session_event(
                &mut events,
                &mut terminal,
                &mut pending_terminal,
                Duration::from_secs(1),
                &cancel,
            ),
            Err(Error::SessionExpired)
        ));
    }

    #[test]
    fn local_cancel_without_terminal_is_bounded_and_leaves_payload_queued() {
        let (event_tx, mut events) = queue::channel(1);
        let (_terminal_tx, mut terminal) = queue::channel(1);
        let cancel = CancelHandle::new();
        let mut pending_terminal = None;
        event_tx.try_send(b"queued".to_vec()).unwrap();
        cancel.cancel();
        let started = Instant::now();

        assert!(matches!(
            receive_session_event(
                &mut events,
                &mut terminal,
                &mut pending_terminal,
                Duration::from_secs(1),
                &cancel,
            ),
            Err(Error::Cancelled)
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(events.try_recv().unwrap(), b"queued".to_vec());
    }

    #[test]
    fn empty_session_event_receive_times_out() {
        let (_event_tx, mut events) = queue::channel::<Vec<u8>>(1);
        let (_terminal_tx, mut terminal) = queue::channel(1);
        let cancel = CancelHandle::new();
        let mut pending_terminal = None;

        assert!(matches!(
            receive_session_event(
                &mut events,
                &mut terminal,
                &mut pending_terminal,
                Duration::ZERO,
                &cancel,
            ),
            Err(Error::Timeout)
        ));
    }

    #[test]
    fn normal_payloads_remain_fifo_and_closed_channels_stay_closed() {
        let (event_tx, mut events) = queue::channel(2);
        let (terminal_tx, mut terminal) = queue::channel(1);
        let cancel = CancelHandle::new();
        let mut pending_terminal = None;
        event_tx.try_send(b"first".to_vec()).unwrap();
        event_tx.try_send(b"second".to_vec()).unwrap();

        assert_eq!(
            receive_session_event(
                &mut events,
                &mut terminal,
                &mut pending_terminal,
                Duration::from_secs(1),
                &cancel,
            )
            .unwrap(),
            b"first".to_vec()
        );
        assert_eq!(
            receive_session_event(
                &mut events,
                &mut terminal,
                &mut pending_terminal,
                Duration::from_secs(1),
                &cancel,
            )
            .unwrap(),
            b"second".to_vec()
        );
        drop(event_tx);
        drop(terminal_tx);
        assert!(matches!(
            receive_session_event(
                &mut events,
                &mut terminal,
                &mut pending_terminal,
                Duration::from_secs(1),
                &cancel,
            ),
            Err(Error::Closed)
        ));
    }
}

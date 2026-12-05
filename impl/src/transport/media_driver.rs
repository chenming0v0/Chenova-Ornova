// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    media::{self, Command, MEDIA_DATAGRAM_CAP, MEDIA_MAX_STREAMS},
    media_stream::{self, StreamParts},
    CancelHandle,
};
use crate::{Error, Result};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
};

pub(crate) struct Driver {
    commands: mpsc::Receiver<Command>,
    accept: mpsc::Sender<StreamParts>,
    datagrams: mpsc::Sender<Vec<u8>>,
    dropped: Arc<AtomicU64>,
}
pub(super) fn channels() -> (media::Parts, Driver) {
    let (commands, rx) = mpsc::channel(32);
    let (accept, incoming) = mpsc::channel(8);
    let (datagrams, packets) = mpsc::channel(64);
    let dropped = Arc::new(AtomicU64::new(0));
    (
        media::Parts {
            commands,
            accept: incoming,
            datagrams: packets,
            dropped: dropped.clone(),
        },
        Driver {
            commands: rx,
            accept,
            datagrams,
            dropped,
        },
    )
}
pub(super) async fn serve(connection: quinn::Connection, mut driver: Driver) {
    let slots = Arc::new(Semaphore::new(MEDIA_MAX_STREAMS));
    let mut tasks = JoinSet::new();
    let lifetime = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(lifetime);
    let mut commands_open = true;
    loop {
        tokio::select! {
            _ = connection.closed() => break,
            _ = &mut lifetime => break,
            result = tasks.join_next(), if !tasks.is_empty() => { if matches!(result, Some(Err(_))) { break; } },
            command = driver.commands.recv(), if commands_open => {
                match command {
                    Some(Command::Open { reply, cancel }) => {
                        match slots.clone().try_acquire_owned() {
                            Ok(permit) => {
                                let connection = connection.clone();
                                tasks.spawn(async move {
                                    let opened = tokio::select! {
                                        biased;
                                        _ = cancel.cancelled() => return,
                                        result = connection.open_bi() => result,
                                    };
                                    match opened {
                                        Ok((send, recv)) => run_stream(send, recv, permit, cancel, reply).await,
                                        Err(_) => { let _ = reply.try_send(Err(Error::Closed)); },
                                    }
                                });
                            }
                            Err(_) => { let _ = reply.try_send(Err(Error::Unavailable)); }
                        }
                    }
                    Some(Command::MaxDatagram(reply)) => { let _ = reply.try_send(max_size(&connection)); }
                    Some(Command::Datagram(bytes, reply)) => {
                        let result = max_size(&connection).and_then(|max| {
                            if bytes.len() > max { return Err(Error::DatagramTooLarge); }
                            connection.send_datagram(bytes.into()).map_err(|error| match error {
                                quinn::SendDatagramError::TooLarge => Error::DatagramTooLarge,
                                quinn::SendDatagramError::UnsupportedByPeer | quinn::SendDatagramError::Disabled => Error::MissingRequiredFeature,
                                quinn::SendDatagramError::ConnectionLost(_) => Error::Closed,
                            })
                        });
                        let _ = reply.try_send(result);
                    }
                    None => commands_open = false,
                }
            }
            incoming = async {
                // reserve/acquire注册唤醒，消费端排空队列时accept立即继续。
                let queue = driver.accept.clone().reserve_owned().await.map_err(|_| Error::Closed)?;
                let permit = slots.clone().acquire_owned().await.map_err(|_| Error::Closed)?;
                let (send, recv) = connection.accept_bi().await.map_err(|_| Error::Closed)?;
                Ok::<_, Error>((queue, permit, send, recv))
            }, if !driver.accept.is_closed() => {
                let (queue, permit, send, recv) = match incoming {
                    Ok(value) => value,
                    Err(_) if driver.accept.is_closed() => continue,
                    Err(_) => break,
                };
                let (parts, worker) = media_stream::channels(CancelHandle::new());
                queue.send(parts);
                tasks.spawn(media_stream::serve(send, recv, worker, permit));
            }
            packet = connection.read_datagram() => {
                let Ok(packet) = packet else { break; };
                if packet.len() > MEDIA_DATAGRAM_CAP || driver.datagrams.try_send(packet.to_vec()).is_err() {
                    driver.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    connection.close(0u32.into(), b"closed");
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}
fn max_size(connection: &quinn::Connection) -> Result<usize> {
    connection
        .max_datagram_size()
        .map(|n| n.min(MEDIA_DATAGRAM_CAP))
        .ok_or(Error::MissingRequiredFeature)
}
async fn run_stream(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    permit: OwnedSemaphorePermit,
    cancel: CancelHandle,
    reply: mpsc::Sender<Result<StreamParts>>,
) {
    let (parts, worker) = media_stream::channels(cancel);
    if reply.try_send(Ok(parts)).is_ok() {
        media_stream::serve(send, recv, worker, permit).await;
    }
}

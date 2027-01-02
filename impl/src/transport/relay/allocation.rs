// SPDX-License-Identifier: AGPL-3.0-only
use super::{
    queue::{Bridge, Socket},
    wire::Wire,
    AllocationLease, TurnConfig,
};
use crate::{transport::runtime, CancelHandle, Error, Result};
use std::{
    net::SocketAddr,
    sync::{mpsc, Arc, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};
use tokio::sync::mpsc as queue;
use turn::client::{Client, ClientConfig};
use webrtc_util::Conn;

struct Prepare {
    peer: SocketAddr,
    reply: queue::Sender<Result<()>>,
}
pub struct TurnAllocation {
    pub(super) socket: Arc<Socket>,
    prepare: queue::Sender<Prepare>,
    prepared: bool,
    lease: AllocationLease,
}
pub(super) struct Owner {
    cancel: CancelHandle,
    thread: Option<JoinHandle<()>>,
    done: mpsc::Receiver<()>,
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(thread) = self.thread.take() {
            if self.done.recv_timeout(Duration::from_millis(800)).is_ok() || thread.is_finished() {
                let _ = thread.join();
            }
        }
    }
}
impl TurnAllocation {
    pub fn allocate(config: TurnConfig, cancel: CancelHandle, timeout: Duration) -> Result<Self> {
        config.validate()?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let budget = timeout.min(Duration::from_secs(8));
        let bridge = Bridge::new(cancel.clone());
        let worker_bridge = bridge.clone();
        let lease = AllocationLease::new(config.session_deadline, cancel.clone());
        let worker_lease = lease.clone();
        let (ready, mut response) = queue::channel(1);
        let (prepare, requests) = queue::channel(1);
        let (done_tx, done) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("ornova-turn".into())
            .spawn(move || {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => {
                        rt.block_on(run(
                            config,
                            worker_bridge.clone(),
                            budget,
                            ready,
                            requests,
                            worker_lease,
                        ));
                        // 库的定时刷新、bind和listen任务由专用runtime统一回收。
                        rt.shutdown_timeout(Duration::from_millis(100));
                    }
                    Err(_) => {
                        let _ = ready.try_send(Err(Error::Unavailable));
                    }
                }
                worker_bridge.close();
                let _ = done_tx.send(());
            })?;
        let owner = Owner {
            cancel: cancel.clone(),
            thread: Some(thread),
            done,
        };
        let local =
            runtime::receive_ready(&mut response, budget + Duration::from_secs(1), &cancel)??;
        Ok(Self {
            socket: Arc::new(Socket {
                bridge,
                local,
                _owner: Mutex::new(owner),
            }),
            prepare,
            prepared: false,
            lease,
        })
    }
    pub fn lease(&self) -> AllocationLease {
        self.lease.clone()
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.socket.local
    }
    pub fn cancel_handle(&self) -> CancelHandle {
        self.socket.bridge.cancel.clone()
    }
    /// 绑定唯一获准peer；空UDP只用于触发上游标准Permission/ChannelBind，不交媒体。
    pub fn prepare_peer(&mut self, peer: SocketAddr, timeout: Duration) -> Result<()> {
        if self.prepared || !peer.is_ipv4() || !crate::invite::valid_address(peer) {
            return Err(Error::InvalidInput);
        }
        let (reply, mut response) = queue::channel(1);
        self.prepare
            .try_send(Prepare { peer, reply })
            .map_err(|_| Error::Closed)?;
        runtime::receive(
            &mut response,
            timeout.min(Duration::from_secs(8)),
            &self.cancel_handle(),
        )??;
        self.prepared = true;
        Ok(())
    }
    pub fn close(&self) {
        self.socket.bridge.close();
    }
    pub(super) fn into_socket(self) -> Result<Arc<dyn quinn::AsyncUdpSocket>> {
        if !self.prepared {
            return Err(Error::InvalidState);
        }
        Ok(self.socket)
    }
}
async fn run(
    config: TurnConfig,
    bridge: Arc<Bridge>,
    budget: Duration,
    ready: queue::Sender<Result<SocketAddr>>,
    mut requests: queue::Receiver<Prepare>,
    lease: AllocationLease,
) {
    let setup = async {
        let wire = Wire::new(config.bind, config.server)?;
        let client = Client::new(ClientConfig {
            stun_serv_addr: String::new(),
            turn_serv_addr: config.server.to_string(),
            username: config.username.to_string(),
            password: config.password.to_string(),
            realm: config.realm.clone(),
            software: "ornova/0.2".into(),
            rto_in_ms: 200,
            conn: wire.clone(),
            vnet: None,
        })
        .await
        .map_err(|_| Error::Unavailable)?;
        client.listen().await.map_err(|_| Error::Unavailable)?;
        Ok::<_, Error>((wire, client))
    };
    let setup = tokio::select! {
        biased;
        _ = bridge.cancel.cancelled() => Err(Error::Cancelled),
        result = tokio::time::timeout(budget, setup) => result.unwrap_or(Err(Error::Timeout)),
    };
    let (wire, client) = match setup {
        Ok(v) => v,
        Err(e) => {
            let _ = ready.send(Err(e)).await;
            return;
        }
    };
    let allocation = tokio::select! {
        biased;
        _ = bridge.cancel.cancelled() => Err(Error::Cancelled),
        _ = tokio::time::sleep_until(config.credential_deadline.into()) => Err(Error::SessionExpired),
        result = tokio::time::timeout(budget, client.allocate()) => match result {
            Ok(Ok(conn)) => Ok(Arc::new(conn) as Arc<dyn Conn + Send + Sync>),
            Ok(Err(_)) => Err(Error::AuthorizationDenied),
            Err(_) => Err(Error::Timeout),
        },
    };
    let relay = match allocation {
        Ok(v) => v,
        Err(e) => {
            let _ = ready.send(Err(e)).await;
            let _ = client.close().await;
            let _ = wire.close().await;
            return;
        }
    };
    let local = relay.local_addr().map_err(|_| Error::Unavailable);
    let valid = local
        .as_ref()
        .is_ok_and(|a| a.is_ipv4() && crate::invite::valid_address(*a));
    if !valid || ready.send(local).await.is_err() {
        cleanup(&relay, &client, &wire).await;
        return;
    }
    // 业务截止始终独立执行；只有已核验媒体快照可通过lease更新。
    let activity = async {
        let request = requests.recv().await.ok_or(Error::Closed)?;
        let before = wire.channels.load(std::sync::atomic::Ordering::Acquire);
        let warmup = async {
            loop {
                // 返回值是封装长度，不能以 != 0 判断空负载发送失败。
                relay
                    .send_to(&[], request.peer)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                if wire.channels.load(std::sync::atomic::Ordering::Acquire) > before {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok(())
        };
        let result = tokio::time::timeout(Duration::from_secs(6), warmup)
            .await
            .unwrap_or(Err(Error::Timeout));
        if result.is_ok() {
            bridge.set_peer(request.peer);
        }
        let ok = result.is_ok();
        let _ = request.reply.send(result).await;
        if !ok {
            return Err(Error::Unavailable);
        }
        pump(relay.clone(), bridge.clone()).await
    };
    tokio::select! {
        biased;
        _ = bridge.cancel.cancelled() => {},
        _ = activity => {},
        _ = async { while lease.is_live() { tokio::time::sleep(Duration::from_millis(20)).await; } } => {},
    }
    bridge.close();
    cleanup(&relay, &client, &wire).await;
}
async fn cleanup(relay: &Arc<dyn Conn + Send + Sync>, client: &Client, wire: &Wire) {
    // close停止库内Refresh计时器并发送标准Refresh(0)；有界等待后关闭原生UDP。
    let _ = tokio::time::timeout(Duration::from_millis(250), relay.close()).await;
    let _ = tokio::time::timeout(Duration::from_millis(250), client.close()).await;
    let _ = wire.close().await;
}
async fn pump(relay: Arc<dyn Conn + Send + Sync>, bridge: Arc<Bridge>) -> Result<()> {
    let sender = async {
        loop {
            let notified = bridge.pending.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(packet) = bridge.pop() {
                // 上游成功返回ChannelData/Indication的线长，不是QUIC载荷长度。
                tokio::time::timeout(
                    Duration::from_secs(6),
                    relay.send_to(&packet.bytes, packet.peer),
                )
                .await
                .map_err(|_| Error::Timeout)?
                .map_err(|_| Error::Closed)?;
            } else {
                notified.await;
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), Error>(())
    };
    let receiver = async {
        let mut bytes = vec![0; 65536];
        loop {
            let (n, peer) = relay
                .recv_from(&mut bytes)
                .await
                .map_err(|_| Error::Closed)?;
            bridge.receive(&bytes[..n], peer);
        }
        #[allow(unreachable_code)]
        Ok::<(), Error>(())
    };
    tokio::select! { result = sender => result, result = receiver => result }
}

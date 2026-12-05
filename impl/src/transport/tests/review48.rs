// SPDX-License-Identifier: AGPL-3.0-only
// 报告48真实网络回归，仅由云端执行。
use super::support::{endpoint, runtime, trust};
use crate::{
    transport::{
        admission::{Authorize, EnrollAccepted, EnrollRequest},
        framing, tls,
    },
    DirectListener, Error, Identity, Invitation,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::{
    net::UdpSocket,
    sync::{mpsc, Arc},
    thread,
    time::{Duration, Instant},
};
const BUDGET: Duration = Duration::from_secs(6);

#[test]
fn reserved_invitation_disconnect_must_be_reported_to_accept() {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let mut listener =
        DirectListener::bind(host.clone(), "127.0.0.1:0".parse().unwrap(), None).unwrap();
    let invite = Invitation::from_uri(&listener.invite().unwrap()).unwrap();
    let address = listener.local_addr().unwrap();
    assert!(matches!(
        listener.accept(Duration::from_millis(1)),
        Err(Error::Timeout)
    ));
    runtime().block_on(async {
        let sender = endpoint(None);
        let peer = trust(&host);
        let connection = sender
            .connect_with(
                tls::client(&client, &peer, true).unwrap(),
                address,
                &peer.name,
            )
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        let request = EnrollRequest {
            context_id: URL_SAFE_NO_PAD.encode(invite.context),
            admission_secret: URL_SAFE_NO_PAD.encode(invite.secret.as_slice()),
            client_identity_key: URL_SAFE_NO_PAD.encode(client.public_key()),
            client_root_der: client.transport_identity().unwrap().root_certificate_der,
            request_id: URL_SAFE_NO_PAD.encode([48; 16]),
            requested_features: vec!["diagnostic_echo".into()],
        };
        framing::write_json(&mut send, &request).await.unwrap();
        let _: EnrollAccepted = framing::read_json(&mut recv).await.unwrap();
        connection.close(0u32.into(), b"client cancelled after enrollment");
        sender.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_millis(300), sender.wait_idle()).await;
    });
    let result = listener.accept(Duration::from_secs(2));
    let code = result.as_ref().err().map(Error::code);
    eprintln!("reserved disconnect accept result: {code:?}");
    listener.close();
    // 基线返回 timeout；修复后应立即报告本邀请已经无法再次登记。
    assert!(
        !matches!(result, Err(Error::Timeout)),
        "reserved invitation failure was swallowed"
    );
    assert!(
        result.is_err(),
        "enrollment must never produce an application session"
    );
}

#[test]
fn consumed_invitation_failed_authorized_write_must_be_reported() {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let mut listener = DirectListener::bind_trusted(
        host.clone(),
        "127.0.0.1:0".parse().unwrap(),
        None,
        trust(&client),
    )
    .unwrap();
    let invite = Invitation::from_uri(&listener.invite().unwrap()).unwrap();
    let address = listener.local_addr().unwrap();
    assert!(matches!(
        listener.accept(Duration::from_millis(1)),
        Err(Error::Timeout)
    ));
    let (sent_tx, sent_rx) = mpsc::sync_channel(1);
    let peer_thread = thread::spawn(move || {
        runtime().block_on(async move {
            let sender = endpoint(None);
            let peer = trust(&host);
            let mut config = tls::client(&client, &peer, false).unwrap();
            let mut flow = quinn::TransportConfig::default();
            flow.stream_receive_window(1u32.into());
            flow.receive_window(1u32.into());
            flow.max_concurrent_bidi_streams(1u32.into());
            flow.max_concurrent_uni_streams(0u32.into());
            config.transport_config(Arc::new(flow));
            let connection = sender
                .connect_with(config, address, &peer.name)
                .unwrap()
                .await
                .unwrap();
            let (mut send, recv) = connection.open_bi().await.unwrap();
            let request = Authorize {
                context_id: URL_SAFE_NO_PAD.encode(invite.context),
                admission_secret: URL_SAFE_NO_PAD.encode(invite.secret.as_slice()),
                session_id: URL_SAFE_NO_PAD.encode([49; 16]),
                requested_features: vec!["diagnostic_echo".into()],
            };
            framing::write_json(&mut send, &request).await.unwrap();
            sent_tx.send(()).unwrap();
            // 不读回应，1字节接收窗口必定使 Authorized 的 write_all 超时。
            let closed = tokio::time::timeout(BUDGET, connection.closed()).await;
            drop(recv);
            sender.close(0u32.into(), b"done");
            assert!(
                closed.is_ok(),
                "server must close the timed-out partial response"
            );
        })
    });
    sent_rx.recv_timeout(BUDGET).unwrap();
    let start = Instant::now();
    let result = listener.accept(Duration::from_secs(5));
    let elapsed = start.elapsed();
    let code = result.as_ref().err().map(Error::code);
    eprintln!("consumed write failure accept result: {code:?}, elapsed={elapsed:?}");
    listener.close();
    peer_thread.join().unwrap();
    // write_all 在3秒失败；不能继续等满本次5秒 accept 预算。
    assert!(
        elapsed < Duration::from_millis(4500),
        "consumed failure was swallowed: {elapsed:?}"
    );
    assert!(matches!(result, Err(Error::HandshakeTimeout)));
}

#[test]
fn discover_cancellation_must_return_within_one_second_and_release_socket() {
    let mut listener = DirectListener::bind(
        Identity::generate().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
    )
    .unwrap();
    let address = listener.local_addr().unwrap();
    let signal = listener.cancel_handle();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_read_timeout(Some(BUDGET)).unwrap();
    let target = sink.local_addr().unwrap();
    let operation = thread::spawn(move || {
        let result = listener.discover(target, Duration::from_millis(1800));
        // 在线程退出前释放 listener，随后验证端口可重绑。
        drop(listener);
        result
    });
    let mut packet = [0; 1200];
    sink.recv_from(&mut packet).unwrap();
    let start = Instant::now();
    signal.cancel();
    let result = operation.join().unwrap();
    let elapsed = start.elapsed();
    UdpSocket::bind(address).unwrap();
    eprintln!(
        "discover cancellation elapsed={elapsed:?}, error={:?}",
        result.as_ref().err().map(Error::code)
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "discover ignored cancellation: {elapsed:?}"
    );
    assert!(matches!(result, Err(Error::Cancelled)));
}

// SPDX-License-Identifier: AGPL-3.0-only
use super::support::*;
use crate::{
    transport::{admission::*, framing, runtime::RuntimeOwner, session::Established, tls},
    CancelHandle, DirectListener, DirectSession, Error, Identity, Invitation, PROTOCOL,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::{
    net::UdpSocket,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
const BUDGET: Duration = Duration::from_secs(5);

#[test]
fn incomplete_stream_frame_survives_recv_timeout_and_cancel_wakes_recv() {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let server_config = tls::server(&host, Some(&trust(&client))).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let cancel = CancelHandle::new();
    let client_key = client.public_key();
    let (owner, mut ready) = RuntimeOwner::spawn(
        socket,
        Some(server_config),
        cancel.clone(),
        move |endpoint| async move {
            let connection = endpoint
                .accept()
                .await
                .ok_or(Error::Closed)?
                .await
                .map_err(|_| Error::Authentication)?;
            let (send, recv) = connection.accept_bi().await.map_err(|_| Error::Closed)?;
            Ok(Established {
                media_control_profile: crate::MediaControlProfile::negotiated(
                    &connection,
                    crate::Grant::DiagnosticEcho,
                )?,
                connection,
                send,
                recv,
                peer: client_key,
                session: [1; 16],
                grant: crate::Grant::DiagnosticEcho,
            })
        },
    )
    .unwrap();
    let (partial_tx, partial_rx) = mpsc::sync_channel(1);
    let (continue_tx, continue_rx) = tokio::sync::oneshot::channel();
    let sender = thread::spawn(move || {
        runtime().block_on(async move {
            let sender = endpoint(None);
            let connection = sender
                .connect_with(
                    tls::client(&client, &trust(&host), false).unwrap(),
                    address,
                    &trust(&host).name,
                )
                .unwrap()
                .await
                .unwrap();
            let (mut send, _recv) = connection.open_bi().await.unwrap();
            send.write_all(&[0]).await.unwrap();
            partial_tx.send(()).unwrap();
            continue_rx.await.unwrap();
            send.write_all(&[5, b'h', b'e']).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            send.write_all(b"llo").await.unwrap();
            let _ = connection.closed().await;
        })
    });
    partial_rx.recv_timeout(BUDGET).unwrap();
    let parts = crate::transport::runtime::receive(&mut ready, BUDGET, &cancel)
        .unwrap()
        .unwrap();
    let mut session = DirectSession::new(parts, owner, cancel.clone());
    assert!(matches!(
        session.recv(Duration::from_millis(30)),
        Err(Error::Timeout)
    ));
    continue_tx.send(()).unwrap();
    assert_eq!(session.recv(BUDGET).unwrap(), b"hello");
    let waiting = thread::spawn(move || {
        assert!(matches!(session.recv(BUDGET), Err(Error::Cancelled)));
    });
    let start = Instant::now();
    cancel.cancel();
    waiting.join().unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));
    sender.join().unwrap();
    UdpSocket::bind(address).unwrap();
}

#[test]
fn registration_is_not_a_session_and_only_same_connection_can_retry() {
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
        let connection = sender
            .connect_with(
                tls::client(&client, &trust(&host), true).unwrap(),
                address,
                &trust(&host).name,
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
            request_id: URL_SAFE_NO_PAD.encode([4; 16]),
            requested_features: vec!["diagnostic_echo".into()],
        };
        for _ in 0..2 {
            framing::write_json(&mut send, &request).await.unwrap();
            let accepted: EnrollAccepted = framing::read_json(&mut recv).await.unwrap();
            assert_eq!(accepted.next_alpn, PROTOCOL);
        }
        assert!(matches!(
            listener.accept(Duration::from_millis(20)),
            Err(Error::Timeout)
        ));
        connection.close(0u32.into(), b"registration ended");
        sender.close(0u32.into(), b"done");
    });
    let other = Identity::generate().unwrap();
    assert!(
        DirectSession::connect(other, &invite.to_uri().unwrap(), Duration::from_millis(300))
            .is_err()
    );
    listener.close();
}

#[test]
fn wrong_token_does_not_consume_and_authorization_close_does_not_reopen() {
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
    runtime().block_on(async {
        for secret in [[99; 32], *invite.secret] {
            let sender = endpoint(None);
            let connection = sender
                .connect_with(
                    tls::client(&client, &trust(&host), false).unwrap(),
                    address,
                    &trust(&host).name,
                )
                .unwrap()
                .await
                .unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            let request = Authorize {
                context_id: URL_SAFE_NO_PAD.encode(invite.context),
                admission_secret: URL_SAFE_NO_PAD.encode(secret),
                session_id: URL_SAFE_NO_PAD.encode([5; 16]),
                requested_features: vec!["diagnostic_echo".into()],
            };
            framing::write_json(&mut send, &request).await.unwrap();
            let result: crate::Result<Authorized> = framing::read_json(&mut recv).await;
            assert_eq!(result.is_ok(), secret == *invite.secret);
            connection.close(0u32.into(), b"immediate disconnect");
            sender.close(0u32.into(), b"done");
        }
    });
    let _session = listener.accept(BUDGET).unwrap();
    assert!(matches!(
        listener.accept(Duration::from_millis(1)),
        Err(Error::InvitationUsed)
    ));
    assert!(DirectSession::connect(
        client,
        &invite.to_uri().unwrap(),
        Duration::from_millis(200)
    )
    .is_err());
}

#[test]
fn cancelling_enrollment_and_authorization_releases_port() {
    for enrollment in [true, false] {
        let host = Identity::generate().unwrap();
        let client = Identity::generate().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let mut invite = Invitation::create(&host, address, 600).unwrap();
        if !enrollment {
            invite.auth_mode = "mtls".into();
        }
        let peer = trust(&client);
        let config = tls::server(&host, if enrollment { None } else { Some(&peer) }).unwrap();
        let (stage_tx, stage_rx) = mpsc::sync_channel(1);
        let server = thread::spawn(move || {
            runtime().block_on(async move {
                socket.set_nonblocking(true).unwrap();
                let endpoint = quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    Some(config),
                    socket,
                    std::sync::Arc::new(quinn::TokioRuntime),
                )
                .unwrap();
                let connection = endpoint.accept().await.unwrap().await.unwrap();
                let (_send, mut recv) = connection.accept_bi().await.unwrap();
                if enrollment {
                    let _: EnrollRequest = framing::read_json(&mut recv).await.unwrap();
                } else {
                    let _: Authorize = framing::read_json(&mut recv).await.unwrap();
                }
                stage_tx.send(()).unwrap();
                let _ = tokio::time::timeout(BUDGET, connection.closed()).await;
            })
        });
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = socket.local_addr().unwrap();
        let cancel = CancelHandle::new();
        let signal = cancel.clone();
        let waiting = thread::spawn(move || {
            DirectSession::connect_socket_cancellable(
                client, invite, socket, address, [6; 16], BUDGET, None, signal,
            )
        });
        stage_rx.recv_timeout(BUDGET).unwrap();
        let start = Instant::now();
        cancel.cancel();
        assert!(matches!(waiting.join().unwrap(), Err(Error::Cancelled)));
        assert!(start.elapsed() < Duration::from_secs(1));
        UdpSocket::bind(local).unwrap();
        server.join().unwrap();
    }
}

#[test]
fn bad_enrollment_token_or_root_never_reserves_identity() {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let other = Identity::generate().unwrap();
    let mut listener =
        DirectListener::bind(host.clone(), "127.0.0.1:0".parse().unwrap(), None).unwrap();
    let invite = Invitation::from_uri(&listener.invite().unwrap()).unwrap();
    let address = listener.local_addr().unwrap();
    assert!(matches!(
        listener.accept(Duration::from_millis(1)),
        Err(Error::Timeout)
    ));
    runtime().block_on(async {
        for defect in ["token", "root", "application"] {
            let sender = endpoint(None);
            let connection = sender
                .connect_with(
                    tls::client(&client, &trust(&host), true).unwrap(),
                    address,
                    &trust(&host).name,
                )
                .unwrap()
                .await
                .unwrap();
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            if defect == "application" {
                send.write_all(&[0, 5, b'h', b'e', b'l', b'l', b'o'])
                    .await
                    .unwrap();
            } else {
                let request = EnrollRequest {
                    context_id: URL_SAFE_NO_PAD.encode(invite.context),
                    admission_secret: URL_SAFE_NO_PAD.encode(if defect == "token" {
                        [9; 32]
                    } else {
                        *invite.secret
                    }),
                    client_identity_key: URL_SAFE_NO_PAD.encode(client.public_key()),
                    client_root_der: if defect == "root" {
                        other.transport_identity().unwrap().root_certificate_der
                    } else {
                        client.transport_identity().unwrap().root_certificate_der
                    },
                    request_id: URL_SAFE_NO_PAD.encode([8; 16]),
                    requested_features: vec!["diagnostic_echo".into()],
                };
                framing::write_json(&mut send, &request).await.unwrap();
            }
            let rejected =
                tokio::time::timeout(BUDGET, framing::read_json::<EnrollAccepted>(&mut recv))
                    .await
                    .unwrap();
            assert!(rejected.is_err());
            sender.close(0u32.into(), b"done");
        }
    });
    let uri = invite.to_uri().unwrap();
    let connect = thread::spawn(move || DirectSession::connect(client, &uri, BUDGET));
    let mut session = listener.accept(BUDGET).unwrap();
    let mut client = connect.join().unwrap().unwrap();
    client.send(b"still available").unwrap();
    assert_eq!(session.recv(BUDGET).unwrap(), b"still available");
    client.close().unwrap();
}

#[test]
fn blocked_partial_write_closes_connection_instead_of_appending_another_frame() {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let mut config = tls::server(&host, Some(&trust(&client))).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(1u32.into());
    transport.receive_window(1u32.into());
    transport.max_concurrent_bidi_streams(1u32.into());
    transport.max_concurrent_uni_streams(0u32.into());
    config.transport_config(std::sync::Arc::new(transport));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let server = thread::spawn(move || {
        runtime().block_on(async move {
            socket.set_nonblocking(true).unwrap();
            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(config),
                socket,
                std::sync::Arc::new(quinn::TokioRuntime),
            )
            .unwrap();
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            let (_send, _recv) = connection.accept_bi().await.unwrap();
            tokio::time::timeout(Duration::from_secs(8), connection.closed())
                .await
                .unwrap();
        })
    });
    let cancel = CancelHandle::new();
    let (owner, mut ready) = RuntimeOwner::spawn(
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        None,
        cancel.clone(),
        move |endpoint| async move {
            let peer = trust(&host);
            let connection = endpoint
                .connect_with(tls::client(&client, &peer, false)?, address, &peer.name)
                .map_err(|_| Error::InvalidInput)?
                .await
                .map_err(|_| Error::Authentication)?;
            let (send, recv) = connection.open_bi().await.map_err(|_| Error::Closed)?;
            Ok(Established {
                media_control_profile: crate::MediaControlProfile::negotiated(
                    &connection,
                    crate::Grant::DiagnosticEcho,
                )?,
                connection,
                send,
                recv,
                peer: peer.public_key,
                session: [4; 16],
                grant: crate::Grant::DiagnosticEcho,
            })
        },
    )
    .unwrap();
    let parts = crate::transport::runtime::receive(&mut ready, BUDGET, &cancel)
        .unwrap()
        .unwrap();
    let mut session = DirectSession::new(parts, owner, cancel);
    let outcome = session.send(&[4; 512]);
    assert!(
        matches!(&outcome, Err(Error::Timeout)),
        "partial write send result: {outcome:?}"
    );
    assert!(session.send(b"cannot append").is_err());
    session.close().unwrap();
    server.join().unwrap();
}

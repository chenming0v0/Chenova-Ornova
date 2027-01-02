// SPDX-License-Identifier: AGPL-3.0-only
use super::support::*;
use crate::{
    transport::{admission::*, framing, tls},
    DirectListener, DirectSession, Error, Grant, Identity, Invitation, MediaControlProfile,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::{thread, time::Duration};
const BUDGET: Duration = Duration::from_secs(5);

fn enrollment(identity: &Identity, invite: &Invitation, grant: Grant) -> EnrollRequest {
    EnrollRequest {
        context_id: URL_SAFE_NO_PAD.encode(invite.context),
        admission_secret: URL_SAFE_NO_PAD.encode(invite.secret.as_slice()),
        client_identity_key: URL_SAFE_NO_PAD.encode(identity.public_key()),
        client_root_der: identity.transport_identity().unwrap().root_certificate_der,
        request_id: URL_SAFE_NO_PAD.encode([53; 16]),
        requested_features: grant.features(),
    }
}
fn authorize(invite: &Invitation, grant: Grant) -> Authorize {
    Authorize {
        context_id: URL_SAFE_NO_PAD.encode(invite.context),
        admission_secret: URL_SAFE_NO_PAD.encode(invite.secret.as_slice()),
        session_id: URL_SAFE_NO_PAD.encode([54; 16]),
        requested_features: grant.features(),
    }
}
#[test]
fn diagnostic_invitation_rejects_media_enrollment_without_reserving() {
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
        framing::write_json(
            &mut send,
            &enrollment(&client, &invite, Grant::MediaSession),
        )
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(BUDGET, framing::read_json::<EnrollAccepted>(&mut recv))
                .await
                .unwrap()
                .is_err()
        );
        sender.close(0u32.into(), b"done");
    });
    let uri = invite.to_uri().unwrap();
    let pending = thread::spawn(move || DirectSession::connect(client, &uri, BUDGET));
    let mut session = listener.accept(BUDGET).unwrap();
    let mut client = pending.join().unwrap().unwrap();
    client.send(b"grant was not consumed").unwrap();
    assert_eq!(session.recv(BUDGET).unwrap(), b"grant was not consumed");
    client.close().unwrap();
}
#[test]
fn diagnostic_mtls_rejects_media_authorize_datagram_and_additional_stream() {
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
        let sender = endpoint(None);
        let peer = trust(&host);
        for grant in [Grant::MediaSession, Grant::DiagnosticEcho] {
            let connection = sender
                .connect_with(
                    tls::client_with_grant(&client, &peer, false, grant).unwrap(),
                    address,
                    &peer.name,
                )
                .unwrap()
                .await
                .unwrap();
            assert!(connection.max_datagram_size().is_none());
            assert!(connection
                .send_datagram(Vec::from(b"media").into())
                .is_err());
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            framing::write_json(&mut send, &authorize(&invite, grant))
                .await
                .unwrap();
            let reply = tokio::time::timeout(BUDGET, framing::read_json::<Authorized>(&mut recv))
                .await
                .unwrap();
            if grant == Grant::MediaSession {
                assert!(reply.is_err());
            } else {
                assert_eq!(reply.unwrap().granted_features, ["diagnostic_echo"]);
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), connection.open_bi())
                        .await
                        .is_err()
                );
                framing::write_payload(&mut send, b"diagnostic")
                    .await
                    .unwrap();
                let mut accepted = listener.accept(BUDGET).unwrap();
                tokio::task::spawn_blocking(move || {
                    assert_eq!(accepted.recv(BUDGET).unwrap(), b"diagnostic");
                    accepted.close().unwrap();
                })
                .await
                .unwrap();
            }
            connection.close(0u32.into(), b"done");
        }
        sender.close(0u32.into(), b"done");
    });
}
#[test]
fn enrollment_close_and_unauthorized_probe_do_not_kill_in_progress_mtls() {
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
        let registration = sender
            .connect_with(
                tls::client(&client, &peer, true).unwrap(),
                address,
                &peer.name,
            )
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = registration.open_bi().await.unwrap();
        framing::write_json(
            &mut send,
            &enrollment(&client, &invite, Grant::DiagnosticEcho),
        )
        .await
        .unwrap();
        let _: EnrollAccepted = framing::read_json(&mut recv).await.unwrap();
        // 完成TLS但暂缓Authorize，使监听端确有可完成的正式任务。
        let connection = sender
            .connect_with(
                tls::client(&client, &peer, false).unwrap(),
                address,
                &peer.name,
            )
            .unwrap()
            .await
            .unwrap();
        registration.close(0u32.into(), b"enrollment closed normally");
        let stranger = Identity::generate().unwrap();
        let probe = sender
            .connect_with(
                tls::client(&stranger, &peer, false).unwrap(),
                address,
                &peer.name,
            )
            .unwrap();
        if let Ok(Ok(connection)) = tokio::time::timeout(BUDGET, probe).await {
            let _ = tokio::time::timeout(BUDGET, connection.closed()).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        framing::write_json(&mut send, &authorize(&invite, Grant::DiagnosticEcho))
            .await
            .unwrap();
        let _: Authorized = framing::read_json(&mut recv).await.unwrap();
        framing::write_payload(&mut send, b"survived")
            .await
            .unwrap();
        let mut accepted = listener.accept(BUDGET).unwrap();
        tokio::task::spawn_blocking(move || {
            assert_eq!(accepted.recv(BUDGET).unwrap(), b"survived");
            accepted.close().unwrap();
        })
        .await
        .unwrap();
        sender.close(0u32.into(), b"done");
    });
}
#[test]
fn cancelled_stun_restores_existing_socket_timeout() {
    use std::net::UdpSocket;
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let original = Duration::from_millis(432);
    socket.set_read_timeout(Some(original)).unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_read_timeout(Some(BUDGET)).unwrap();
    let target = sink.local_addr().unwrap();
    let cancel = crate::CancelHandle::new();
    let signal = cancel.clone();
    let waiter = thread::spawn(move || {
        let result = crate::stun::discover_cancellable(&socket, target, BUDGET, &signal);
        assert!(matches!(result, Err(Error::Cancelled)));
        assert_eq!(socket.read_timeout().unwrap(), Some(original));
    });
    sink.recv_from(&mut [0; 1200]).unwrap();
    cancel.cancel();
    waiter.join().unwrap();
}

#[test]
fn legacy_enrollment_fields_default_only_to_diagnostic() {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let invite = Invitation::create(&host, "127.0.0.1:39000".parse().unwrap(), 60).unwrap();
    let diagnostic =
        serde_json::to_value(enrollment(&client, &invite, Grant::DiagnosticEcho)).unwrap();
    assert!(diagnostic.get("requested_features").is_none());
    let decoded: EnrollRequest = serde_json::from_value(diagnostic).unwrap();
    assert_eq!(decoded.requested_features, ["diagnostic_echo"]);
    let media = serde_json::to_value(enrollment(&client, &invite, Grant::MediaSession)).unwrap();
    assert_eq!(
        media["requested_features"],
        serde_json::json!(["media_session"])
    );
}

fn selected_alpn(connection: &quinn::Connection) -> Option<Vec<u8>> {
    connection
        .handshake_data()
        .unwrap()
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .unwrap()
        .protocol
}

#[test]
fn media_profile_real_tls_matrix_keeps_enrollment_and_diagnostic_alpn() {
    use MediaControlProfile::{Legacy, StreamV2};
    runtime().block_on(async {
        let host = Identity::generate().unwrap();
        let client = Identity::generate().unwrap();
        let host_trust = trust(&host);
        let client_trust = trust(&client);
        for enrollment in [false, true] {
            for grant in [Grant::MediaSession, Grant::DiagnosticEcho] {
                for (client_profile, host_profile) in [
                    (Legacy, Legacy),
                    (Legacy, StreamV2),
                    (StreamV2, Legacy),
                    (StreamV2, StreamV2),
                ] {
                    let server = endpoint(Some(
                        tls::server_with_grant_profile(
                            &host,
                            if enrollment {
                                None
                            } else {
                                Some(&client_trust)
                            },
                            grant,
                            host_profile,
                        )
                        .unwrap(),
                    ));
                    let sender = endpoint(None);
                    let connecting = sender
                        .connect_with(
                            tls::client_with_grant_profile(
                                &client,
                                &host_trust,
                                enrollment,
                                grant,
                                client_profile,
                            )
                            .unwrap(),
                            server.local_addr().unwrap(),
                            &host_trust.name,
                        )
                        .unwrap();
                    let (client_connection, host_connection) =
                        tokio::time::timeout(BUDGET, async {
                            tokio::join!(connecting, async { server.accept().await.unwrap().await })
                        })
                        .await
                        .unwrap();
                    let client_connection = client_connection.unwrap();
                    let host_connection = host_connection.unwrap();
                    let v2 = grant == Grant::MediaSession
                        && client_profile == StreamV2
                        && host_profile == StreamV2;
                    let expected_alpn = if enrollment {
                        tls::ENROLL_ALPN
                    } else if v2 {
                        b"oreach-media-control/2"
                    } else {
                        crate::PROTOCOL.as_bytes()
                    };
                    for connection in [&client_connection, &host_connection] {
                        assert_eq!(selected_alpn(connection).as_deref(), Some(expected_alpn));
                        let result = MediaControlProfile::negotiated(connection, grant);
                        if enrollment {
                            assert!(matches!(result, Err(Error::Authentication)));
                        } else {
                            assert_eq!(result.unwrap(), if v2 { StreamV2 } else { Legacy });
                            if v2 {
                                assert!(MediaControlProfile::negotiated(
                                    connection,
                                    Grant::DiagnosticEcho,
                                )
                                .is_err());
                            }
                        }
                    }
                    server.close(0u32.into(), b"done");
                    sender.close(0u32.into(), b"done");
                }
            }
        }
    });
}

#[test]
fn media_profile_rejects_real_unknown_and_absent_tls_alpn() {
    use std::sync::Arc;
    runtime().block_on(async {
        let host = Identity::generate().unwrap();
        let client = Identity::generate().unwrap();
        let host_trust = trust(&host);
        for protocols in [Vec::new(), vec![b"unknown-control/99".to_vec()]] {
            let host_material = host.tls_identity().unwrap();
            let client_material = client.tls_identity().unwrap();
            let mut server_crypto = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![host_material.leaf.clone()],
                host_material.key.clone_key(),
            )
            .unwrap();
            server_crypto.alpn_protocols = protocols.clone();
            let mut client_crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(host_trust.roots().unwrap())
            .with_client_auth_cert(
                vec![client_material.leaf.clone()],
                client_material.key.clone_key(),
            )
            .unwrap();
            client_crypto.alpn_protocols = protocols.clone();
            let server = endpoint(Some(quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto).unwrap(),
            ))));
            let sender = endpoint(None);
            let connecting = sender
                .connect_with(
                    quinn::ClientConfig::new(Arc::new(
                        quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).unwrap(),
                    )),
                    server.local_addr().unwrap(),
                    &host_trust.name,
                )
                .unwrap();
            let (client_connection, host_connection) = tokio::time::timeout(BUDGET, async {
                tokio::join!(connecting, async { server.accept().await.unwrap().await })
            })
            .await
            .unwrap();
            for connection in [client_connection.unwrap(), host_connection.unwrap()] {
                assert_eq!(selected_alpn(&connection), protocols.first().cloned());
                assert!(matches!(
                    MediaControlProfile::negotiated(&connection, Grant::MediaSession),
                    Err(Error::Authentication)
                ));
            }
            server.close(0u32.into(), b"done");
            sender.close(0u32.into(), b"done");
        }
    });
}

#[test]
fn media_profile_v2_tls_does_not_bypass_authorization_or_cancelled_accept() {
    use MediaControlProfile::StreamV2;
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let invite = Invitation::create_with_grant(&host, address, 60, Grant::MediaSession).unwrap();
    let mut document: serde_json::Value = serde_json::from_str(&invite.to_json().unwrap()).unwrap();
    document["auth_mode"] = "mtls".into();
    let invite = Invitation::from_json(&document.to_string()).unwrap();
    let mut listener = DirectListener::from_socket_trusted_profile(
        host.clone(),
        socket,
        invite.clone(),
        trust(&client),
        StreamV2,
    )
    .unwrap();
    assert!(matches!(
        listener.accept(Duration::ZERO),
        Err(Error::Timeout)
    ));
    runtime().block_on(async {
        let sender = endpoint(None);
        let peer = trust(&host);
        let config =
            tls::client_with_grant_profile(&client, &peer, false, Grant::MediaSession, StreamV2)
                .unwrap();
        let connection = sender
            .connect_with(config.clone(), address, &peer.name)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            MediaControlProfile::negotiated(&connection, Grant::MediaSession).unwrap(),
            StreamV2
        );
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        framing::write_json(&mut send, &authorize(&invite, Grant::DiagnosticEcho))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(BUDGET, framing::read_json::<Authorized>(&mut recv))
                .await
                .unwrap()
                .is_err()
        );
        assert!(matches!(
            listener.accept(Duration::ZERO),
            Err(Error::Timeout)
        ));
        // 拒绝没有消费邀请；下一条 TLS 成功后仍需 Authorize，取消不能返回 Session。
        let pending = sender
            .connect_with(config, address, &peer.name)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            MediaControlProfile::negotiated(&pending, Grant::MediaSession).unwrap(),
            StreamV2
        );
        listener.cancel_handle().cancel();
        assert!(matches!(listener.accept(BUDGET), Err(Error::Cancelled)));
        sender.close(0u32.into(), b"done");
    });
}

#[test]
fn media_profile_client_cancel_and_denial_after_v2_tls_return_no_session() {
    runtime().block_on(async {
        for cancelled in [false, true] {
            let host = Identity::generate().unwrap();
            let client = Identity::generate().unwrap();
            let server = endpoint(Some(
                tls::server_with_grant_profile(
                    &host,
                    Some(&trust(&client)),
                    Grant::MediaSession,
                    MediaControlProfile::StreamV2,
                )
                .unwrap(),
            ));
            let invite = Invitation::create_with_grant(
                &host,
                server.local_addr().unwrap(),
                60,
                Grant::MediaSession,
            )
            .unwrap();
            let mut document: serde_json::Value =
                serde_json::from_str(&invite.to_json().unwrap()).unwrap();
            document["auth_mode"] = "mtls".into();
            let uri = Invitation::from_json(&document.to_string())
                .unwrap()
                .to_uri()
                .unwrap();
            let cancel = crate::CancelHandle::new();
            let signal = cancel.clone();
            let pending = thread::spawn(move || {
                DirectSession::connect_with_grant_profile_cancellable(
                    client,
                    &uri,
                    BUDGET,
                    None,
                    signal,
                    Grant::MediaSession,
                    MediaControlProfile::StreamV2,
                )
            });
            let connection = tokio::time::timeout(BUDGET, async {
                server.accept().await.unwrap().await.unwrap()
            })
            .await
            .unwrap();
            assert_eq!(
                MediaControlProfile::negotiated(&connection, Grant::MediaSession).unwrap(),
                MediaControlProfile::StreamV2
            );
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            let request: Authorize = framing::read_json(&mut recv).await.unwrap();
            if cancelled {
                cancel.cancel();
            } else {
                framing::write_json(
                    &mut send,
                    &Authorized {
                        session_id: request.session_id.clone(),
                        peer_device_id: host.device_id(),
                        granted_features: Grant::DiagnosticEcho.features(),
                    },
                )
                .await
                .unwrap();
            }
            let result = tokio::task::spawn_blocking(move || pending.join().unwrap())
                .await
                .unwrap();
            if cancelled {
                assert!(matches!(result, Err(Error::Cancelled)));
            } else {
                assert!(matches!(result, Err(Error::AuthorizationDenied)));
            }
            server.close(0u32.into(), b"done");
        }
    });
}

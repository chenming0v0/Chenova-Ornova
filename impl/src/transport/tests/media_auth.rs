// SPDX-License-Identifier: AGPL-3.0-only
use super::support::*;
use crate::{
    transport::{admission::*, framing, tls},
    DirectListener, DirectSession, Error, Grant, Identity, Invitation,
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

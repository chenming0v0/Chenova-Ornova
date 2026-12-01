// SPDX-License-Identifier: AGPL-3.0-only
// 真实双端 TLS/QUIC 回归，仅在云端运行。
use ornova::{
    stun, CancelHandle, DirectListener, DirectSession, Error, Grant, Identity, Invitation,
    MediaControlProfile, PeerTrust,
};
use std::{net::UdpSocket, thread, time::Duration};

const WAIT: Duration = Duration::from_secs(5);
use MediaControlProfile::{Legacy, StreamV2};
const MATRIX: [(MediaControlProfile, MediaControlProfile, MediaControlProfile); 4] = [
    (Legacy, Legacy, Legacy),
    (Legacy, StreamV2, Legacy),
    (StreamV2, Legacy, Legacy),
    (StreamV2, StreamV2, StreamV2),
];

fn trust(identity: &Identity) -> PeerTrust {
    identity
        .transport_identity()
        .unwrap()
        .peer_trust(identity.public_key())
        .unwrap()
}

fn manual_pair(
    host_profile: Option<MediaControlProfile>,
    client_profile: Option<MediaControlProfile>,
    grant: Grant,
) -> (DirectSession, DirectSession) {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let address = "127.0.0.1:0".parse().unwrap();
    let mut listener = match host_profile {
        Some(profile) => DirectListener::bind_with_grant_profile(
            host,
            address,
            None,
            Some(client.public_key()),
            grant,
            profile,
        ),
        None => {
            DirectListener::bind_with_grant(host, address, None, Some(client.public_key()), grant)
        }
    }
    .unwrap();
    let uri = listener.invite().unwrap();
    let pending = thread::spawn(move || match client_profile {
        Some(profile) => DirectSession::connect_with_grant_profile_cancellable(
            client,
            &uri,
            WAIT,
            None,
            CancelHandle::new(),
            grant,
            profile,
        ),
        None => DirectSession::connect_with_grant_cancellable(
            client,
            &uri,
            WAIT,
            None,
            CancelHandle::new(),
            grant,
        ),
    });
    let host = listener.accept(WAIT).unwrap();
    assert!(matches!(listener.accept(WAIT), Err(Error::InvitationUsed)));
    (host, pending.join().unwrap().unwrap())
}

fn ticketed_probe(socket: &UdpSocket) {
    // USERNAME 对传输层是透明票据；在探测后的同一端口继续正式 mTLS。
    const TICKET: &str = "p1.profile-404.opaque-ticket";
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(WAIT)).unwrap();
    let address = server.local_addr().unwrap();
    let fixture = thread::spawn(move || {
        let mut packet = [0; 1200];
        let (length, source) = server.recv_from(&mut packet).unwrap();
        assert!(length >= 24 + TICKET.len());
        assert_eq!(&packet[20..22], &[0, 6]);
        assert_eq!(&packet[24..24 + TICKET.len()], TICKET.as_bytes());
        let transaction = packet[8..20].try_into().unwrap();
        server
            .send_to(&stun::encode_binding_success(transaction, source), source)
            .unwrap();
    });
    let mapped = stun::discover_cancellable_with_username(
        socket,
        address,
        TICKET,
        WAIT,
        &CancelHandle::new(),
    )
    .unwrap();
    assert_eq!(mapped, socket.local_addr().unwrap());
    fixture.join().unwrap();
}

fn candidates_pair(
    host_profile: Option<MediaControlProfile>,
    client_profile: Option<MediaControlProfile>,
    ticketed: bool,
) -> (DirectSession, DirectSession) {
    let host = Identity::generate().unwrap();
    let client = Identity::generate().unwrap();
    let host_key = host.public_key();
    let host_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let host_address = host_socket.local_addr().unwrap();
    let client_address = client_socket.local_addr().unwrap();
    if ticketed {
        ticketed_probe(&host_socket);
        ticketed_probe(&client_socket);
    }
    let invite =
        Invitation::create_with_grant(&host, host_address, 60, Grant::MediaSession).unwrap();
    let mut document: serde_json::Value = serde_json::from_str(&invite.to_json().unwrap()).unwrap();
    document["auth_mode"] = "mtls".into();
    let invite = Invitation::from_json(&document.to_string()).unwrap();
    let peer = trust(&client);
    let mut listener = match host_profile {
        Some(profile) => DirectListener::from_socket_trusted_profile(
            host,
            host_socket,
            invite.clone(),
            peer,
            profile,
        ),
        None => DirectListener::from_socket_trusted(host, host_socket, invite.clone(), peer),
    }
    .unwrap();
    listener.set_punch_candidates(vec![client_address]).unwrap();
    // 保留无响应候选端口，验证赢家的 TLS 结果及已探测 socket 都没有被替换。
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let candidates = vec![silent.local_addr().unwrap(), host_address];
    let pending = thread::spawn(move || match client_profile {
        Some(profile) => DirectSession::connect_candidates_with_grant_profile_cancellable(
            client,
            invite,
            client_socket,
            candidates,
            [0x44; 16],
            WAIT,
            Some(host_key),
            CancelHandle::new(),
            Grant::MediaSession,
            profile,
        ),
        None => DirectSession::connect_candidates_with_grant_cancellable(
            client,
            invite,
            client_socket,
            candidates,
            [0x44; 16],
            WAIT,
            Some(host_key),
            CancelHandle::new(),
            Grant::MediaSession,
        ),
    });
    let host = listener.accept(WAIT).unwrap();
    let client = pending.join().unwrap().unwrap();
    assert_eq!(host.local_addr().unwrap(), host_address);
    assert_eq!(client.local_addr().unwrap(), client_address);
    (host, client)
}

fn check_media_pair(
    mut host: DirectSession,
    mut client: DirectSession,
    expected: MediaControlProfile,
) {
    assert_eq!(host.grant(), Grant::MediaSession);
    assert_eq!(client.grant(), Grant::MediaSession);
    assert_eq!(host.session_id(), client.session_id());
    assert!(!host.is_relay() && !client.is_relay());
    assert_eq!(host.media_control_profile(), expected);
    assert_eq!(client.media_control_profile(), expected);
    client.send(b"existing authorization stream").unwrap();
    assert_eq!(host.recv(WAIT).unwrap(), b"existing authorization stream");
    let copy = host.media().unwrap().clone();
    let host = host.into_media().unwrap();
    let client = client.into_media().unwrap();
    assert_eq!(copy.media_control_profile(), expected);
    assert_eq!(host.media_control_profile(), expected);
    assert_eq!(client.media_control_profile(), expected);
    let mut accept = client.take_acceptor().unwrap();
    let mut outgoing = host.open_bi(WAIT).unwrap();
    outgoing.write(b"host offer").unwrap();
    let mut incoming = accept.accept_bi(WAIT).unwrap();
    assert_eq!(incoming.read(WAIT).unwrap().unwrap(), b"host offer");
    incoming.write(b"client reply").unwrap();
    assert_eq!(outgoing.read(WAIT).unwrap().unwrap(), b"client reply");
    client.close().unwrap();
    host.close().unwrap();
}

#[test]
fn manual_enrollment_negotiates_all_four_profiles_and_preserves_media_getter() {
    for (client_profile, host_profile, expected) in MATRIX {
        let (host, client) = manual_pair(
            Some(host_profile),
            Some(client_profile),
            Grant::MediaSession,
        );
        check_media_pair(host, client, expected);
    }
}

#[test]
fn candidates_and_ticketed_punch_keep_socket_and_negotiated_profile() {
    for ticketed in [false, true] {
        for (client_profile, host_profile, expected) in MATRIX {
            let (host, client) =
                candidates_pair(Some(host_profile), Some(client_profile), ticketed);
            check_media_pair(host, client, expected);
        }
    }
}

#[test]
fn old_manual_and_candidates_apis_remain_legacy_against_opt_in_peers() {
    assert_eq!(MediaControlProfile::default(), Legacy);
    for (host_profile, client_profile) in [
        (None, None),
        (None, Some(StreamV2)),
        (Some(StreamV2), None),
    ] {
        let (host, client) = manual_pair(host_profile, client_profile, Grant::MediaSession);
        check_media_pair(host, client, Legacy);
        let (host, client) = candidates_pair(host_profile, client_profile, true);
        check_media_pair(host, client, Legacy);
    }
}

#[test]
fn diagnostic_grant_stays_legacy_even_when_both_callers_request_v2() {
    let (mut host, mut client) = manual_pair(Some(StreamV2), Some(StreamV2), Grant::DiagnosticEcho);
    assert_eq!(host.media_control_profile(), Legacy);
    assert_eq!(client.media_control_profile(), Legacy);
    assert!(matches!(host.media(), Err(Error::AuthorizationDenied)));
    assert!(matches!(client.media(), Err(Error::AuthorizationDenied)));
    client.send(b"diagnostic_echo unchanged").unwrap();
    assert_eq!(host.recv(WAIT).unwrap(), b"diagnostic_echo unchanged");
    client.close().unwrap();
    host.close().unwrap();
}

#[test]
fn cancelled_and_wrong_grant_profile_calls_do_not_create_sessions() {
    let client = Identity::generate().unwrap();
    let mut listener = DirectListener::bind_with_grant_profile(
        Identity::generate().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(client.public_key()),
        Grant::MediaSession,
        StreamV2,
    )
    .unwrap();
    let uri = listener.invite().unwrap();
    let cancel = CancelHandle::new();
    cancel.cancel();
    assert!(matches!(
        DirectSession::connect_with_grant_profile_cancellable(
            client.clone(),
            &uri,
            WAIT,
            None,
            cancel.clone(),
            Grant::MediaSession,
            StreamV2,
        ),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        DirectSession::connect_candidates_with_grant_profile_cancellable(
            client.clone(),
            Invitation::from_uri(&uri).unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            vec![listener.local_addr().unwrap()],
            [0x44; 16],
            WAIT,
            None,
            cancel,
            Grant::MediaSession,
            StreamV2,
        ),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        DirectSession::connect_with_grant_profile_cancellable(
            client,
            &uri,
            WAIT,
            None,
            CancelHandle::new(),
            Grant::DiagnosticEcho,
            StreamV2,
        ),
        Err(Error::AuthorizationDenied)
    ));
    listener.cancel_handle().cancel();
    assert!(matches!(listener.accept(WAIT), Err(Error::Cancelled)));
}

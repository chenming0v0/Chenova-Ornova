// SPDX-License-Identifier: AGPL-3.0-only
use ornova::{
    stun::{self, discover_cancellable_with_username, encode_binding_request_with_username},
    CancelHandle, Error,
};
use std::{net::UdpSocket, thread, time::Duration};

const TICKET: &str = "p1.eyJkZXYiOiJjYTJhODgwZTUxMjlhOTIwNjgzMmY5MzkwOGM1ZmVlOWFmMzBkYmQxOTA4NTU4Mjc5MWU5MDdmNGE1YzM2ZWE5IiwiZXBzIjpbeyJob3N0Ijoic3R1bi5leGFtcGxlLmludmFsaWQiLCJwb3J0IjozNDc4LCJ0cmFuc3BvcnQiOiJ1ZHAifV0sImV4cCI6MTc5NjEyNjQzMCwicGVlciI6ImJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmIiLCJwcm9iZSI6IjExcVlBWUt4Q3JmVlNfN1R5V1FIT2c3aGN2UGFwaU1scndJYWFQY0hVUm8iLCJzaWQiOiIxMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiIsInYiOjF9.SDEVikywFZu_1QNCf_HjEkjn9Kz9-GwOJ5qZdgwPFsk";
const TX: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

#[test]
fn onexus_grant_is_username_with_rfc_padding_and_fingerprint_under_576_bytes() {
    let packet = encode_binding_request_with_username(TX, TICKET).unwrap();
    assert_eq!(packet.len(), 528);
    assert_eq!(
        &packet[..20],
        &[
            0, 1, 1, 0xfc, 0x21, 0x12, 0xa4, 0x42, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        ]
    );
    assert_eq!(u16::from_be_bytes([packet[20], packet[21]]), 0x0006);
    assert_eq!(u16::from_be_bytes([packet[22], packet[23]]) as usize, TICKET.len());
    assert_eq!(&packet[24..24 + TICKET.len()], TICKET.as_bytes());
    let fingerprint = 24 + ((TICKET.len() + 3) & !3);
    assert_eq!(packet[24 + TICKET.len()], 0);
    assert_eq!(
        u16::from_be_bytes([packet[fingerprint], packet[fingerprint + 1]]),
        0x8028
    );
    let expected = crc32fast::hash(&packet[..fingerprint]) ^ 0x5354_554e;
    let actual = u32::from_be_bytes(
        packet[fingerprint + 4..fingerprint + 8]
            .try_into()
            .unwrap(),
    );
    assert_eq!(actual, expected);
    assert_eq!(packet.len(), fingerprint + 8);
    assert!(packet.len() <= 576);
}

#[test]
fn username_length_is_bounded_before_encoding() {
    let packet = encode_binding_request_with_username(TX, &"x".repeat(513)).unwrap();
    assert!(packet.len() <= 576);
    assert!(matches!(
        encode_binding_request_with_username(TX, &"x".repeat(514)),
        Err(Error::InvalidInput)
    ));
    assert!(matches!(
        encode_binding_request_with_username(TX, ""),
        Err(Error::InvalidInput)
    ));
}

#[test]
fn same_socket_retries_ticket_and_ignores_wrong_source_and_transaction() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let original_timeout = Duration::from_millis(432);
    socket.set_read_timeout(Some(original_timeout)).unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let server_address = server.local_addr().unwrap();
    let fixture = thread::spawn(move || {
        let mut buffer = [0; 1200];
        let (first_len, client) = server.recv_from(&mut buffer).unwrap();
        let first = buffer[..first_len].to_vec();
        assert_eq!(&first[20..22], &[0, 6]);
        assert_eq!(&first[24..24 + TICKET.len()], TICKET.as_bytes());
        let id: [u8; 12] = first[8..20].try_into().unwrap();
        let wrong_source = UdpSocket::bind("127.0.0.1:0").unwrap();
        wrong_source
            .send_to(&stun::encode_binding_success(id, client), client)
            .unwrap();
        server
            .send_to(&stun::encode_binding_success([99; 12], client), client)
            .unwrap();
        let (retry_len, retry_client) = server.recv_from(&mut buffer).unwrap();
        assert_eq!(retry_client, client);
        assert_eq!(&buffer[..retry_len], first.as_slice());
        server
            .send_to(&stun::encode_binding_success(id, client), retry_client)
            .unwrap();
    });
    let mapped = discover_cancellable_with_username(
        &socket,
        server_address,
        TICKET,
        Duration::from_secs(2),
        &CancelHandle::new(),
    )
    .unwrap();
    assert_eq!(mapped, socket.local_addr().unwrap());
    assert_eq!(socket.read_timeout().unwrap(), Some(original_timeout));
    fixture.join().unwrap();
}

#[test]
fn cancelled_ticket_discovery_restores_existing_socket_timeout() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let original_timeout = Duration::from_millis(432);
    socket.set_read_timeout(Some(original_timeout)).unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let target = server.local_addr().unwrap();
    let cancel = CancelHandle::new();
    let signal = cancel.clone();
    let waiter = thread::spawn(move || {
        let result = discover_cancellable_with_username(
            &socket,
            target,
            TICKET,
            Duration::from_secs(2),
            &signal,
        );
        assert!(matches!(result, Err(Error::Cancelled)));
        assert_eq!(socket.read_timeout().unwrap(), Some(original_timeout));
    });
    let mut packet = [0; 1200];
    let (length, _) = server.recv_from(&mut packet).unwrap();
    assert_eq!(&packet[20..22], &[0, 6]);
    assert!(length <= 576);
    cancel.cancel();
    waiter.join().unwrap();
}

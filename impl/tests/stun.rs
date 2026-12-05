// SPDX-License-Identifier: AGPL-3.0-only
use ornova::{
    stun::{self, *},
    Error,
};
use std::{net::UdpSocket, thread, time::Duration};

fn without_fingerprint(mut packet: Vec<u8>) -> Vec<u8> {
    packet.truncate(packet.len() - 8);
    let len = (packet.len() - 20) as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet
}
#[test]
fn ipv4_ipv6_fingerprint_and_transaction_checks() {
    for address in ["192.0.2.1:32853", "[2001:db8::1234]:54321"] {
        let address = address.parse().unwrap();
        let packet = encode_binding_success([2; 12], address);
        assert_eq!(decode_binding_success(&packet, [2; 12]).unwrap(), address);
        assert_eq!(
            decode_binding_success(&without_fingerprint(packet.clone()), [2; 12]).unwrap(),
            address
        );
        assert!(decode_binding_success(&packet, [3; 12]).is_err());
        for offset in [2, 4, 8, 24, packet.len() - 1] {
            let mut invalid = packet.clone();
            invalid[offset] ^= 1;
            assert!(decode_binding_success(&invalid, [2; 12]).is_err());
        }
        for end in 0..packet.len() {
            assert!(decode_binding_success(&packet[..end], [2; 12]).is_err());
        }
    }
}
#[test]
fn first_attribute_wins_and_unknown_required_returns_420() {
    let address = "192.0.2.1:1000".parse().unwrap();
    let mut response = without_fingerprint(encode_binding_success([2; 12], address));
    let first = response[20..].to_vec();
    response[25] = 9;
    response.extend(first);
    let length = (response.len() - 20) as u16;
    response[2..4].copy_from_slice(&length.to_be_bytes());
    assert!(matches!(
        decode_binding_success(&response, [2; 12]),
        Err(Error::InvalidInput)
    ));
    let mut request = without_fingerprint(encode_binding_request([3; 12]));
    request.extend_from_slice(&[0, 0x77, 0, 1, 5, 0, 0, 0]);
    request[2..4].copy_from_slice(&8u16.to_be_bytes());
    let response = binding_response(&request, address).unwrap();
    assert!(matches!(
        decode_binding_success(&response, [3; 12]),
        Err(Error::StunError(420))
    ));
}
#[test]
fn rfc_schedule_and_short_budget() {
    assert_eq!(SEND_TIMES_MS, [0, 500, 1500, 3500, 7500, 15500, 31500]);
    assert_eq!(DEFAULT_TIMEOUT, Duration::from_millis(39500));
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(matches!(
        discover(
            &socket,
            sink.local_addr().unwrap(),
            Duration::from_millis(30)
        ),
        Err(Error::DiscoveryDeadline)
    ));
    assert_eq!(socket.read_timeout().unwrap(), None);
}
#[test]
fn wrong_source_ignored_same_transaction_retried() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let server_address = server.local_addr().unwrap();
    let expected = socket.local_addr().unwrap();
    let fixture = thread::spawn(move || {
        let mut buffer = [0; 1200];
        let (length, source) = server.recv_from(&mut buffer).unwrap();
        let first = buffer[..length].to_vec();
        let response = stun::binding_response(&first, source).unwrap();
        let wrong = UdpSocket::bind("127.0.0.1:0").unwrap();
        wrong.send_to(&response, source).unwrap();
        let (length, source) = server.recv_from(&mut buffer).unwrap();
        assert_eq!(buffer[..length], first);
        server.send_to(&response, source).unwrap();
    });
    assert_eq!(
        discover(&socket, server_address, Duration::from_secs(3)).unwrap(),
        expected
    );
    fixture.join().unwrap();
}

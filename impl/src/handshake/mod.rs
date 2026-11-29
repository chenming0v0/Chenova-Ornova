// SPDX-License-Identifier: AGPL-3.0-or-later
//! 会话握手状态机驱动。
//!
//! 上层持有本结构，按 `start` / `on_packet` / `on_timeout` 的返回值收发报文；
//! 本模块不做任何 IO。

pub mod state;
pub mod transcript;

use std::sync::Arc;

use crate::codec::payload::{
    decode_bye, decode_hello, decode_hello_ack, decode_kx, encode_bye, encode_hello,
    encode_hello_ack, encode_kx,
};
use crate::codec::Packet;
use crate::consts::{PROTOCOL_VERSION, STEP_RETRIES, STEP_TIMEOUT};
use crate::crypto::{EphemeralKx, IdentityKey, SessionKeys};
use crate::error::{Error, Result};
use crate::types::payload::fingerprint_of;
use crate::types::{ByePayload, ByeReason, HelloAckPayload, HelloPayload, KxPayload, MsgType};

pub use state::{HandshakeState, Role};
pub use transcript::Transcript;

pub struct HandshakeSession {
    role: Role,
    state: HandshakeState,
    local: Arc<IdentityKey>,
    agreed_version: u8,
    retries_left: u8,
    ephemeral_id: u32,
    seq: u32,
    kx: Option<EphemeralKx>,
    peer_public: Option<[u8; 32]>,
    peer_fingerprint: Option<[u8; 16]>,
    transcript: Transcript,
    last_packet: Option<Packet>,
    session_keys: Option<SessionKeys>,
}

impl HandshakeSession {
    pub fn new(role: Role, local: Arc<IdentityKey>, ephemeral_id: u32) -> Self {
        Self {
            role,
            state: HandshakeState::Idle,
            local,
            agreed_version: PROTOCOL_VERSION,
            retries_left: STEP_RETRIES,
            ephemeral_id,
            seq: 0,
            kx: None,
            peer_public: None,
            peer_fingerprint: None,
            transcript: Transcript::new(),
            last_packet: None,
            session_keys: None,
        }
    }

    pub fn state(&self) -> HandshakeState {
        self.state
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn peer_fingerprint(&self) -> Option<[u8; 16]> {
        self.peer_fingerprint
    }

    /// 等待对端报文时返回握手超时
    pub fn next_timeout(&self) -> Option<std::time::Duration> {
        if self.state.waits_for_peer() {
            Some(STEP_TIMEOUT)
        } else {
            None
        }
    }

    /// 发起方入口：构造并返回 HELLO 报文
    pub fn start(&mut self) -> Result<Option<Packet>> {
        if self.role != Role::Initiator {
            return Err(Error::State("只有发起方可以 start"));
        }
        if self.state != HandshakeState::Idle {
            return Err(Error::State("start 只允许在 Idle 状态调用"));
        }
        let hello = HelloPayload {
            min_version: PROTOCOL_VERSION,
            max_version: PROTOCOL_VERSION,
            identity_pub: self.local.public(),
            ephemeral_id: self.ephemeral_id,
        };
        self.transcript.push_hello(&hello);
        let packet = self.build(MsgType::Hello, encode_hello(&hello))?;
        self.state = HandshakeState::HelloSent;
        self.retries_left = STEP_RETRIES;
        Ok(Some(packet))
    }

    /// 超时驱动：重发上一条报文；超过重试上限转 Failed(Timeout)
    pub fn on_timeout(&mut self) -> Result<Option<Packet>> {
        if !self.state.waits_for_peer() {
            return Ok(None);
        }
        if self.retries_left == 0 {
            self.state = HandshakeState::Failed(ByeReason::Timeout);
            return Ok(None);
        }
        self.retries_left -= 1;
        Ok(self.last_packet.clone())
    }

    /// 喂入收到的报文并推进状态机
    pub fn on_packet(&mut self, packet: &Packet) -> Result<Option<Packet>> {
        if packet.header.msg_type == MsgType::Bye {
            let bye = decode_bye(&packet.payload)?;
            self.state = HandshakeState::Failed(bye.reason);
            return Ok(None);
        }

        match (self.role, self.state, packet.header.msg_type) {
            (Role::Responder, HandshakeState::Idle, MsgType::Hello) => self.on_hello(packet),
            (Role::Responder, HandshakeState::HelloAcked, MsgType::Hello) => {
                // HELLO 重传（HELLO_ACK 丢失）：校验同一身份后重发上一条 ACK
                self.check_hello_retransmit(packet)?;
                Ok(self.last_packet.clone())
            }
            (Role::Initiator, HandshakeState::HelloSent, MsgType::HelloAck) => {
                self.on_hello_ack(packet)
            }
            (Role::Initiator, HandshakeState::KxSent, MsgType::HelloAck) => {
                // HELLO_ACK 重传（KX 丢失）：校验同一轮协商后重发上一条 KX
                self.check_hello_ack_retransmit(packet)?;
                Ok(self.last_packet.clone())
            }
            (Role::Responder, HandshakeState::HelloAcked, MsgType::Kx) => self.on_kx(packet),
            (Role::Responder, HandshakeState::Established, MsgType::Kx) => {
                // KX 重传（KX_CONFIRM 丢失）：不重复派生密钥，重发上一条 KX_CONFIRM
                Ok(self.last_packet.clone())
            }
            (Role::Initiator, HandshakeState::KxSent, MsgType::KxConfirm) => {
                self.on_kx_confirm(packet)
            }
            (Role::Initiator, HandshakeState::Established, MsgType::KxConfirm) => {
                // 重复的 KX_CONFIRM：会话已建立，忽略
                Ok(None)
            }
            _ => Err(Error::State("当前状态不接受该报文")),
        }
    }

    /// Established 后取走会话密钥与对端指纹
    pub fn into_session(self) -> Result<(SessionKeys, [u8; 16])> {
        let keys = self.session_keys.ok_or(Error::State("会话尚未建立"))?;
        let fingerprint = self.peer_fingerprint.ok_or(Error::State("缺少对端指纹"))?;
        Ok((keys, fingerprint))
    }

    fn build(&mut self, msg_type: MsgType, payload: Vec<u8>) -> Result<Packet> {
        let packet = Packet::new(msg_type, self.seq, payload)?;
        self.seq = self.seq.wrapping_add(1);
        self.last_packet = Some(packet.clone());
        Ok(packet)
    }

    fn make_bye(&mut self, reason: ByeReason) -> Result<Option<Packet>> {
        self.state = HandshakeState::Failed(reason);
        Ok(Some(
            self.build(MsgType::Bye, encode_bye(&ByePayload { reason }))?,
        ))
    }

    /// 重传 HELLO 的合法性：必须与本轮已记录的对端身份一致
    fn check_hello_retransmit(&self, packet: &Packet) -> Result<()> {
        let hello = decode_hello(&packet.payload)?;
        if Some(hello.identity_pub) != self.peer_public {
            return Err(Error::BadPayload("重传 HELLO 的对端身份与首包不一致"));
        }
        Ok(())
    }

    /// 重传 HELLO_ACK 的合法性：协商版本与对端身份必须与本轮一致
    fn check_hello_ack_retransmit(&self, packet: &Packet) -> Result<()> {
        let ack = decode_hello_ack(&packet.payload)?;
        if ack.agreed_version != self.agreed_version || Some(ack.identity_pub) != self.peer_public {
            return Err(Error::BadPayload("重传 HELLO_ACK 与本轮协商结果不一致"));
        }
        Ok(())
    }

    fn on_hello(&mut self, packet: &Packet) -> Result<Option<Packet>> {
        let hello = decode_hello(&packet.payload)?;
        // 版本协商逻辑保留通用形式：v0 双方恒定，协议升级后无需改动此处
        #[allow(clippy::unnecessary_min_or_max)]
        let agreed = hello.max_version.min(PROTOCOL_VERSION);
        if agreed < hello.min_version {
            return self.make_bye(ByeReason::VersionMismatch);
        }
        self.agreed_version = agreed;
        self.peer_public = Some(hello.identity_pub);
        self.peer_fingerprint = Some(fingerprint_of(&hello.identity_pub));
        self.transcript.push_hello(&hello);

        let ack = HelloAckPayload {
            agreed_version: agreed,
            identity_pub: self.local.public(),
            ephemeral_id: self.ephemeral_id,
        };
        self.transcript.push_hello_ack(&ack);
        let response = self.build(MsgType::HelloAck, encode_hello_ack(&ack))?;
        self.state = HandshakeState::HelloAcked;
        self.retries_left = STEP_RETRIES;
        Ok(Some(response))
    }

    fn on_hello_ack(&mut self, packet: &Packet) -> Result<Option<Packet>> {
        let ack = decode_hello_ack(&packet.payload)?;
        if ack.agreed_version != PROTOCOL_VERSION {
            return self.make_bye(ByeReason::VersionMismatch);
        }
        self.agreed_version = ack.agreed_version;
        self.peer_public = Some(ack.identity_pub);
        self.peer_fingerprint = Some(fingerprint_of(&ack.identity_pub));
        self.transcript.push_hello_ack(&ack);

        let kx = EphemeralKx::new();
        self.transcript.push_ephemeral_initiator(kx.public());
        let digest = self.transcript.finalize();
        let signature = self.local.sign(&digest);
        let payload = KxPayload {
            ephemeral_pub: *kx.public(),
            signature,
        };
        self.kx = Some(kx);
        let response = self.build(MsgType::Kx, encode_kx(&payload))?;
        self.state = HandshakeState::KxSent;
        self.retries_left = STEP_RETRIES;
        Ok(Some(response))
    }

    fn on_kx(&mut self, packet: &Packet) -> Result<Option<Packet>> {
        let kx_payload = decode_kx(&packet.payload)?;
        let peer_public = self.peer_public.ok_or(Error::State("缺少对端身份公钥"))?;
        self.transcript
            .push_ephemeral_initiator(&kx_payload.ephemeral_pub);
        let digest = self.transcript.finalize();
        if IdentityKey::verify(&peer_public, &digest, &kx_payload.signature).is_err() {
            return self.make_bye(ByeReason::BadSignature);
        }

        let kx = EphemeralKx::new();
        self.transcript.push_ephemeral_responder(kx.public());
        let confirm_digest = self.transcript.finalize();
        let signature = self.local.sign(&confirm_digest);
        let payload = KxPayload {
            ephemeral_pub: *kx.public(),
            signature,
        };
        let shared = kx.shared_secret(&kx_payload.ephemeral_pub);
        let keys = SessionKeys::derive(&shared, &kx_payload.ephemeral_pub, kx.public(), false)?;
        self.session_keys = Some(keys);
        let response = self.build(MsgType::KxConfirm, encode_kx(&payload))?;
        self.state = HandshakeState::Established;
        Ok(Some(response))
    }

    fn on_kx_confirm(&mut self, packet: &Packet) -> Result<Option<Packet>> {
        let kx_payload = decode_kx(&packet.payload)?;
        let peer_public = self.peer_public.ok_or(Error::State("缺少对端身份公钥"))?;
        self.transcript
            .push_ephemeral_responder(&kx_payload.ephemeral_pub);
        let digest = self.transcript.finalize();
        if IdentityKey::verify(&peer_public, &digest, &kx_payload.signature).is_err() {
            return self.make_bye(ByeReason::BadSignature);
        }

        let kx = self.kx.as_ref().ok_or(Error::State("缺少本地临时密钥"))?;
        let shared = kx.shared_secret(&kx_payload.ephemeral_pub);
        let keys = SessionKeys::derive(&shared, kx.public(), &kx_payload.ephemeral_pub, true)?;
        self.session_keys = Some(keys);
        self.state = HandshakeState::Established;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (HandshakeSession, HandshakeSession) {
        (
            HandshakeSession::new(
                Role::Initiator,
                Arc::new(IdentityKey::from_seed(&[1; 32])),
                0x1111_1111,
            ),
            HandshakeSession::new(
                Role::Responder,
                Arc::new(IdentityKey::from_seed(&[2; 32])),
                0x2222_2222,
            ),
        )
    }

    #[test]
    fn full_handshake_and_session_roundtrip() {
        let (mut initiator, mut responder) = pair();
        let hello = initiator.start().unwrap().unwrap();
        let ack = responder.on_packet(&hello).unwrap().unwrap();
        let kx = initiator.on_packet(&ack).unwrap().unwrap();
        let confirm = responder.on_packet(&kx).unwrap().unwrap();
        initiator.on_packet(&confirm).unwrap();

        assert_eq!(initiator.state(), HandshakeState::Established);
        assert_eq!(responder.state(), HandshakeState::Established);
        assert_eq!(
            initiator.peer_fingerprint().unwrap(),
            IdentityKey::from_seed(&[2; 32]).fingerprint()
        );

        let (initiator_keys, _) = initiator.into_session().unwrap();
        let (responder_keys, _) = responder.into_session().unwrap();
        let header = [0u8; 12];
        let sealed = initiator_keys.seal(0, &header, b"hello moon").unwrap();
        assert_eq!(
            responder_keys.open(0, &header, &sealed).unwrap(),
            b"hello moon"
        );
    }

    #[test]
    fn timeout_retries_then_fails() {
        let (mut initiator, _) = pair();
        let packet = initiator.start().unwrap().unwrap();
        assert_eq!(initiator.next_timeout(), Some(STEP_TIMEOUT));
        for _ in 0..STEP_RETRIES {
            let resent = initiator.on_timeout().unwrap().unwrap();
            assert_eq!(resent, packet);
        }
        assert_eq!(initiator.on_timeout().unwrap(), None);
        assert!(matches!(
            initiator.state(),
            HandshakeState::Failed(ByeReason::Timeout)
        ));
    }

    #[test]
    fn out_of_order_packet_rejected() {
        let (mut initiator, mut responder) = pair();
        let hello = initiator.start().unwrap().unwrap();
        responder.on_packet(&hello).unwrap();

        // Responder 在 HelloAcked 下收到 KX_CONFIRM 属乱序，应拒绝
        let stray_confirm = Packet::new(MsgType::KxConfirm, 0, vec![0u8; 96]).unwrap();
        assert!(responder.on_packet(&stray_confirm).is_err());

        // Initiator 在 HelloSent 下收到 DATA 也属乱序
        let (mut initiator2, _) = pair();
        initiator2.start().unwrap();
        let stray_data = Packet::new(MsgType::Data, 0, vec![1, 2, 3]).unwrap();
        assert!(initiator2.on_packet(&stray_data).is_err());
    }

    #[test]
    fn bye_transitions_to_failed() {
        let (mut initiator, mut responder) = pair();
        let hello = initiator.start().unwrap().unwrap();
        responder.on_packet(&hello).unwrap();
        let bye = Packet::new(
            MsgType::Bye,
            99,
            encode_bye(&ByePayload {
                reason: ByeReason::Shutdown,
            }),
        )
        .unwrap();
        initiator.on_packet(&bye).unwrap();
        assert!(matches!(
            initiator.state(),
            HandshakeState::Failed(ByeReason::Shutdown)
        ));
    }

    #[test]
    fn duplicate_hello_ack_resends_kx() {
        let (mut initiator, mut responder) = pair();
        let hello = initiator.start().unwrap().unwrap();
        let ack = responder.on_packet(&hello).unwrap().unwrap();
        let kx = initiator.on_packet(&ack).unwrap().unwrap();

        // ACK 重传：initiator 仍处 KxSent，应原样重发 KX 且状态不变
        let resent = initiator.on_packet(&ack).unwrap().unwrap();
        assert_eq!(resent, kx);
        assert_eq!(initiator.state(), HandshakeState::KxSent);

        // 握手仍可正常完成
        let confirm = responder.on_packet(&resent).unwrap().unwrap();
        initiator.on_packet(&confirm).unwrap();
        assert!(initiator.state().is_established());
        assert!(responder.state().is_established());
    }

    #[test]
    fn duplicate_hello_resends_ack() {
        let (mut initiator, mut responder) = pair();
        let hello = initiator.start().unwrap().unwrap();
        let ack = responder.on_packet(&hello).unwrap().unwrap();

        let resent = responder.on_packet(&hello).unwrap().unwrap();
        assert_eq!(resent, ack);
        assert_eq!(responder.state(), HandshakeState::HelloAcked);

        let kx = initiator.on_packet(&resent).unwrap().unwrap();
        let confirm = responder.on_packet(&kx).unwrap().unwrap();
        initiator.on_packet(&confirm).unwrap();
        assert!(initiator.state().is_established());
    }

    #[test]
    fn duplicate_kx_resends_kx_confirm() {
        let (mut initiator, mut responder) = pair();
        let hello = initiator.start().unwrap().unwrap();
        let ack = responder.on_packet(&hello).unwrap().unwrap();
        let kx = initiator.on_packet(&ack).unwrap().unwrap();
        let confirm = responder.on_packet(&kx).unwrap().unwrap();
        initiator.on_packet(&confirm).unwrap();

        // KX 重传：responder 已 Established，应重发 KX_CONFIRM 且不重复派生
        let resent = responder.on_packet(&kx).unwrap().unwrap();
        assert_eq!(resent, confirm);
        assert_eq!(responder.state(), HandshakeState::Established);
    }
}

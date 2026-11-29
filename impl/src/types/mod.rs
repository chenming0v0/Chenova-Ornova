// SPDX-License-Identifier: AGPL-3.0-or-later
//! 报文与信令的数据类型。

pub mod header;
pub mod payload;

pub use header::{MsgType, PacketHeader};
pub use payload::{
    AddressRequest, AddressResponse, BeaconAck, ByePayload, ByeReason, CandidateRequest,
    DeviceInfo, HelloAckPayload, HelloPayload, KxConfirmPayload, KxPayload, RegisterRequest,
    RegisterResponse, SessionRequest, SessionResponse,
};

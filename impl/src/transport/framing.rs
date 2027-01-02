// SPDX-License-Identifier: AGPL-3.0-only
use crate::{Error, Result, MAX_MESSAGE};
use quinn::{RecvStream, SendStream};
use serde::{de::DeserializeOwned, Serialize};
use std::time::Duration;
use zeroize::Zeroizing;

pub(crate) const WRITE_BUDGET: Duration = Duration::from_secs(3);
pub(crate) const CONTROL_LIMIT: usize = 16 * 1024;
pub(crate) async fn write_json<T: Serialize>(stream: &mut SendStream, value: &T) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::InvalidInput)?);
    if bytes.len() > CONTROL_LIMIT {
        return Err(Error::InvalidInput);
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(bytes.len() + 4));
    frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(&bytes);
    write(stream, &frame).await
}
pub(crate) async fn read_json<T: DeserializeOwned>(stream: &mut RecvStream) -> Result<T> {
    let mut header = [0; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|_| Error::Closed)?;
    let length = u32::from_be_bytes(header) as usize;
    if length > CONTROL_LIMIT {
        return Err(Error::InvalidInput);
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    stream
        .read_exact(&mut bytes)
        .await
        .map_err(|_| Error::Closed)?;
    serde_json::from_slice(&bytes).map_err(|_| Error::InvalidInput)
}
pub(crate) async fn read_payload(stream: &mut RecvStream) -> Result<Vec<u8>> {
    let mut header = [0; 2];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|_| Error::Closed)?;
    let length = usize::from(u16::from_be_bytes(header));
    if length > MAX_MESSAGE {
        return Err(Error::DatagramTooLarge);
    }
    let mut bytes = vec![0; length];
    stream
        .read_exact(&mut bytes)
        .await
        .map_err(|_| Error::Closed)?;
    Ok(bytes)
}
pub(crate) async fn write_payload(stream: &mut SendStream, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_MESSAGE {
        return Err(Error::DatagramTooLarge);
    }
    let mut frame = Vec::with_capacity(bytes.len() + 2);
    frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    frame.extend_from_slice(bytes);
    write(stream, &frame).await
}
async fn write(stream: &mut SendStream, bytes: &[u8]) -> Result<()> {
    tokio::time::timeout(WRITE_BUDGET, stream.write_all(bytes))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Closed)
}

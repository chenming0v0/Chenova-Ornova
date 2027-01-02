// SPDX-License-Identifier: AGPL-3.0-only
//! Oreach 接线示例：角色、租约、通道白名单及业务封套均由产品层提供。
use ornova::{Error, MediaSession, MediaStream, Result};
use std::{
    io::{Read, Write},
    net::TcpStream,
    thread,
    time::Duration,
};
const WAIT: Duration = Duration::from_secs(30);

/// 调用前验证SessionLease、generation与loopback固定端口白名单。
/// header为合同TcpRouteHeader的JSON，发送u32大端长度后透传TCP字节。
pub fn connect_tcp(session: &MediaSession, local: TcpStream, header: &[u8]) -> Result<()> {
    if header.is_empty() || header.len() > 1024 {
        return Err(Error::InvalidInput);
    }
    let mut stream = session.open_bi(WAIT)?;
    stream.write(&(header.len() as u32).to_be_bytes())?;
    stream.write(header)?;
    copy_tcp(session, local, stream)
}
fn copy_tcp(session: &MediaSession, mut local: TcpStream, stream: MediaStream) -> Result<()> {
    let mut upstream = local.try_clone()?;
    let control = local.try_clone()?;
    let stream_cancel = stream.cancel_handle();
    let route_cancel = session.cancel_handle();
    let (mut send, mut recv) = stream.split();
    // 同步API放产品工作线程；不得阻塞调用方异步runtime的唯一执行线程。
    upstream.set_read_timeout(Some(Duration::from_millis(100)))?;
    local.set_write_timeout(Some(Duration::from_secs(3)))?;
    let failure_cancel = stream_cancel.clone();
    let forward = thread::spawn(move || -> Result<()> {
        let result = (|| -> Result<()> {
            let mut buffer = [0; 16 * 1024];
            loop {
                if route_cancel.is_cancelled() || send.cancel_handle().is_cancelled() {
                    return Err(Error::Cancelled);
                }
                match upstream.read(&mut buffer) {
                    Ok(0) => {
                        send.finish()?;
                        return Ok(());
                    }
                    Ok(n) => send.write(&buffer[..n])?,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        })();
        if result.is_err() {
            failure_cancel.cancel();
        }
        result
    });
    let reverse = (|| -> Result<()> {
        loop {
            match recv.read(Duration::from_millis(100)) {
                Ok(Some(bytes)) => local.write_all(&bytes)?,
                Ok(None) => {
                    local.shutdown(std::net::Shutdown::Write)?;
                    return Ok(());
                }
                Err(Error::Timeout) => {}
                Err(error) => return Err(error),
            }
        }
    })();
    if reverse.is_err() {
        stream_cancel.cancel();
        let _ = control.shutdown(std::net::Shutdown::Both);
    }
    // 正常反向FIN后继续等正向EOF，保留TCP半关闭；route cancel可打断该等待。
    let sent = forward.join().map_err(|_| Error::Unavailable)?;
    reverse.and(sent)
}

/// 产品层唯一dispatcher持有take_datagrams()；在此加上固定10字节业务封套。
pub fn send_udp(
    session: &MediaSession,
    wire_media_id: u64,
    channel: u8,
    packet: &[u8],
) -> Result<()> {
    if wire_media_id == 0 || !(3..=5).contains(&channel) {
        return Err(Error::InvalidInput);
    }
    let max = session.max_datagram_size()?;
    if packet.len().saturating_add(10) > max {
        return Err(Error::DatagramTooLarge);
    }
    let mut frame = Vec::with_capacity(10 + packet.len());
    frame.extend_from_slice(&[1, channel]);
    frame.extend_from_slice(&wire_media_id.to_be_bytes());
    frame.extend_from_slice(packet);
    session.send_datagram(&frame)
}
fn main() {
    println!("由Oreach注入已批准的media_session、loopback TCP和通道封套；示例函数见源码。");
}

// SPDX-License-Identifier: AGPL-3.0-only
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ornova::{
    DirectListener, DirectSession, Error, Identity, Invitation, Result, PROTOCOL, VERSION,
};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

fn main() {
    if let Err(error) = run() {
        eprintln!(
            "{}",
            serde_json::json!({"status":"error", "code":error.code(), "message":if matches!(error, Error::UnsupportedVersion) { "请在对端重新生成邀请" } else { error.code() }})
        );
        std::process::exit(1);
    }
}
fn identity(path: &str) -> Result<Identity> {
    let value = Zeroizing::new(fs::read_to_string(path)?);
    Identity::from_pkcs8_pem(&value)
}
fn private_file(path: &str, contents: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    Ok(())
}
fn invitation(path: &str) -> Result<String> {
    let value = Zeroizing::new(fs::read_to_string(path)?);
    let invite = if value.starts_with("ornova://") {
        Invitation::from_uri(value.trim())?
    } else {
        Invitation::from_json(&value)?
    };
    invite.to_uri()
}
fn run() -> Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [command] if command == "version" || command == "--version" => {
            println!("ornova {VERSION} {PROTOCOL}")
        }
        [command, file] if command == "identity" => {
            let identity = Identity::generate()?;
            let pem = Zeroizing::new(identity.to_pkcs8_pem()?);
            private_file(file, pem.as_bytes())?;
            println!(
                "{}",
                serde_json::json!({"status":"created", "device_id":identity.device_id()})
            );
        }
        [command, identity_file] if command == "transport-identity" => {
            println!(
                "{}",
                serde_json::to_string(&identity(identity_file)?.transport_identity()?)
                    .map_err(|_| Error::InvalidInput)?
            );
        }
        [command, identity_file, address, invite_file] if command == "listen" => {
            let address: SocketAddr = address.parse().map_err(|_| Error::InvalidInput)?;
            if Path::new(invite_file).exists() {
                return Err(Error::InvalidInput);
            }
            let mut listener = DirectListener::bind(identity(identity_file)?, address, None)?;
            let uri = Zeroizing::new(listener.invite()?);
            private_file(invite_file, uri.as_bytes())?;
            println!(
                "{}",
                serde_json::json!({"status":"listening", "address":listener.local_addr()?.to_string()})
            );
            let mut session = listener.accept(Duration::from_secs(120))?;
            println!(
                "{}",
                serde_json::json!({"status":"connected", "session_id":session.session_id(), "peer_device_id":session.peer_device_id(), "peer_public_key":URL_SAFE_NO_PAD.encode(session.peer_public_key()), "protocol":PROTOCOL, "transport":ornova::TRANSPORT})
            );
            loop {
                match session.recv(Duration::from_secs(60)) {
                    Ok(message) => {
                        session.send(&message)?;
                        println!(
                            "{}",
                            serde_json::json!({"status":"echo", "bytes":message.len(), "message":String::from_utf8_lossy(&message)})
                        );
                    }
                    Err(Error::Closed) => break,
                    Err(error) => return Err(error),
                }
            }
            println!("{}", serde_json::json!({"status":"closed"}));
        }
        [command, identity_file, invite_file, message] if command == "connect" => {
            let invite = Zeroizing::new(invitation(invite_file)?);
            let mut session =
                DirectSession::connect(identity(identity_file)?, &invite, Duration::from_secs(20))?;
            let start = Instant::now();
            session.send(message.as_bytes())?;
            let response = session.recv(Duration::from_secs(5))?;
            if response != message.as_bytes() {
                return Err(Error::Authentication);
            }
            println!(
                "{}",
                serde_json::json!({"status":"echo", "session_id":session.session_id(), "peer_device_id":session.peer_device_id(), "peer_public_key":URL_SAFE_NO_PAD.encode(session.peer_public_key()), "protocol":PROTOCOL, "transport":ornova::TRANSPORT, "message":String::from_utf8_lossy(&response), "rtt_ms":start.elapsed().as_secs_f64()*1000.0})
            );
            session.close()?;
        }
        [command, bind, server] if command == "stun" => {
            let bind: SocketAddr = bind.parse().map_err(|_| Error::InvalidInput)?;
            let server: SocketAddr = server.parse().map_err(|_| Error::InvalidInput)?;
            let socket = std::net::UdpSocket::bind(bind)?;
            let mapped = ornova::stun::discover(&socket, server, ornova::stun::DEFAULT_TIMEOUT)?;
            println!(
                "{}",
                serde_json::json!({"status":"mapped", "local":socket.local_addr()?.to_string(), "mapped":mapped.to_string()})
            );
        }
        _ => {
            eprintln!("ornova version\nornova identity <new-private.pem>\nornova transport-identity <private.pem>\nornova listen <private.pem> <advertised-ip:port> <new-invite-file>\nornova connect <private.pem> <invite-file> <message>\nornova stun <bind-ip:port> <server-ip:port>");
            return Err(Error::InvalidInput);
        }
    }
    Ok(())
}

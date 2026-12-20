use super::Channel;
use anyhow::{Context, Result, ensure};
use puressh::{
    cert::{Certificate, is_cert_name},
    client::AlgoOverrides,
    config::{AlgoCategory, default_algorithms},
    driver::{ClientDriver, Event as DriverEvent},
    hazmat::format::Reader,
    hostkey::{HostKeyVerify, verify_signature},
    key::PublicKey,
    known_hosts::{KnownHosts, LookupResult},
};
use serde_bytes::ByteBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use weirwall_weir::connect::{Command, Event, Identity, Peer, Trust};

pub(super) struct Stream {
    socket: TcpStream,
    driver: Box<ClientDriver>,
}

async fn known_hosts(trust: Trust) -> Result<KnownHosts> {
    let (mut text, certs) = match trust {
        Trust::Extend(certs) => {
            let mut text = String::new();
            for file in ["/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"] {
                match tokio::fs::read_to_string(file).await {
                    Ok(contents) => {
                        text.push_str(&contents);
                        text.push('\n');
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e.into()),
                }
            }
            (text, certs)
        }
        Trust::Replace(certs) => (String::new(), certs),
    };
    for cert in certs {
        let mut ca = PublicKey::parse_authorized_keys_line(std::str::from_utf8(&cert)?)?;
        ca.set_comment("");
        // Canonicalize first so a comment cannot inject another known_hosts line.
        text.push_str(&format!(
            "@cert-authority * {}\n",
            ca.to_authorized_keys_line()
        ));
    }
    Ok(KnownHosts::from_bytes(text.as_bytes()))
}

fn identity(
    host: &str,
    port: u16,
    known: &KnownHosts,
    blob: &[u8],
) -> Result<(Identity, Result<(), String>)> {
    let kind = std::str::from_utf8(Reader::new(blob).read_string()?)?;
    let (key, certificate, status) = if is_cert_name(kind) {
        let cert = Certificate::parse(blob)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let validation = known
            .verify_host_cert(
                host,
                port,
                &cert,
                &default_algorithms(AlgoCategory::CaSignature),
                now,
            )
            .map_err(|error| error.to_string());
        (
            ByteBuf::from(cert.embedded_pubkey_blob()),
            Some(ByteBuf::from(blob)),
            validation,
        )
    } else {
        let validation = match known.lookup(host, port, kind, blob) {
            LookupResult::Match => Ok(()),
            LookupResult::Unknown => Err("unknown host key".into()),
            LookupResult::Mismatch { .. } => Err("host key mismatch".into()),
            LookupResult::Revoked => Err("revoked host key".into()),
            _ => Err("untrusted host key".into()),
        };
        (ByteBuf::from(blob), None, validation)
    };
    Ok((Identity::Ssh { key, certificate }, status))
}

// Bind the exchange signature to the negotiated algorithm, including the
// RSA hash choice, which cannot be inferred from the public key alone.
struct ExchangeKey {
    algorithm: &'static str,
    blob: Vec<u8>,
}

impl HostKeyVerify for ExchangeKey {
    fn algorithm(&self) -> &'static str {
        self.algorithm
    }

    fn from_public_blob(_: &[u8]) -> puressh::Result<Self> {
        Err(puressh::Error::Protocol("missing negotiated algorithm"))
    }

    fn verify(&self, msg: &[u8], signature: &[u8]) -> puressh::Result<()> {
        verify_signature(self.algorithm, &self.blob, msg, signature)
    }
}

fn algorithms() -> impl Iterator<Item = &'static str> {
    [
        "ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "rsa-sha2-512-cert-v01@openssh.com",
        "rsa-sha2-256-cert-v01@openssh.com",
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ]
    .into_iter()
}

pub(super) async fn start(
    mut socket: TcpStream,
    host: String,
    trust: Trust,
) -> Result<(Stream, Peer)> {
    let remote = socket.peer_addr()?;
    let known = known_hosts(trust).await?;
    let mut options = AlgoOverrides::default();
    options.kex_algorithms = Some(
        [
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
        ]
        .map(String::from)
        .into(),
    );
    options.host_key_algorithms = Some(algorithms().map(String::from).collect());
    let mut driver = Box::new(ClientDriver::new(
        options,
        Box::new(|reply, runner| {
            let mut reader = Reader::new(reply);
            reader.read_u8()?;
            let blob = reader.read_string()?;
            // Never allow a rekey to switch away from the guest-approved identity.
            if let Some((initial, _)) = runner.initial_host_key_sig()
                && initial != blob
            {
                return Err(puressh::Error::HostKeyRejected);
            }
            let negotiated = runner
                .negotiated()
                .ok_or(puressh::Error::Protocol("missing KEX"))?;
            let algorithm = algorithms()
                .find(|name| *name == negotiated.host_key)
                .ok_or(puressh::Error::HostKeyRejected)?;
            Ok(Box::new(ExchangeKey {
                algorithm,
                blob: blob.to_vec(),
            }))
        }),
    ));
    driver.start(Instant::now())?;
    let mut buf = vec![0; 8192];
    loop {
        while let Some(frame) = driver.poll_transmit() {
            socket.write_all(&frame).await?;
        }
        if driver.handshake_done() {
            break;
        }
        let n = socket.read(&mut buf).await?;
        ensure!(n != 0, "EOF during SSH handshake");
        driver.handle_input(&buf[..n], Instant::now())?;
    }
    ensure!(matches!(
        driver.poll_event(),
        Some(DriverEvent::HandshakeComplete)
    ));
    let (blob, _) = driver
        .initial_host_key_sig()
        .context("missing SSH host key")?;
    let (identity, validation) = identity(&host, remote.port(), &known, blob)?;
    let peer = Peer {
        address: remote.ip(),
        identity,
        validation,
    };
    Ok((Stream { socket, driver }, peer))
}

impl Stream {
    pub(super) fn session_id(&self) -> ByteBuf {
        ByteBuf::from(self.driver.session_id())
    }

    pub(super) async fn relay(self, mut channel: Channel) -> Result<()> {
        let Self {
            mut socket,
            mut driver,
        } = self;
        let (mut reader, mut writer) = socket.split();
        let mut buf = vec![0; 8192];
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        let mut frame = Vec::new();
        let mut offset = 0;
        let mut next_frame = None;
        let mut disconnected = false;
        loop {
            let pending = driver.has_pending_events();
            if disconnected && !pending {
                return Ok(());
            }
            driver.handle_timeout(Instant::now())?;
            if offset == frame.len() {
                frame = next_frame
                    .take()
                    .or_else(|| driver.poll_transmit())
                    .unwrap_or_default();
                offset = 0;
            }
            // Keep reading during a partial write, but bound automatic replies
            // (e.g. SSH ping) when the peer stops draining its socket.
            if next_frame.is_none() {
                next_frame = driver.poll_transmit();
            }
            tokio::select! {
                _ = tick.tick() => {}
                n = writer.write(&frame[offset..]), if !frame.is_empty() => {
                    let n = n?;
                    ensure!(n != 0, "SSH write stalled");
                    offset += n;
                }
                command = channel.requests.recv(), if frame.is_empty() => {
                    let Some(bytes) = command else {return Ok(())};
                    super::check_subject(&channel.subject).await?;
                    match weirwall_weir::from_slice::<Command>(&bytes)? {
                        Command::Close | Command::Abort => return Ok(()),
                        Command::Data(payload) => {
                            ensure!(!payload.is_empty() && payload.len() <= 256 * 1024);
                            ensure!(matches!(payload[0], 1..=6 | 50..=255));
                            driver.enqueue_payload(&payload)?;
                        }
                        _ => anyhow::bail!("expected SSH payload"),
                    }
                }
                permit = channel.replies.reserve(), if pending => {
                    let permit = permit?;
                    super::check_subject(&channel.subject).await?;
                    let Some(DriverEvent::AppData(packet)) = driver.poll_event() else {
                        anyhow::bail!("unexpected SSH event");
                    };
                    if packet.first() == Some(&52) { // SSH_MSG_USERAUTH_SUCCESS
                        driver.notify_auth_success();
                    }
                    let data = weirwall_weir::to_vec(&Event::Data(packet.into()))?;
                    ensure!(data.len() <= super::LIMIT);
                    permit.send((channel.id, super::Response::Data(data)));
                }
                n = reader.read(&mut buf), if !pending && next_frame.is_none() => {
                    let n = n?;
                    if n == 0 {return Ok(());}
                    match driver.handle_input(&buf[..n], Instant::now()) {
                        Err(puressh::Error::Disconnected{..}) => disconnected = true,
                        result => result?,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use puressh::hostkey::{Ed25519HostKey, HostKey};

    #[tokio::test]
    async fn ssh_known_hosts_and_ca_scope() -> Result<()> {
        let blob = Ed25519HostKey::from_seed(rand::random()).public_blob();
        let line = PublicKey::parse_wire_blob(&blob)?.to_authorized_keys_line();
        let entries = format!("[localhost]:2222 {line}\n@revoked [localhost]:2223 {line}\n");
        let known = KnownHosts::from_bytes(entries.as_bytes());
        assert!(identity("localhost", 2222, &known, &blob)?.1.is_ok());
        assert!(identity("localhost", 2223, &known, &blob)?.1.is_err());
        assert!(identity("localhost", 22, &known, &blob)?.1.is_err());

        // CA trust must not pin the CA as a bare server key, even if a
        // comment contains another known_hosts entry.
        let ca = format!("{line} comment\nlocalhost {line}").into_bytes();
        let known = known_hosts(Trust::Replace(vec![ca.into()])).await?;
        assert!(identity("localhost", 22, &known, &blob)?.1.is_err());
        Ok(())
    }
}

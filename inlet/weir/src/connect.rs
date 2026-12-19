//! CBOR protocol for explicitly bound builtin:connect upstreams.
use super::{Connection, Session, UpstreamResponse, from_slice, to_vec};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::{cell::Cell, net::IpAddr};

pub const NAME: &str = "builtin:connect";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Trust {
    /// Add to system trust. An empty list uses system trust alone.
    Extend(Vec<ByteBuf>),
    /// Use only the supplied anchors, possibly none.
    Replace(Vec<ByteBuf>),
}

impl Default for Trust {
    fn default() -> Self {
        Self::Extend(vec![])
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Transport {
    Tcp,
    /// Anchors are DER certificates or PEM bundles.
    Tls(Trust),
    /// Anchors are OpenSSH CA public key lines.
    Ssh(Trust),
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Command {
    Open {
        host: String,
        port: u16,
        transport: Transport,
    },
    Select(Vec<IpAddr>),
    Approve,
    Abort,
    /// One SSH payload (including message number), or a TCP/TLS byte string.
    Data(ByteBuf),
    /// Half-close TCP/TLS writes.
    Shutdown,
    Close,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub enum Identity {
    Tls {
        chain: Vec<ByteBuf>,
    },
    Ssh {
        key: ByteBuf,
        certificate: Option<ByteBuf>,
    },
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct Peer {
    pub address: IpAddr,
    pub identity: Identity,
    /// Includes name and time checks. For a bare SSH key this is a known_hosts match.
    pub validation: Result<(), String>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub enum Event {
    Resolved(Vec<IpAddr>),
    Peer(Peer),
    Connected {
        address: IpAddr,
        ssh_session_id: Option<ByteBuf>,
    },
    Data(ByteBuf),
}

pub struct Stream<'a> {
    connection: Connection<'a>,
    pub address: IpAddr,
    pub ssh_session_id: Option<ByteBuf>,
    ended: Cell<bool>,
}

fn send(connection: &Connection<'_>, command: Command) {
    connection.send(to_vec(&command).unwrap());
}

async fn event(connection: &Connection<'_>) -> Result<Option<Event>, &'static str> {
    match connection.recv().await {
        UpstreamResponse::Data(bytes) => from_slice(&bytes)
            .map(Some)
            .map_err(|_| "invalid connect event"),
        UpstreamResponse::End => Ok(None),
        UpstreamResponse::Denied { .. } => Err("connection denied"),
        UpstreamResponse::Error => Err("connection failed"),
    }
}

impl Session {
    /// Select only acceptable addresses. Reject untrusted peers unless the
    /// caller has another way to authenticate them, such as a pinned key.
    pub async fn connect(
        &self,
        upstream: &str,
        host: &str,
        port: u16,
        transport: Transport,
        select: impl FnOnce(Vec<IpAddr>) -> Vec<IpAddr>,
        approve: impl FnOnce(&Peer) -> bool,
    ) -> Result<Stream<'_>, &'static str> {
        let connection = self.open(upstream);
        let secure = !matches!(transport, Transport::Tcp);
        send(
            &connection,
            Command::Open {
                host: host.to_owned(),
                port,
                transport,
            },
        );
        let Some(Event::Resolved(addresses)) = event(&connection).await? else {
            return Err("expected addresses");
        };
        let selected = select(addresses);
        let denied = selected.is_empty();
        send(&connection, Command::Select(selected));
        if denied {
            return Err("no approved address");
        }
        if secure {
            let Some(Event::Peer(peer)) = event(&connection).await? else {
                return Err("expected peer");
            };
            if !approve(&peer) {
                send(&connection, Command::Abort);
                return Err("peer rejected");
            }
            send(&connection, Command::Approve);
        }
        let Some(Event::Connected {
            address,
            ssh_session_id,
        }) = event(&connection).await?
        else {
            return Err("expected connection");
        };
        Ok(Stream {
            connection,
            address,
            ssh_session_id,
            ended: Cell::new(false),
        })
    }
}

impl Stream<'_> {
    pub fn send(&self, bytes: Vec<u8>) {
        send(&self.connection, Command::Data(bytes.into()));
    }

    pub async fn recv(&self) -> Result<Option<Vec<u8>>, &'static str> {
        if self.ended.get() {
            return Ok(None);
        }
        match event(&self.connection).await {
            Ok(Some(Event::Data(bytes))) => Ok(Some(bytes.into_vec())),
            other => {
                self.ended.set(true);
                match other? {
                    None => Ok(None),
                    _ => Err("unexpected connect event"),
                }
            }
        }
    }

    pub fn shutdown(&self) {
        send(&self.connection, Command::Shutdown);
    }

    pub fn close(self) {
        if !self.ended.get() {
            send(&self.connection, Command::Close);
        }
    }
}

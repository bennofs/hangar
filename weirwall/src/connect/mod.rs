//! One operation owns the entire connection. No ambient address grants.
mod ssh;
#[cfg(test)]
pub(crate) mod ssh_server;
#[cfg(test)]
mod tests;
mod tls;

use crate::{
    policy::LIMIT,
    transport::{Replies, Requests},
};
use anyhow::{Context, Result, ensure};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, lookup_host},
    time::timeout,
};
pub use weirwall_weir::connect::NAME;
use weirwall_weir::{RequestId, UpstreamResponse as Response, connect::*, from_slice, to_vec};

const DEADLINE: Duration = Duration::from_secs(30);

type Subject = Option<(crate::App, std::sync::Arc<crate::policy::User>)>;

async fn check_subject(subject: &Subject) -> Result<()> {
    if let Some((app, user)) = subject {
        app.ensure_user(user.clone())
            .await
            .map_err(|_| anyhow::anyhow!("identity unavailable"))?;
    }
    Ok(())
}

struct Channel {
    subject: Subject,
    requests: Requests,
    replies: Replies,
    id: RequestId,
}

impl Channel {
    async fn emit(&self, event: Event) -> Result<()> {
        check_subject(&self.subject).await?;
        let data = to_vec(&event)?;
        ensure!(data.len() <= LIMIT);
        self.replies.send((self.id, Response::Data(data))).await?;
        Ok(())
    }

    async fn next(&mut self) -> Result<Command> {
        let data = self
            .requests
            .recv()
            .await
            .context("closed connect stream")?;
        check_subject(&self.subject).await?;
        Ok(from_slice(&data)?)
    }

    async fn approve(&mut self, peer: Peer) -> Result<bool> {
        self.emit(Event::Peer(peer)).await?;
        match self.next().await? {
            Command::Approve => Ok(true),
            Command::Abort | Command::Close => Ok(false),
            _ => anyhow::bail!("expected peer decision"),
        }
    }

    async fn establish(&mut self) -> Result<Option<Socket>> {
        let Command::Open {
            host,
            port,
            transport,
        } = self.next().await?
        else {
            anyhow::bail!("expected open")
        };
        ensure!(!host.is_empty() && host.len() <= 255 && port != 0);
        let mut addresses = Vec::new();
        for address in lookup_host((host.as_str(), port)).await? {
            if !addresses.contains(&address.ip()) {
                addresses.push(address.ip());
            }
        }
        self.emit(Event::Resolved(addresses.clone())).await?;
        let selected = match self.next().await? {
            Command::Select(selected) => selected,
            Command::Abort | Command::Close => return Ok(None),
            _ => anyhow::bail!("expected address selection"),
        };
        if selected.is_empty() {
            return Ok(None);
        }
        let approved = subset(&addresses, selected, port)?;
        // Connect using the original lookup only, never resolve the name again.
        let socket = TcpStream::connect(&approved[..]).await?;
        socket.set_nodelay(true)?;
        let address = socket.peer_addr()?.ip();
        let (socket, session_id) = match transport {
            Transport::Tcp => (Socket::Bytes(Box::new(socket)), None),
            Transport::Tls(trust) => {
                let (stream, peer) = tls::start(socket, host, trust).await?;
                if !self.approve(peer).await? {
                    return Ok(None);
                }
                (Socket::Bytes(Box::new(stream)), None)
            }
            Transport::Ssh(trust) => {
                let (stream, peer) = ssh::start(socket, host, trust).await?;
                if !self.approve(peer).await? {
                    return Ok(None);
                }
                let id = stream.session_id();
                (Socket::Ssh(stream), Some(id))
            }
        };
        self.emit(Event::Connected {
            address,
            ssh_session_id: session_id,
        })
        .await?;
        Ok(Some(socket))
    }
}

fn subset(addresses: &[IpAddr], selected: Vec<IpAddr>, port: u16) -> Result<Vec<SocketAddr>> {
    ensure!(selected.len() <= addresses.len());
    let mut approved = Vec::new();
    for ip in selected {
        let addr = SocketAddr::new(ip, port);
        ensure!(
            addresses.contains(&ip) && !approved.contains(&addr),
            "invalid address selection"
        );
        approved.push(addr);
    }
    Ok(approved)
}

trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
enum Socket {
    Bytes(Box<dyn Duplex>),
    Ssh(ssh::Stream),
}

pub async fn run(
    requests: Requests,
    replies: Replies,
    id: RequestId,
    subject: Subject,
) -> Result<Response> {
    let mut channel = Channel {
        subject,
        requests,
        replies,
        id,
    };
    let Some(socket) = timeout(DEADLINE, channel.establish()).await?? else {
        return Ok(Response::Denied {
            code: 403,
            message: "connection declined".into(),
        });
    };
    match socket {
        Socket::Bytes(stream) => relay(stream, channel).await?,
        Socket::Ssh(stream) => stream.relay(channel).await?,
    }
    Ok(Response::End)
}

async fn relay(stream: Box<dyn Duplex>, mut channel: Channel) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Keep draining the read side under write backpressure.
    let send = async {
        let mut shutdown = false;
        while let Some(data) = channel.requests.recv().await {
            check_subject(&channel.subject).await?;
            match from_slice::<Command>(&data)? {
                Command::Data(bytes) if !shutdown => {
                    writer.write_all(&bytes).await?;
                    writer.flush().await?;
                }
                Command::Close | Command::Abort => return Ok(false),
                Command::Shutdown if !shutdown => {
                    writer.shutdown().await?;
                    shutdown = true;
                }
                _ => anyhow::bail!("unexpected stream command"),
            }
        }
        if !shutdown {
            writer.shutdown().await?;
        }
        anyhow::Ok(true)
    };
    let receive = async {
        let mut bytes = vec![0; 8192];
        loop {
            let n = reader.read(&mut bytes).await?;
            if n == 0 {
                return anyhow::Ok(());
            }
            check_subject(&channel.subject).await?;
            let event = Event::Data(serde_bytes::ByteBuf::from(&bytes[..n]));
            channel
                .replies
                .send((channel.id, Response::Data(to_vec(&event)?)))
                .await?;
        }
    };
    tokio::pin!(receive);
    tokio::select! {
        result = send => if result? { receive.await } else {Ok(())},
        result = &mut receive => result,
    }
}

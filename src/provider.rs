//! Raw IP tunnels over a protected network. A claim belongs to one TCP
//! connection or UDP peer. Flow state pins the claim ID, never just a token.
use crate::{
    policy::{Config, Proto},
    stack::Endpoint,
    wire::{Key, Packet, udp},
};
use anyhow::{Context, Result, ensure};
use socket2::{Domain, Socket, Type};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::*,
    os::unix::net::UnixStream,
    time::Instant,
};

// Maximum IPv6 packet plus the TCP length prefix.
const MAX_FRAME: usize = 40 + u16::MAX as usize + 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Peer {
    Host(SocketAddr),
    Link(i32, Key),
}
pub enum Output {
    Link(i32, Vec<u8>),
    Packet(u64, Vec<u8>),
}
struct Tunnel {
    socket: Socket,
    endpoint: Option<Endpoint>,
    rx: Vec<u8>,
    tx: Vec<u8>,
}
struct Session {
    peer: Peer,
    tunnel: Option<Tunnel>,
    token: Option<String>,
    last: Instant,
}
#[derive(Default)]
pub struct Providers {
    listeners: Vec<(TcpListener, UdpSocket)>,
    sessions: HashMap<u64, Session>,
    next: u64,
}

fn allowed(cfg: &Config, token: &str, udp: bool) -> bool {
    cfg.rules
        .iter()
        .any(|r| (r.protocol < Proto::Tcp) == udp && r.mode.hook_token() == Some(token))
}
impl Providers {
    pub fn listen(&mut self, cfg: &Config) -> Result<()> {
        if cfg.providers_enabled() && self.listeners.is_empty() {
            let mut listeners = vec![];
            for ip in [
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ] {
                let addr = SocketAddr::new(ip, cfg.provider_port());
                let bind = |ty| -> io::Result<Socket> {
                    let s = Socket::new(Domain::for_address(addr), ty, None)?;
                    if ip.is_ipv6() {
                        s.set_only_v6(true)?;
                    }
                    if ty == Type::STREAM {
                        s.set_reuse_address(true)?;
                    }
                    s.set_nonblocking(true)?;
                    s.bind(&addr.into())?;
                    Ok(s)
                };
                let tcp = bind(Type::STREAM)?;
                tcp.listen(cfg.limits.queue.try_into().unwrap_or(i32::MAX))?;
                listeners.push((tcp.into(), bind(Type::DGRAM)?.into()));
            }
            self.listeners = listeners;
        }
        Ok(())
    }
    pub fn refresh(&mut self, cfg: &Config) {
        if !cfg.providers_enabled() {
            self.listeners.clear();
            self.sessions.clear();
        }
        self.sessions.retain(|_, s| {
            s.token
                .as_ref()
                .is_none_or(|t| allowed(cfg, t, s.tunnel.is_none()))
        });
    }
    pub fn claim(&self, token: &str, udp: bool) -> Option<u64> {
        self.sessions.iter().find_map(|(&id, s)| {
            (s.tunnel.is_none() == udp && s.token.as_deref() == Some(token)).then_some(id)
        })
    }
    pub fn active(&self, id: u64) -> bool {
        self.sessions.contains_key(&id)
    }
    fn admit(
        &mut self,
        cfg: &Config,
        peer: Peer,
        socket: Socket,
        endpoint: Option<Endpoint>,
    ) -> Result<u64> {
        ensure!(
            self.sessions.len() < cfg.limits.flows
                && self.sessions.values().filter(|s| s.token.is_none()).count()
                    < cfg.limits.handshakes,
            "provider limit"
        );
        socket.set_nonblocking(true)?;
        self.next += 1;
        self.sessions.insert(
            self.next,
            Session {
                peer,
                tunnel: Some(Tunnel {
                    socket,
                    endpoint,
                    rx: vec![],
                    tx: vec![],
                }),
                token: None,
                last: Instant::now(),
            },
        );
        Ok(self.next)
    }
    pub fn link(&mut self, cfg: &Config, fd: i32, p: &Packet) -> Result<Vec<Output>> {
        let peer = Peer::Link(fd, p.key);
        if p.key.2 == 17 {
            return self.datagram(cfg, peer, &p.body[8..]);
        }
        let id = if let Some((&id, _)) = self.sessions.iter().find(|(_, s)| s.peer == peer) {
            id
        } else {
            ensure!(p.body[13] & 0x17 == 2, "expected SYN");
            let (a, b) = UnixStream::pair()?;
            let endpoint =
                Endpoint::new(p.key.1, None, 1500, cfg.limits.buffer, cfg.limits.queue, a)?;
            self.admit(cfg, peer, b.into(), Some(endpoint))?
        };
        let s = self.sessions.get_mut(&id).unwrap();
        let ep = s.tunnel.as_mut().unwrap().endpoint.as_mut().unwrap();
        Ok(ep
            .step(Some(p.raw.to_vec()))?
            .into_iter()
            .map(|b| Output::Link(fd, b))
            .collect())
    }
    fn datagram(&mut self, cfg: &Config, peer: Peer, b: &[u8]) -> Result<Vec<Output>> {
        if let Some(line) = b.strip_prefix(b"CLAIM ") {
            let token = std::str::from_utf8(line)?;
            ensure!(allowed(cfg, token, true), "invalid claim");
            if let Some(id) = self.claim(token, true) {
                let s = self.sessions.get_mut(&id).unwrap();
                ensure!(s.peer == peer, "already claimed");
                s.last = Instant::now();
            } else {
                ensure!(
                    self.sessions.len() < cfg.limits.flows
                        && !self
                            .sessions
                            .values()
                            .any(|s| s.tunnel.is_none() && s.peer == peer),
                    "provider limit"
                );
                self.next += 1;
                self.sessions.insert(
                    self.next,
                    Session {
                        peer,
                        tunnel: None,
                        token: Some(token.into()),
                        last: Instant::now(),
                    },
                );
            }
            return self.send_udp(peer, b"OK");
        }
        let (&id, session) = self
            .sessions
            .iter_mut()
            .find(|(_, s)| s.peer == peer && s.tunnel.is_none())
            .context("unknown peer")?;
        session.last = Instant::now();
        Ok(vec![Output::Packet(id, b.to_vec())])
    }
    fn send_udp(&self, peer: Peer, data: &[u8]) -> Result<Vec<Output>> {
        ensure!(data.len() <= 65507, "provider datagram too large");
        match peer {
            Peer::Host(addr) => {
                self.listeners[addr.is_ipv6() as usize]
                    .1
                    .send_to(data, addr)?;
                Ok(vec![])
            }
            Peer::Link(fd, k) => Ok(vec![Output::Link(fd, udp(k.reverse(), data))]),
        }
    }
    pub fn send(&mut self, id: u64, b: &[u8], cfg: &Config) -> Result<Vec<Output>> {
        let s = self.sessions.get_mut(&id).context("missing provider")?;
        // Sending to a vanished UDP peer must not renew its lease.
        ensure!(
            s.last.elapsed().as_secs() < cfg.limits.idle_secs,
            "provider expired"
        );
        if let Some(t) = &mut s.tunnel {
            s.last = Instant::now();
            // Drop whole inner packets under congestion. The inner TCP
            // stack retransmits them without corrupting the outer framing.
            if t.tx.len() + 4 + b.len() > cfg.limits.buffer.max(1504) {
                return Ok(vec![]);
            }
            t.tx.extend((b.len() as u32).to_be_bytes());
            t.tx.extend(b);
            Ok(vec![])
        } else {
            let peer = s.peer;
            self.send_udp(peer, b)
        }
    }
    pub fn poll(&mut self, cfg: &Config, buf: &mut [u8]) -> Vec<Output> {
        let l = &cfg.limits;
        let mut out = vec![];
        self.sessions.retain(|_, s| {
            s.last.elapsed().as_secs()
                < if s.token.is_none() {
                    l.handshake_secs
                } else {
                    l.idle_secs
                }
        });
        for i in 0..self.listeners.len() {
            for _ in 0..l.queue {
                let Ok((socket, addr)) = self.listeners[i].0.accept() else {
                    break;
                };
                let _ = socket.set_nodelay(true);
                let _ = self.admit(cfg, Peer::Host(addr), socket.into(), None);
            }
            for _ in 0..l.queue {
                let Ok((n, peer)) = self.listeners[i].1.recv_from(buf) else {
                    break;
                };
                if let Ok(packets) = self.datagram(cfg, Peer::Host(peer), &buf[..n]) {
                    out.extend(packets)
                }
            }
        }
        for id in self.sessions.keys().copied().collect::<Vec<_>>() {
            if self.sessions[&id].tunnel.is_none() {
                continue;
            }
            let mut s = self.sessions.remove(&id).unwrap();
            if self.step(id, &mut s, cfg, buf, &mut out).is_ok() {
                self.sessions.insert(id, s);
            }
        }
        out
    }
    fn step(
        &self,
        id: u64,
        s: &mut Session,
        cfg: &Config,
        buf: &mut [u8],
        out: &mut Vec<Output>,
    ) -> Result<()> {
        let t = s.tunnel.as_mut().unwrap();
        if let (Peer::Link(fd, _), Some(ep)) = (s.peer, &mut t.endpoint) {
            for b in ep.step(None)? {
                out.push(Output::Link(fd, b))
            }
            ensure!(ep.state() != smoltcp::socket::tcp::State::Closed, "closed");
        }
        let room = MAX_FRAME - t.rx.len();
        if room > 0 {
            let size = buf.len().min(room);
            match t.socket.read(&mut buf[..size]) {
                Ok(0) => anyhow::bail!("closed"),
                Ok(n) => t.rx.extend(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e.into()),
            }
        }
        if s.token.is_none() {
            ensure!(t.rx.len() <= 263, "claim too large");
            if t.rx.last() != Some(&b'\n') {
                return Ok(());
            }
            let line = std::str::from_utf8(&t.rx[..t.rx.len() - 1])?;
            let token = line.strip_prefix("CLAIM ").context("expected claim")?;
            ensure!(
                allowed(cfg, token, false) && self.claim(token, false).is_none(),
                "invalid claim"
            );
            s.token = Some(token.into());
            s.last = Instant::now();

            t.rx.clear();
            t.tx.extend(b"OK\n");
        }
        let mut used = 0;
        // Each tunnel gets a budget, even when another transport is busy.
        for _ in 0..cfg.limits.queue {
            if t.rx.len() - used < 4 {
                break;
            }
            let n = u32::from_be_bytes(t.rx[used..used + 4].try_into()?) as usize;
            ensure!((20..=MAX_FRAME - 4).contains(&n), "invalid packet size");
            if t.rx.len() - used < 4 + n {
                break;
            }
            out.push(Output::Packet(id, t.rx[used + 4..used + 4 + n].to_vec()));
            used += 4 + n;
            s.last = Instant::now();
        }
        t.rx.drain(..used);
        if !t.tx.is_empty() {
            match t.socket.write(&t.tx) {
                Ok(0) => anyhow::bail!("closed"),
                Ok(n) => {
                    t.tx.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn udp_lease_is_bound_to_the_claiming_peer_and_expires() {
        let cfg = Config::parse(
            "[[rules]]\nmode='hook'\nprotocol='udp'\nhost='*'\nport=443\nhook_token='test'",
        )
        .unwrap();
        let mut providers = Providers::default();
        let peer = Peer::Link(
            4,
            Key(
                "192.0.2.1:1000".parse().unwrap(),
                "10.0.2.2:7443".parse().unwrap(),
                17,
            ),
        );
        providers.datagram(&cfg, peer, b"CLAIM test").unwrap();
        let old = providers.claim("test", true).unwrap();
        providers.sessions.get_mut(&old).unwrap().last -= Duration::from_secs(cfg.limits.idle_secs);
        assert!(providers.send(old, b"late", &cfg).is_err());
        providers.poll(&cfg, &mut [0; 1500]);
        assert!(!providers.active(old));
        assert!(providers.datagram(&cfg, peer, b"late").is_err());
        providers.datagram(&cfg, peer, b"CLAIM test").unwrap();
        assert_ne!(providers.claim("test", true), Some(old));
    }
}

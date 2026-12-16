//! Raw IP tunnels over a protected network. A claim belongs to one TCP
//! connection or UDP peer. Flow state pins the claim ID, never just a token.
mod pmtu;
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
    os::fd::AsRawFd,
    os::unix::net::UnixStream,
    time::Instant,
};

pub const MAGIC: &[u8; 16] = b"\x08\x67\x52\x65\xc1\x70\x82\x53\x86\x98\x39\xee\x67\x54\xd9\x2f";

// Maximum IPv6 packet plus the TCP length prefix.
const MAX_FRAME: usize = 40 + u16::MAX as usize + 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Peer {
    Host(SocketAddr),
    Link(i32, Key),
}
pub enum Output {
    Guest(Key, Vec<u8>),
    Link(i32, Vec<u8>),
    Packet(u64, Vec<u8>),
    Mtu(u64, Vec<u8>, usize),
}
enum Disposition {
    Provider,
    Forward,
}
struct Tunnel {
    socket: Socket,
    endpoint: Option<Endpoint>,
    rx: Vec<u8>,
    tx: Vec<u8>,
}
struct Session {
    path: pmtu::Path,
    peer: Peer,
    tunnel: Option<Tunnel>,
    token: Option<String>,
    last: Instant,
}
struct Forward {
    peer: Peer,
    // TCP on a packet link has independent peer and guest TCP stacks.
    front: Option<Box<Endpoint>>,
    guest: Option<Box<Endpoint>>,
    last: Instant,
    started: bool,
}
#[derive(Default)]
pub struct Providers {
    listeners: Vec<(TcpListener, UdpSocket)>,
    sessions: HashMap<u64, Session>,
    next: u64,
    forwards: HashMap<Key, Forward>,
}

fn allowed(cfg: &Config, token: &str, udp: bool) -> bool {
    cfg.rules()
        .any(|r| (r.protocol < Proto::Tcp) == udp && r.mode.hook_token() == Some(token))
}
impl Providers {
    pub fn usage(&self) -> serde_json::Value {
        serde_json::json!({
            "flows":self.sessions.len() + self.forwards.len(),
            "handshakes":self.sessions.values().filter(|s| s.token.is_none()).count(),
            "sessions":self.sessions.len(), "forwards":self.forwards.len()
        })
    }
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
                let udp = bind(Type::DGRAM)?.into();
                #[cfg(target_os = "linux")]
                pmtu::enable(&udp, ip.is_ipv6())?;
                listeners.push((tcp.into(), udp));
            }
            self.listeners = listeners;
        }
        Ok(())
    }
    pub fn refresh(&mut self, cfg: &Config) {
        if !cfg.providers_enabled() {
            self.listeners.clear();
            self.sessions.clear();
            self.forwards.clear();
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
            self.sessions.len() + self.forwards.len() < cfg.limits.flows
                && self.sessions.values().filter(|s| s.token.is_none()).count()
                    < cfg.limits.handshakes,
            "provider limit"
        );
        socket.set_nonblocking(true)?;
        self.next += 1;
        self.sessions.insert(
            self.next,
            Session {
                path: Default::default(),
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
    fn guest_key(&self, cfg: &Config, peer: Peer, proto: u8) -> Result<Key> {
        let remote = match peer {
            Peer::Host(addr) => addr,
            Peer::Link(_, k) => k.0,
        };
        let guest = SocketAddr::new(cfg.v4().into(), cfg.provider_port());
        let mut source = remote;
        // The guest has a fixed IPv4 address. Its SLAAC address is unknown.
        if remote.is_ipv6() || remote.ip().is_loopback() || cfg.client(remote.ip()) {
            source = SocketAddr::new(cfg.gw().into(), remote.port());
        }
        let key = Key(guest, source, proto);
        if source.port() != 0 && !self.forwards.contains_key(&key) {
            return Ok(key);
        }
        // Two different peers can translate to the same gateway port.
        (49152..=65535)
            .map(|port| Key(guest, SocketAddr::new(cfg.gw().into(), port), proto))
            .find(|key| !self.forwards.contains_key(key))
            .context("no free guest tuple")
    }
    pub fn discard_forward(&mut self, k: Key) {
        self.forwards.remove(&k);
    }
    pub fn mark_forward(&mut self, k: Key) -> Option<bool> {
        let f = self.forwards.get_mut(&k)?;
        Some(!std::mem::replace(&mut f.started, true))
    }
    pub fn forwarding(&self, k: Key) -> bool {
        self.forwards.contains_key(&k)
    }
    pub fn guest_reply(&mut self, p: &Packet) -> Result<Vec<Output>> {
        let f = self.forwards.get_mut(&p.key).context("missing forward")?;
        f.last = Instant::now();
        if let Some(ep) = &mut f.guest {
            return Ok(ep
                .step(Some(p.raw.to_vec()))?
                .into_iter()
                .map(|b| Output::Guest(p.key, b))
                .collect());
        }
        let peer = f.peer;
        self.send_udp(peer, &p.body[8..])
    }
    pub fn link(&mut self, cfg: &Config, fd: i32, p: &Packet) -> Result<Vec<Output>> {
        let peer = Peer::Link(fd, p.key);
        if p.key.2 == 17 {
            return self.datagram(cfg, peer, &p.body[8..]);
        }
        if let Some(f) = self.forwards.values_mut().find(|f| f.peer == peer) {
            f.last = Instant::now();
            let ep = f.front.as_mut().unwrap();
            return Ok(ep
                .step(Some(p.raw.to_vec()))?
                .into_iter()
                .map(|b| Output::Link(fd, b))
                .collect());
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
        if let Some(payload) = b.strip_prefix(MAGIC) {
            let line = payload.strip_prefix(b"CLAIM ").context("expected claim")?;
            let token = std::str::from_utf8(line)?;
            ensure!(allowed(cfg, token, true), "invalid claim");
            if let Some(id) = self.claim(token, true) {
                let s = self.sessions.get_mut(&id).unwrap();
                ensure!(s.peer == peer, "already claimed");
                s.last = Instant::now();
            } else {
                ensure!(
                    self.sessions.len() + self.forwards.len() < cfg.limits.flows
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
                        path: Default::default(),
                        peer,
                        tunnel: None,
                        token: Some(token.into()),
                        last: Instant::now(),
                    },
                );
            }
            self.forwards.retain(|k, f| k.2 != 17 || f.peer != peer);
            return self.send_udp(peer, b"OK");
        }
        if let Some((&id, session)) = self
            .sessions
            .iter_mut()
            .find(|(_, s)| s.peer == peer && s.tunnel.is_none())
        {
            session.last = Instant::now();
            return Ok(vec![Output::Packet(id, b.to_vec())]);
        }
        ensure!(b.len() <= 65507, "guest datagram too large");
        let key = if let Some((&k, f)) = self
            .forwards
            .iter_mut()
            .find(|(k, f)| k.2 == 17 && f.peer == peer)
        {
            f.last = Instant::now();
            k
        } else {
            ensure!(
                self.sessions.len() + self.forwards.len() < cfg.limits.flows,
                "forward limit"
            );
            let k = self.guest_key(cfg, peer, 17)?;
            self.forwards.insert(
                k,
                Forward {
                    peer,
                    front: None,
                    guest: None,
                    started: false,
                    last: Instant::now(),
                },
            );
            k
        };
        Ok(vec![Output::Guest(key, udp(key.reverse(), b))])
    }
    fn send_udp(&mut self, peer: Peer, data: &[u8]) -> Result<Vec<Output>> {
        ensure!(data.len() <= 65507, "provider datagram too large");
        match peer {
            Peer::Host(addr) => {
                let i = addr.is_ipv6() as usize;
                let result = self.listeners[i].1.send_to(data, addr);
                #[cfg(target_os = "linux")]
                if result.is_err() {
                    // A queued error from a hook must not break ordinary
                    // forwarding or the next peer's claim acknowledgement.
                    let mut out = vec![];
                    self.drain_errors(i, 1, None, &mut out);
                    self.listeners[i].1.send_to(data, addr)?;
                    return Ok(out);
                }
                result?;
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
            if let Some(error) = s.size_error(id, b) {
                return Ok(vec![error]);
            }
            let peer = s.peer;
            #[cfg(target_os = "linux")]
            if let Peer::Host(addr) = peer {
                return self.send_host(id, addr, b, cfg.limits.queue);
            }
            s.remember(b);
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
            #[cfg(target_os = "linux")]
            self.drain_errors(i, l.queue, None, &mut out);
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
            match self.step(id, &mut s, cfg, buf, &mut out) {
                Ok(Disposition::Provider) => {
                    self.sessions.insert(id, s);
                }
                Ok(Disposition::Forward) => {
                    let _ = self.forward_tcp(cfg, s);
                }
                Err(_) => (),
            }
        }
        self.forwards.retain(|&key, f| {
            if f.last.elapsed().as_secs() >= l.idle_secs {
                return false;
            }
            if let (Peer::Link(fd, _), Some(ep)) = (f.peer, &mut f.front) {
                let Ok(packets) = ep.step(None) else {
                    return false;
                };
                out.extend(packets.into_iter().map(|b| Output::Link(fd, b)));
            }
            if let Some(ep) = &mut f.guest {
                let Ok(packets) = ep.step(None) else {
                    return false;
                };
                out.extend(packets.into_iter().map(|b| Output::Guest(key, b)));
                if ep.state() == smoltcp::socket::tcp::State::Closed {
                    return false;
                }
            }
            true
        });
        out
    }
    fn forward_tcp(&mut self, cfg: &Config, s: Session) -> Result<()> {
        let key = self.guest_key(cfg, s.peer, 6)?;
        let t = s.tunnel.unwrap();
        let guest = Endpoint::new(
            key.1,
            Some(key.0),
            1500,
            cfg.limits.buffer,
            cfg.limits.queue,
            t.socket,
        )?;
        self.forwards.insert(
            key,
            Forward {
                peer: s.peer,
                front: t.endpoint.map(Box::new),
                guest: Some(Box::new(guest)),
                started: false,
                last: Instant::now(),
            },
        );
        Ok(())
    }
    fn step(
        &self,
        id: u64,
        s: &mut Session,
        cfg: &Config,
        buf: &mut [u8],
        out: &mut Vec<Output>,
    ) -> Result<Disposition> {
        let t = s.tunnel.as_mut().unwrap();
        if let (Peer::Link(fd, _), Some(ep)) = (s.peer, &mut t.endpoint) {
            for b in ep.step(None)? {
                out.push(Output::Link(fd, b))
            }
            ensure!(ep.state() != smoltcp::socket::tcp::State::Closed, "closed");
        }
        // Peek so the guest receives every byte, including any matching prefix.
        if s.token.is_none() && t.rx.is_empty() {
            use nix::sys::socket::{MsgFlags, recv};
            let mut prefix = [0; MAGIC.len()];
            let n = match recv(t.socket.as_raw_fd(), &mut prefix, MsgFlags::MSG_PEEK) {
                Ok(0) => anyhow::bail!("closed"),
                Ok(n) => n,
                Err(nix::errno::Errno::EAGAIN) => return Ok(Disposition::Provider),
                Err(e) => return Err(e.into()),
            };
            if !MAGIC.starts_with(&prefix[..n]) {
                return Ok(Disposition::Forward);
            }
            if n < MAGIC.len() {
                return Ok(Disposition::Provider);
            }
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
            ensure!(t.rx.len() <= MAGIC.len() + 263, "claim too large");
            if t.rx.len() <= MAGIC.len() || t.rx.last() != Some(&b'\n') {
                return Ok(Disposition::Provider);
            }
            let line = std::str::from_utf8(&t.rx[MAGIC.len()..t.rx.len() - 1])?;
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
        Ok(Disposition::Provider)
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
                "10.0.2.2:1094".parse().unwrap(),
                17,
            ),
        );
        providers
            .datagram(&cfg, peer, &[MAGIC.as_slice(), b"CLAIM test"].concat())
            .unwrap();
        let old = providers.claim("test", true).unwrap();
        providers.sessions.get_mut(&old).unwrap().last -= Duration::from_secs(cfg.limits.idle_secs);
        assert!(providers.send(old, b"late", &cfg).is_err());
        providers.poll(&cfg, &mut [0; 1500]);
        assert!(!providers.active(old));
        assert!(matches!(
            providers.datagram(&cfg, peer, b"late").unwrap().as_slice(),
            [Output::Guest(_, _)]
        ));
        providers
            .datagram(&cfg, peer, &[MAGIC.as_slice(), b"CLAIM test"].concat())
            .unwrap();
        assert_ne!(providers.claim("test", true), Some(old));
    }
}

//! TCP workers connect only to the checked numeric address. Named routes
//! request an independent active TCP endpoint from the Ethernet event loop.
mod fetch;
use crate::{
    audit::{Audit, Event},
    policy::authority,
    policy::{Policy, Proto, Rule, Shared},
    tls,
    wire::{self, Key},
};
use anyhow::{Context, Result, bail, ensure};
use nix::sys::socket::{MsgFlags, recv};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    os::unix::{io::AsRawFd, net::UnixStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
    },
    time::{Duration, Instant},
};
fn header_slots(bytes: &[u8]) -> Vec<httparse::Header<'static>> {
    vec![httparse::EMPTY_HEADER; bytes.iter().filter(|b| **b == b'\n').count() + 1]
}
pub struct Dial(pub Key, pub String, pub UnixStream);
pub struct Worker {
    pub key: Key,
    pub policy: Shared,
    pub audit: Audit,
    pub dial: SyncSender<Dial>,
    pub ready: Arc<AtomicBool>,
    pub active: Active,
    pub cancel: Arc<AtomicBool>,
}
#[derive(Clone)]
pub struct Permit {
    pub rule: Rule,
    pub name: Option<String>,
    pub generation: u64,
    pub event: Event,
}
pub type Active = Arc<std::sync::Mutex<Option<Permit>>>;
impl Permit {
    pub fn revalidate(&mut self, policy: &Policy, key: Key) -> bool {
        if self.generation == policy.generation {
            return true;
        }
        if policy
            .choose(key.1, Proto::Tcp, self.name.as_deref())
            .as_ref()
            != Some(&self.rule)
        {
            return false;
        }
        self.generation = policy.generation;
        true
    }
}
impl Worker {
    pub fn check(&self, p: &mut Permit) -> Result<()> {
        ensure!(!self.cancel.load(Ordering::Relaxed), "flow expired");
        ensure!(self.audit.lock().unwrap().available(), "journal paused");
        let s = self.policy.lock().unwrap();
        ensure!(p.revalidate(&s, self.key), "authorization revoked");
        Ok(())
    }
    pub fn record(&self, e: &Event, start: bool, back: bool, n: usize) -> Result<()> {
        self.audit.lock().unwrap().record(e, start, back, n)
    }
    pub fn connect(&self, p: &mut Permit) -> Result<Transport> {
        self.check(p)?;
        let timeout = Duration::from_secs(self.policy.lock().unwrap().cfg.limits.handshake_secs);
        let s = if let Some(r) = &p.rule.route {
            let (a, b) = UnixStream::pair()?;
            self.dial
                .try_send(Dial(self.key, r.clone(), b))
                .map_err(|_| anyhow::anyhow!("route unavailable"))?;
            Transport::Local(a)
        } else {
            let t = TcpStream::connect_timeout(&self.key.1, timeout)?;
            t.set_nodelay(true)?;
            Transport::Host(t)
        };
        s.timeout(timeout)?;
        Ok(s)
    }
    fn authorize(&self, client: &UnixStream) -> Result<Permit> {
        let dst = self.key.1;
        let (first, c) = {
            let s = self.policy.lock().unwrap();
            (s.choose(dst, Proto::Tcp, None), s.cfg.clone())
        };
        let mut host = None;
        // A broad TCP rule must not hide a restricted authority on this port.
        let inspect = first.as_ref().is_none_or(|r| {
            r.protocol != Proto::Tcp
                || r.host == "*"
                    && c.rules
                        .iter()
                        .any(|s| s.host != "*" && s.port == dst.port() && s.protocol >= Proto::Tcp)
        });
        if inspect {
            let mut buf = vec![0; c.limits.buffer];
            let start = Instant::now();
            loop {
                let n = recv(client.as_raw_fd(), &mut buf, MsgFlags::MSG_PEEK)?;
                ensure!(n > 0, "client closed");
                let b = &buf[..n];
                if b[0] == 22 {
                    host = tls::hello(b)?
                } else {
                    let mut headers = header_slots(b);
                    let mut req = httparse::Request::new(&mut headers);
                    if req.parse(b)?.is_complete() {
                        let mut hosts = req
                            .headers
                            .iter()
                            .filter(|h| h.name.eq_ignore_ascii_case("host"));
                        let h = hosts.next().context("missing Host")?;
                        ensure!(hosts.next().is_none(), "duplicate Host");
                        let (name, port) = authority(std::str::from_utf8(h.value)?, dst.port())?;
                        ensure!(port == dst.port(), "authority port");
                        host = Some(name)
                    }
                }
                if host.is_some() {
                    break;
                }
                ensure!(
                    n < buf.len() && start.elapsed().as_secs() < c.limits.handshake_secs,
                    "incomplete handshake"
                );
                std::thread::sleep(Duration::from_millis(2))
            }
            let h = host.as_ref().unwrap();
            ensure!(h != "*", "invalid authority");
            Policy::verify(&self.policy, h, dst)?;
        }
        let s = self.policy.lock().unwrap();
        let rule = s
            .choose(dst, Proto::Tcp, host.as_deref())
            .context("no matching rule")?;
        if rule.protocol == Proto::Tls {
            let mut b = [0; 1];
            ensure!(
                recv(client.as_raw_fd(), &mut b, MsgFlags::MSG_PEEK)? == 1 && b[0] == 22,
                "TLS required"
            )
        }
        let mut event = Event::new(self.key, false);
        event.peer = host.clone().unwrap_or_else(|| {
            if rule.host == "*" {
                dst.ip().to_string()
            } else {
                rule.host.clone()
            }
        });
        event.route = rule.route.clone().unwrap_or("direct".into());
        event.protocol = format!("{:?}", rule.protocol).to_uppercase();
        Ok(Permit {
            rule,
            name: host,
            generation: s.generation,
            event,
        })
    }
    pub fn run(&self, mut client: UnixStream) -> Result<()> {
        let c = self.policy.lock().unwrap().cfg.clone();
        let timeout = Duration::from_secs(c.limits.handshake_secs);
        client.set_read_timeout(Some(timeout))?;
        client.set_write_timeout(Some(timeout))?;
        if self.key.1.port() == 53 {
            self.ready.store(true, Ordering::Relaxed);
            loop {
                let mut len = [0; 2];
                if client.read(&mut len[..1])? == 0 {
                    return Ok(());
                }
                client.read_exact(&mut len[1..])?;
                let mut b = vec![0; wire::word(&len) as usize];
                client.read_exact(&mut b)?;
                let reply = wire::dns(&self.policy, &b, true).context("invalid DNS")?;
                let mut event = Event::new(self.key, false);
                event.protocol = "DNS".into();
                if reply[3] & 15 != 0 {
                    event = event.deny("DNS refused")
                }
                self.record(&event, true, false, b.len())?;
                self.record(&event, false, true, reply.len())?;
                client.write_all(&(reply.len() as u16).to_be_bytes())?;
                client.write_all(&reply)?
            }
        }
        let mut p = self.authorize(&client)?;
        *self.active.lock().unwrap() = Some(p.clone());
        let c = self.policy.lock().unwrap().cfg.clone();
        let mut front = Transport::Local(client);
        if p.rule.protocol == Proto::Fetch {
            let mut b = [0; 1];
            let https = recv(front.as_raw_fd(), &mut b, MsgFlags::MSG_PEEK)? == 1 && b[0] == 22;
            if https {
                front = front.tls(tls::server(&c, &p.event.peer, &self.audit)?.into())
            }
            self.ready.store(true, Ordering::Relaxed);
            return fetch::serve(self, &mut p, front, https);
        }
        self.record(&p.event, true, false, 0)?;
        let mut back = self.connect(&mut p)?;
        if p.rule.intercept {
            front = front.tls(tls::server(&c, &p.event.peer, &self.audit)?.into());
            back = back.tls(tls::client(&p.event.peer, true, &self.audit, c.pcap.enabled)?.into())
        }
        front.nonblocking()?;
        back.nonblocking()?;
        self.ready.store(true, Ordering::Relaxed);
        let mut streams = [front, back];
        let mut buffers = [vec![], vec![]];
        let mut done = [false; 2];
        let mut buf = [0; 16384];
        while !done.iter().all(|v| *v) {
            let mut progress = false;
            self.check(&mut p)?;
            for i in 0..2 {
                if let Err(e) = streams[i].flush()
                    && e.kind() != io::ErrorKind::WouldBlock
                {
                    return Err(e.into());
                }
                if done[i] {
                    continue;
                }
                if buffers[i].is_empty() {
                    match streams[i].read(&mut buf) {
                        Ok(0) => {
                            streams[1 - i].finish()?;
                            done[i] = true;
                            continue;
                        }
                        Ok(n) => {
                            self.record(&p.event, false, i == 1, n)?;
                            buffers[i].extend(&buf[..n]);
                            progress = true
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(e) => return Err(e.into()),
                    }
                }
                self.check(&mut p)?;

                match streams[1 - i].write(&buffers[i]) {
                    Ok(0) => bail!("write closed"),
                    Ok(n) => {
                        buffers[i].drain(..n);
                        progress = true
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                    Err(e) => return Err(e.into()),
                }
            }
            if !progress {
                std::thread::sleep(Duration::from_millis(1))
            }
        }
        Ok(())
    }
}

pub enum Transport {
    Local(UnixStream),
    Host(TcpStream),
    Secure(Box<rustls::Connection>, Box<Transport>),
}
impl Transport {
    pub fn tls(self, c: rustls::Connection) -> Self {
        Self::Secure(Box::new(c), Box::new(self))
    }
    fn timeout(&self, d: Duration) -> io::Result<()> {
        match self {
            Self::Local(s) => {
                s.set_write_timeout(Some(d))?;
                s.set_read_timeout(Some(d))
            }
            Self::Host(s) => {
                s.set_write_timeout(Some(d))?;
                s.set_read_timeout(Some(d))
            }
            Self::Secure(_, s) => s.timeout(d),
        }
    }
    fn nonblocking(&self) -> io::Result<()> {
        match self {
            Self::Local(s) => s.set_nonblocking(true),
            Self::Host(s) => s.set_nonblocking(true),
            Self::Secure(_, s) => s.nonblocking(),
        }
    }
    pub fn finish(&mut self) -> io::Result<()> {
        match self {
            Self::Local(s) => s.shutdown(Shutdown::Write),
            Self::Host(s) => s.shutdown(Shutdown::Write),
            Self::Secure(c, s) => {
                c.send_close_notify();
                while c.wants_write() {
                    c.write_tls(s)?;
                }
                s.finish()
            }
        }
    }
}
impl AsRawFd for Transport {
    fn as_raw_fd(&self) -> i32 {
        match self {
            Self::Local(s) => s.as_raw_fd(),
            Self::Host(s) => s.as_raw_fd(),
            Self::Secure(_, s) => s.as_raw_fd(),
        }
    }
}
impl Read for Transport {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Local(s) => s.read(b),
            Self::Host(s) => s.read(b),
            Self::Secure(c, s) => loop {
                match c.reader().read(b) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        c.complete_io(s)?;
                    }
                    r => return r,
                }
            },
        }
    }
}
impl Write for Transport {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Self::Local(s) => s.write(b),
            Self::Host(s) => s.write(b),
            Self::Secure(c, s) => {
                while c.is_handshaking() || c.wants_write() {
                    c.complete_io(s)?;
                }
                let n = c.writer().write(b)?;
                match c.complete_io(s) {
                    Err(e) if e.kind() != io::ErrorKind::WouldBlock => Err(e),
                    _ => Ok(n),
                }
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Local(s) => s.flush(),
            Self::Host(s) => s.flush(),
            Self::Secure(c, s) => {
                while c.wants_write() {
                    c.write_tls(s)?;
                }
                s.flush()
            }
        }
    }
}

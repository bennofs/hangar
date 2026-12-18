//! Single owner of tuple state and Ethernet queues. No host connect, DNS
//! lookup, or blocking application I/O runs on the packet path.
use crate::{
    app::{Dial, Worker},
    audit::{Audit, Event},
    policy::{Config, Decision, Policy, Proto, Shared},
    provider::{Output, Providers},
    stack::Endpoint,
    wire::*,
};
use anyhow::{Result, ensure};
use nix::sys::socket::{MsgFlags, recv, send};
use smoltcp::socket::tcp::State;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::*,
    os::unix::net::UnixStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

struct Inbound {
    fd: i32,
    last: Instant,
    sequence: u16,
}
enum Route {
    Provider(u64),
    Host {
        socket: Option<UdpSocket>,
        original: Vec<u8>,
    },
}
struct Datagram {
    decision: Decision,
    generation: u64,
    last: Instant,
    route: Route,
    sequence: u16,
}
impl Datagram {
    fn claimed_by(&self, id: u64) -> bool {
        matches!(self.route, Route::Provider(claim) if claim == id)
    }
}
struct Tcp {
    active: crate::app::Active,
    front: Endpoint,
    back: Option<(u64, Endpoint)>,
    last: Instant,
    born: Instant,
    ready: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    worker: Option<(Worker, UnixStream)>,
}
impl Tcp {
    // Check again at the network boundary for queued transmissions and
    // retransmits that outlive the worker's last application-level check.
    fn authorized(&self, policy: &Shared, k: Key) -> bool {
        self.active
            .lock()
            .unwrap()
            .as_mut()
            .is_none_or(|p| p.revalidate(&policy.lock().unwrap(), k))
    }
}
impl Drop for Tcp {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed)
    }
}
struct Count(Arc<AtomicUsize>);
impl Drop for Count {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}
// Producers keep their handles across reloads. A smaller capacity lets
// pending work drain before accepting another item.
pub struct Queue<T>(Mutex<(usize, VecDeque<T>)>);
impl<T> Queue<T> {
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self(Mutex::new((limit, VecDeque::new()))))
    }
    fn resize(&self, limit: usize) {
        self.0.lock().unwrap().0 = limit;
    }
    pub fn try_send(&self, item: T) -> Result<()> {
        let mut q = self.0.lock().unwrap();
        ensure!(q.1.len() < q.0, "queue full");
        q.1.push_back(item);
        Ok(())
    }
    fn len(&self) -> usize {
        self.0.lock().unwrap().1.len()
    }
    fn pop(&self) -> Option<T> {
        self.0.lock().unwrap().1.pop_front()
    }
}
pub struct Engine {
    pub providers: Providers,
    pub policy: Shared,
    pub audit: Audit,
    pub cfg: Arc<Config>,
    pub(crate) next_advertisement: Option<Instant>,
    pub mac: [u8; 6],
    pub out: VecDeque<Vec<u8>>,
    inbound: HashMap<Key, Inbound>,
    data: HashMap<Key, Datagram>,
    tcp: HashMap<Key, Tcp>,
    dials: Arc<Queue<Dial>>,
    answers: Arc<Queue<Vec<u8>>>,
    workers: Arc<AtomicUsize>,
    pub passt: bool,
}
fn packet_send(fd: i32, b: &[u8]) -> Result<()> {
    ensure!(
        send(fd, b, MsgFlags::MSG_DONTWAIT)? == b.len(),
        "short packet"
    );
    Ok(())
}
fn echo(p: &Packet, reply: bool) -> bool {
    matches!(
        (p.key.2, p.body[0], p.body[1], reply),
        (1, 8, 0, false) | (1, 0, 0, true) | (58, 128, 0, false) | (58, 129, 0, true)
    )
}
fn denied(a: &Audit, k: Key, why: &str) {
    let _ = a
        .lock()
        .unwrap()
        .record(&Event::new(k, false).deny(why), true, false, 0);
}
fn valid_ip(a: IpAddr) -> bool {
    !a.is_multicast()
        && !a.is_unspecified()
        && !matches!(a,IpAddr::V4(v) if v.is_broadcast())
        && !matches!(a,IpAddr::V6(v) if v.to_ipv4_mapped().is_some())
}
fn socket(dst: SocketAddr, p: u8) -> Result<UdpSocket> {
    let s = Socket::new(
        Domain::for_address(dst),
        Type::DGRAM,
        Some(match p {
            17 => Protocol::UDP,
            1 => Protocol::ICMPV4,
            _ => Protocol::ICMPV6,
        }),
    )?;
    s.set_nonblocking(true)?;
    s.connect(&dst.into())?;
    Ok(s.into())
}
fn error_packet(k: Key, b: &[u8], mtu: Option<usize>) -> Vec<u8> {
    let v4 = k.0.is_ipv4();
    let mut payload = vec![0; 8];
    // A missing hint after EMSGSIZE (zero) or an unusable IPv6 link
    // calls for unreachable, since the sender cannot use that MTU.
    let code = match (v4, mtu) {
        (true, None) => [3, 3],
        (false, None) => [1, 4],
        (true, Some(0)) => [3, 0],
        (false, Some(..1280)) => [1, 0],
        (_, Some(m)) => {
            payload[4..8].copy_from_slice(&(m as u32).to_be_bytes());
            if v4 { [3, 4] } else { [2, 0] }
        }
    };
    payload[..2].copy_from_slice(&code);
    payload.extend(&b[..b.len().min(if v4 { 548 } else { 1232 })]);
    ip(k.1.ip(), k.0.ip(), if v4 { 1 } else { 58 }, payload)
}
impl Engine {
    pub fn new(cfg: Config, audit: Audit, passt: bool) -> Self {
        let dials = Queue::new(cfg.limits.queue);
        let answers = Queue::new(cfg.limits.queue);
        let policy = Policy::new(cfg);
        let cfg = policy.lock().unwrap().cfg.clone();
        Self {
            providers: Providers::default(),
            next_advertisement: cfg
                .prefix()
                .map(|_| Instant::now() + Duration::from_secs(10)),
            policy,
            cfg,
            audit,
            passt,
            dials,
            answers,
            mac: [2; 6],
            out: VecDeque::new(),
            inbound: HashMap::new(),
            data: HashMap::new(),
            tcp: HashMap::new(),
            workers: Arc::new(AtomicUsize::new(0)),
        }
    }
    pub fn reload(&mut self, c: Config) -> Result<()> {
        let mut policy = self.policy.lock().unwrap();
        self.providers.listen(&c)?;
        if let Err(e) =
            policy.reload_with(c, |next| self.audit.lock().unwrap().reload(&self.cfg, next))
        {
            self.providers.refresh(&self.cfg);
            return Err(e);
        }
        self.cfg = policy.cfg.clone();
        self.dials.resize(self.cfg.limits.queue);
        self.answers.resize(self.cfg.limits.queue);
        self.providers.refresh(&self.cfg);
        Ok(())
    }
    fn api(&self, k: Key) -> bool {
        self.cfg.providers_enabled()
            && matches!(k.2, 6 | 17)
            && self.cfg.internal(k.1.ip())
            && k.1.port() == self.cfg.provider_port()
    }
    fn outputs(&mut self, outputs: Vec<Output>) {
        for output in outputs {
            match output {
                Output::Guest(k, b) => {
                    // A shared listener must never take over an existing return path.
                    if self.tcp.contains_key(&k)
                        || self.data.contains_key(&k)
                        || self.inbound.contains_key(&k)
                    {
                        self.providers.discard_forward(k);
                        continue;
                    }
                    if let Some(new) = self.providers.mark_forward(k) {
                        let mut e = Event::new(k, true);
                        e.route = "provider-port".into();
                        if self
                            .audit
                            .lock()
                            .unwrap()
                            .record(&e, new, false, b.len())
                            .is_ok()
                        {
                            self.reply(&b);
                        }
                    }
                }
                Output::Link(fd, b) => {
                    let _ = packet_send(fd, &b);
                }
                Output::Mtu(id, b, mtu) => {
                    if let Some(p) = parse(&b) {
                        let k = p.key;
                        self.revalidate(k);
                        if self.data.get(&k).is_some_and(|d| d.claimed_by(id)) {
                            self.reply(&error_packet(k, &b, Some(mtu)));
                        }
                    }
                }
                Output::Packet(id, b) => {
                    let _ = self.provider_packet(id, &b);
                }
            }
        }
    }
    pub fn shutdown(&mut self) -> Result<()> {
        self.tcp.clear();
        // Blocking host lookups may outlive the guest. Close journal
        // admission even if a resolver or an upstream is still waiting.
        let start = Instant::now();
        while self.workers.load(Ordering::Acquire) > 0 && start.elapsed().as_millis() < 100 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        self.audit.lock().unwrap().close()
    }
    pub fn usage(&self) -> serde_json::Value {
        let policy = self.policy.lock().unwrap();
        let journal = self.audit.lock().unwrap();
        serde_json::json!({
            "settings": self.cfg.settings(),
            "flows": self.flows(), "tcp": self.tcp.len(), "inbound": self.inbound.len(),
            "datagrams": self.data.len(), "workers": self.workers.load(Ordering::Relaxed),
            "handshakes": self.handshakes(), "dns": policy.dns_usage(), "bodies": policy.bodies,
            "queues": {"output":self.out.len(),"dials":self.dials.len(),"answers":self.answers.len()},
            "providers":self.providers.usage(),
            "log":journal.log_usage(), "pcap":journal.capture_usage(&self.cfg.pcap),
            "forwarding_paused": !journal.available()
        })
    }
    fn flows(&self) -> usize {
        self.tcp.len() + self.inbound.len() + self.data.len()
    }
    fn handshakes(&self) -> usize {
        self.tcp
            .values()
            .filter(|t| !t.ready.load(Ordering::Relaxed))
            .count()
    }
    fn capacity(&self) -> bool {
        self.flows() < self.cfg.limits.flows
    }
    fn worker(&self) -> Result<Count> {
        ensure!(
            self.workers.load(Ordering::Relaxed) < self.cfg.limits.flows,
            "worker limit"
        );
        self.workers.fetch_add(1, Ordering::Relaxed);
        Ok(Count(self.workers.clone()))
    }
    fn emit(&mut self, b: Vec<u8>) {
        if self.out.len() < self.cfg.limits.queue
            && self.audit.lock().unwrap().capture(&b, false).is_ok()
        {
            self.out.push_back(b)
        }
    }
    fn reply(&mut self, b: &[u8]) {
        self.emit(ethernet(self.mac, b))
    }
    pub fn frame(&mut self, b: &[u8]) -> Result<()> {
        if b.len() < 14 || b[6] & 1 != 0 || b[6..12] == [0; 6] || b[6..12] == MAC {
            return Ok(());
        }
        self.audit.lock().unwrap().capture(b, false)?;
        let mac = b[6..12].try_into()?;
        if b[12..14] == [8, 6] {
            if let Some(r) = arp(&self.cfg, b) {
                self.mac = mac;
                self.emit(r)
            }
            return Ok(());
        }
        let Some(p) = parse(&b[14..]) else {
            return Ok(());
        };
        let k = p.key;
        if b[12..14] != if k.0.is_ipv4() { [8, 0] } else { [134, 221] } {
            return Ok(());
        }
        if !self.passt
            && k.2 == 17
            && k.0.port() == 68
            && k.1.port() == 67
            && k.0.is_ipv4()
            && (k.0.ip().is_unspecified() || self.cfg.client(k.0.ip()))
        {
            if let Some(r) = dhcp(&self.cfg, &p, mac) {
                self.mac = mac;
                self.reply(&r)
            }
            return Ok(());
        }
        if k.2 == 58 && matches!(p.body[0], 133 | 135) {
            if let Some(r) = ndp(&self.cfg, &p) {
                self.mac = mac;
                self.reply(&r)
            }
            return Ok(());
        }
        if !self.cfg.client(k.0.ip()) || !valid_ip(k.1.ip()) {
            denied(&self.audit, k, "invalid address");
            return Ok(());
        }
        self.mac = mac;
        if self.providers.forwarding(k) {
            let mut e = Event::new(k, true);
            e.route = "provider-port".into();
            self.audit
                .lock()
                .unwrap()
                .record(&e, false, true, p.raw.len())?;
            let out = self.providers.guest_reply(&p)?;
            self.outputs(out);
            return Ok(());
        }
        if let Some(f) = self.inbound.get_mut(&k) {
            if k.2 == 17
                || k.2 == 6 && p.body[13] & 0x12 != 2
                || echo(&p, true) && word(&p.body[6..]) == f.sequence
            {
                let mut e = Event::new(k, true);
                e.route = format!("fd-{}", f.fd);
                self.audit
                    .lock()
                    .unwrap()
                    .record(&e, false, true, p.raw.len())?;
                packet_send(f.fd, p.raw)?;
                f.last = Instant::now();
                if k.2 != 17 && (k.2 != 6 || p.body[13] & 4 != 0) {
                    self.inbound.remove(&k);
                }
                return Ok(());
            }
            denied(&self.audit, k, "inbound tuple conflict");
            return Ok(());
        }
        if matches!(k.2, 6 | 17) && (k.0.port() == 0 || k.1.port() == 0) {
            return Ok(());
        }
        if k.2 == 6 {
            if !self.tcp.contains_key(&k) {
                if p.body[13] & 0x17 != 2 {
                    return Ok(());
                }
                if !self.capacity() || self.handshakes() >= self.cfg.limits.handshakes {
                    denied(&self.audit, k, "connection limit");
                    return Ok(());
                }
                let (a, b) = UnixStream::pair()?;
                let l = &self.cfg.limits;
                let front = Endpoint::new(k.1, None, 1500, l.buffer, l.queue, a)?;
                let ready = Arc::new(AtomicBool::new(false));
                let cancel = Arc::new(AtomicBool::new(false));
                let active = Arc::new(std::sync::Mutex::new(None));
                let w = Worker {
                    active: active.clone(),
                    key: k,
                    policy: self.policy.clone(),
                    audit: self.audit.clone(),
                    dial: self.dials.clone(),
                    ready: ready.clone(),
                    cancel: cancel.clone(),
                };
                self.tcp.insert(
                    k,
                    Tcp {
                        active,
                        front,
                        back: None,
                        born: Instant::now(),
                        last: Instant::now(),
                        ready,
                        cancel,
                        worker: Some((w, b)),
                    },
                );
            }
            let t = self.tcp.get_mut(&k).unwrap();
            if !t.authorized(&self.policy, k) {
                self.tcp.remove(&k);
                return Ok(());
            }
            t.last = Instant::now();
            let packets = t.front.step(Some(p.raw.to_vec()))?;
            for b in packets {
                self.reply(&b)
            }
            return Ok(());
        }
        if k.2 == 17 && k.1.port() == 53 {
            let token = self.worker()?;
            let data = p.body[8..].to_vec();
            let policy = self.policy.clone();
            let answer = self.answers.clone();
            let audit = self.audit.clone();
            std::thread::Builder::new().spawn(move || {
                let _token = token;
                if let Some(r) = dns(&policy, &data, false) {
                    let mut e = Event::new(k, false);
                    e.protocol = "DNS".into();
                    if r[3] & 15 != 0 {
                        e = e.deny("DNS refused")
                    }
                    let mut journal = audit.lock().unwrap();
                    if journal.record(&e, true, false, data.len()).is_ok()
                        && journal.record(&e, false, true, r.len()).is_ok()
                    {
                        let _ = answer.try_send(udp(k.reverse(), &r));
                    }
                }
            })?;
            return Ok(());
        }
        if k.2 != 17 && !echo(&p, false) {
            return Ok(());
        }
        let (proto, dst) = if k.2 == 17 {
            (Proto::Udp, k.1)
        } else {
            (Proto::Icmp, SocketAddr::new(k.1.ip(), 0))
        };
        let generation = self.policy.lock().unwrap().generation;
        if self
            .data
            .get(&k)
            .is_some_and(|d| d.generation != generation)
        {
            self.revalidate(k);
            if !self.data.contains_key(&k) {
                return Ok(());
            }
        }
        let new = !self.data.contains_key(&k);
        if new {
            if !self.capacity() {
                denied(&self.audit, k, "flow limit");
                return Ok(());
            }
            let Some(decision) = self.policy.lock().unwrap().choose(dst, proto, None) else {
                denied(&self.audit, k, "no matching rule");
                return Ok(());
            };
            let route = if let Some(token) = decision.terminal().mode.hook_token() {
                let Some(id) = self.providers.udp_claim(token) else {
                    denied(&self.audit, k, "no UDP provider");
                    return Ok(());
                };
                Route::Provider(id)
            } else {
                Route::Host {
                    socket: None,
                    original: vec![],
                }
            };
            self.data.insert(
                k,
                Datagram {
                    decision,
                    generation,
                    last: Instant::now(),
                    sequence: 0,
                    route,
                },
            );
        }
        let d = self.data.get_mut(&k).unwrap();
        let mut e = Event::new(k, false);
        e.route = d.decision.terminal().route();
        self.audit
            .lock()
            .unwrap()
            .record(&e, new, false, p.raw.len())?;
        d.last = Instant::now();
        d.sequence = word(&p.body[6..]);
        match &mut d.route {
            Route::Provider(id) => match self.providers.send(*id, p.raw, &self.cfg) {
                Ok(out) => self.outputs(out),
                Err(err) => {
                    self.data.remove(&k);
                    denied(&self.audit, k, "provider unavailable");
                    return Err(err);
                }
            },
            Route::Host {
                socket: host,
                original,
            } => {
                *original = p.raw[..p.raw.len().min(1232)].to_vec();
                let s = match host {
                    Some(s) => s,
                    None => host.insert(socket(dst, k.2)?),
                };
                if let Err(err) = s.send(if k.2 == 17 { &p.body[8..] } else { p.body }) {
                    self.data.remove(&k);
                    self.reply(&error_packet(k, p.raw, None));
                    return Err(err.into());
                }
            }
        }
        Ok(())
    }
    fn revalidate(&mut self, k: Key) {
        let Some(d) = self.data.get_mut(&k) else {
            return;
        };
        let s = self.policy.lock().unwrap();
        if d.generation == s.generation {
            return;
        }
        let mut dst = k.1;
        dst.set_port(d.decision.terminal().port);
        if s.choose(dst, d.decision.protocol(), None).as_ref() != Some(&d.decision) {
            self.data.remove(&k);
        } else {
            d.generation = s.generation
        }
    }
    fn inbound_packet(&mut self, fd: i32, b: &[u8]) -> Result<()> {
        if let Some(p) = parse(b) {
            if p.key.2 == 17 && p.key.1.port() == 53 && self.cfg.internal(p.key.1.ip()) {
                if let Some(answer) = internal_dns(&self.policy, &p.body[8..]) {
                    packet_send(fd, &udp(p.key.reverse(), &answer))?;
                }
                return Ok(());
            }
            if matches!(p.key.2, 1 | 58) && self.cfg.internal(p.key.1.ip()) {
                if let Some(out) = self.providers.link_mtu(fd, &p) {
                    self.outputs(vec![out]);
                }
                return Ok(());
            }
            if self.api(p.key) {
                let out = self.providers.link(&self.cfg, fd, &p)?;
                self.outputs(out);
                return Ok(());
            }
            let k = p.key.reverse();
            if !self.cfg.client(k.0.ip()) {
                return Ok(());
            }
            let new = !self.inbound.contains_key(&k);
            let mut e = Event::new(k, true);
            e.route = format!("fd-{fd}");
            self.audit.lock().unwrap().record(&e, new, false, b.len())?;
            // Return-path bookkeeping never gates delivery to the guest.
            if (!new || self.capacity())
                && !self.tcp.contains_key(&k)
                && !self.providers.forwarding(k)
                && !self.data.contains_key(&k)
            {
                self.inbound.insert(
                    k,
                    Inbound {
                        fd,
                        last: Instant::now(),
                        sequence: word(&p.body[6..]),
                    },
                );
            }
        } else {
            let dst = match b.first().map(|v| v >> 4) {
                Some(4) if b.len() >= 20 => IpAddr::from(<[u8; 4]>::try_from(&b[16..20])?),
                Some(6) if b.len() >= 40 => IpAddr::from(<[u8; 16]>::try_from(&b[24..40])?),
                _ => return Ok(()),
            };
            if !self.cfg.client(dst) {
                return Ok(());
            }
        }
        self.reply(b);
        Ok(())
    }
    fn provider_packet(&mut self, id: u64, b: &[u8]) -> Result<()> {
        let Some(p) = parse(b) else { return Ok(()) };
        let k = p.key.reverse();
        if p.raw.len() != b.len() || !self.cfg.client(k.0.ip()) || !valid_ip(k.1.ip()) {
            return Ok(());
        }
        if let Some(quoted) = related(&p) {
            self.revalidate(quoted);
            if quoted.0.ip() == k.0.ip() && self.data.get(&quoted).is_some_and(|d| d.claimed_by(id))
            {
                self.datagram_reply(quoted, b);
            } else if quoted.0.ip() == k.0.ip()
                && self
                    .tcp
                    .get(&quoted)
                    .filter(|t| t.authorized(&self.policy, quoted))
                    .and_then(|t| t.back.as_ref())
                    .is_some_and(|(n, _)| *n == id)
            {
                self.reply(b);
                self.tcp.remove(&quoted);
            }
            return Ok(());
        }
        if k.2 == 6 {
            if let Some(t) = self.tcp.get_mut(&k)
                && t.last.elapsed().as_secs() < self.cfg.limits.idle_secs
                && t.authorized(&self.policy, k)
                && let Some((claim, back)) = &mut t.back
                && *claim == id
            {
                for b in back.step(Some(b.to_vec()))? {
                    self.providers.send(id, &b, &self.cfg)?;
                }
                t.last = Instant::now();
            }
        } else {
            self.revalidate(k);
            if let Some(d) = self.data.get(&k)
                && d.claimed_by(id)
                && (k.2 == 17 || echo(&p, true) && d.sequence == word(&p.body[6..]))
            {
                self.datagram_reply(k, b);
            }
        }
        Ok(())
    }
    fn datagram_reply(&mut self, k: Key, b: &[u8]) {
        let d = self.data.get_mut(&k).unwrap();
        let mut e = Event::new(k, false);
        e.route = d.decision.terminal().route();
        if self
            .audit
            .lock()
            .unwrap()
            .record(&e, false, true, b.len())
            .is_err()
        {
            return;
        }
        d.last = Instant::now();
        self.reply(b);
        if k.2 != 17 {
            self.data.remove(&k);
        }
    }
    pub fn tick(&mut self, buf: &mut [u8]) {
        if !self.audit.lock().unwrap().available() {
            return;
        }
        // Hosts stop soliciting after learning a router. Refresh the
        // default route and recursive DNS server before their 1800s expiry.
        if self
            .next_advertisement
            .is_some_and(|at| Instant::now() >= at)
            && let Some(prefix) = self.cfg.prefix()
        {
            self.emit(ethernet(
                [0x33, 0x33, 0, 0, 0, 1],
                &advertisement(prefix, ALL_NODES),
            ));
            self.next_advertisement = Some(Instant::now() + Duration::from_secs(300));
        }
        let cfg = self.cfg.clone();
        let l = &cfg.limits;

        self.inbound
            .retain(|_, f| f.last.elapsed().as_secs() < l.idle_secs);
        self.data
            .retain(|_, f| f.last.elapsed().as_secs() < l.idle_secs);
        let outputs = self.providers.poll(&cfg, buf);
        self.outputs(outputs);
        self.data.retain(|_, f| match f.route {
            Route::Host { .. } => true,
            Route::Provider(id) => self.providers.active(id),
        });
        while let Some(b) = self.answers.pop() {
            self.reply(&b)
        }
        while let Some(Dial(k, token, pipe)) = self.dials.pop() {
            if let Some(t) = self.tcp.get_mut(&k)
                && let Some(id) = self.providers.tcp_claim(&token)
                && let Ok(back) = Endpoint::new(k.0, Some(k.1), 1500, l.buffer, l.queue, pipe)
            {
                t.back = Some((id, back))
            }
        }
        for &fd in &cfg.inbound {
            for _ in 0..l.queue {
                match recv(fd, buf, MsgFlags::MSG_DONTWAIT) {
                    Ok(n) if n > 0 => {
                        let _ = self.inbound_packet(fd, &buf[..n]);
                    }
                    _ => break,
                }
            }
        }
        for k in self.data.keys().copied().collect::<Vec<_>>() {
            self.revalidate(k);
            let Some(d) = self.data.get(&k) else { continue };
            let Route::Host {
                socket: Some(s),
                original,
            } = &d.route
            else {
                continue;
            };
            let b = match s.recv(buf) {
                Ok(n) if k.2 == 17 && n <= 65507 => udp(k.reverse(), &buf[..n]),
                Ok(n) if k.2 != 17 => {
                    let mut payload = &mut buf[..n];
                    if k.2 == 1 && n >= 20 && payload[0] >> 4 == 4 {
                        let off = (payload[0] & 15) as usize * 4;
                        if off > n {
                            continue;
                        }
                        payload = &mut payload[off..]
                    }
                    if payload.len() < 8
                        || payload[0] != if k.2 == 1 { 0 } else { 129 }
                        || word(&payload[6..]) != d.sequence
                    {
                        continue;
                    }
                    payload[4..6].copy_from_slice(&k.0.port().to_be_bytes());
                    ip(k.1.ip(), k.0.ip(), k.2, payload.to_vec())
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    error_packet(k, original, None)
                }
                _ => continue,
            };
            self.datagram_reply(k, &b)
        }
        for k in self.tcp.keys().copied().collect::<Vec<_>>() {
            let mut t = self.tcp.remove(&k).unwrap();
            if !t.authorized(&self.policy, k) {
                denied(&self.audit, k, "authorization revoked");
                continue;
            }
            if !t.ready.load(Ordering::Relaxed) && t.born.elapsed().as_secs() >= l.handshake_secs {
                denied(&self.audit, k, "handshake timeout");
                continue;
            }
            if t.last.elapsed().as_secs() >= l.idle_secs {
                continue;
            }
            if matches!(t.front.state(), State::Established | State::CloseWait)
                && let Some((w, pipe)) = t.worker.take()
            {
                let Ok(token) = self.worker() else { continue };
                if std::thread::Builder::new()
                    .spawn(move || {
                        let _token = token;
                        if let Err(e) = w.run(pipe) {
                            denied(&w.audit, k, &e.to_string())
                        }
                    })
                    .is_err()
                {
                    continue;
                }
            }
            if let Some((claim, back)) = &mut t.back {
                let Ok(packets) = back.step(None) else {
                    continue;
                };
                if !self.providers.active(*claim)
                    || packets
                        .iter()
                        .any(|b| self.providers.send(*claim, b, &cfg).is_err())
                {
                    continue;
                }
                if back.state() == State::Closed {
                    t.back = None
                }
            }
            let Ok(packets) = t.front.step(None) else {
                continue;
            };
            for b in packets {
                self.reply(&b)
            }
            if !matches!(t.front.state(), State::Closed | State::TimeWait) {
                self.tcp.insert(k, t);
            }
        }
    }
}

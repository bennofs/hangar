//! DNS stub for policy lookups. Only the configured recursive servers may
//! answer. Never follow referrals or learn from glue or unrelated answers.
use anyhow::{Context, Result, bail, ensure};
use simple_dns::{
    CLASS, Name, OPCODE, Packet, PacketFlag, QCLASS, QTYPE, Question, RCODE, TYPE, rdata::RData,
};
use std::{
    collections::HashSet,
    io::{ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub type Servers = Arc<dyn Fn(&str) -> Result<Vec<SocketAddr>> + Send + Sync>;
pub type Answers = Result<Vec<Answer>, RCODE>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub ip: IpAddr,
    pub ttl: u32,
}
pub fn family(ip: IpAddr) -> TYPE {
    if ip.is_ipv4() { TYPE::A } else { TYPE::AAAA }
}

pub fn system_servers(_name: &str) -> Result<Vec<SocketAddr>> {
    #[cfg(target_os = "macos")]
    {
        // A short-lived snapshot prevents guest DNS bursts from starting a
        // process per packet. scutil includes per-domain VPN resolver sets.
        static SNAPSHOT: std::sync::Mutex<Option<(Instant, String)>> = std::sync::Mutex::new(None);
        let mut snapshot = SNAPSHOT.lock().unwrap();
        if snapshot
            .as_ref()
            .is_none_or(|(t, _)| t.elapsed() >= Duration::from_secs(1))
        {
            let text = std::process::Command::new("/usr/sbin/scutil")
                .arg("--dns")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            *snapshot = Some((Instant::now(), text));
        }
        let servers = mac_servers(&snapshot.as_ref().unwrap().1, _name);
        if !servers.is_empty() {
            return Ok(servers);
        }
    }
    Ok(resolv_conf(&std::fs::read_to_string("/etc/resolv.conf")?))
}

fn server(addr: &str, port: u16) -> Option<SocketAddr> {
    if let Some((ip, zone)) = addr.split_once('%') {
        let scope = zone
            .parse()
            .ok()
            .or_else(|| nix::net::if_::if_nametoindex(zone).ok())?;
        Some(std::net::SocketAddrV6::new(ip.parse().ok()?, port, 0, scope).into())
    } else {
        Some(SocketAddr::new(addr.parse().ok()?, port))
    }
}
fn resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split(['#', ';']).next()?.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            server(words.next()?, 53)
        })
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn mac_servers(text: &str, name: &str) -> Vec<SocketAddr> {
    let mut best = None;
    // The later scoped sections apply only when an interface is specified.
    let unscoped = text
        .split("DNS configuration (for ")
        .next()
        .unwrap_or_default();
    for block in unscoped.split("resolver #").skip(1) {
        let mut domain = String::new();
        let mut port = 53;
        let mut addresses = vec![];
        let mut order = u32::MAX;
        for (k, v) in block.lines().filter_map(|l| l.split_once(" : ")) {
            let v = v.trim();
            match k.trim() {
                "domain" => domain = v.trim_end_matches('.').to_ascii_lowercase(),
                "port" => port = v.parse().unwrap_or(53),
                "order" => order = v.parse().unwrap_or(u32::MAX),
                key if key.starts_with("nameserver[") => addresses.push(v),
                _ => (),
            }
        }
        if !(domain.is_empty()
            || name == domain
            || name.strip_suffix(&domain).is_some_and(|s| s.ends_with('.')))
        {
            continue;
        }
        let addrs: Vec<_> = addresses
            .into_iter()
            .filter_map(|a| server(a, port))
            .collect();
        let rank = (domain.len(), std::cmp::Reverse(order));
        if !addrs.is_empty() && best.as_ref().is_none_or(|(prev, _)| rank > *prev) {
            best = Some((rank, addrs))
        }
    }
    best.map(|(_, v)| v).unwrap_or_default()
}

// Alias traversal is independent of the number of verified addresses we can store.
const MAX_CNAME_HOPS: usize = 16;

// Reserve one slot per background UDP transmission across workers, including
// retries and alias lookups. Guest requests skip this queue.
#[derive(Default)]
pub struct Pacer(Mutex<Option<Instant>>);

impl Pacer {
    const INTERVAL: Duration = Duration::from_micros(1_000_000 / 80);

    fn wait(&self, until: Instant) -> Result<()> {
        let slot = {
            let mut next = self.0.lock().unwrap();
            let now = Instant::now();
            let slot = next.unwrap_or(now).max(now);
            ensure!(slot < until, "DNS timeout");
            *next = Some(slot + Self::INTERVAL);
            slot
        };
        std::thread::sleep(slot.saturating_duration_since(Instant::now()));
        Ok(())
    }
}

pub fn lookup(
    cfg: &super::Config,
    servers: &Servers,
    name: &str,
    kind: TYPE,
    pace: Option<&Pacer>,
) -> Answers {
    if !matches!(kind, TYPE::A | TYPE::AAAA) {
        return Ok(vec![]);
    }
    if !super::name(name) {
        return Err(RCODE::FormatError);
    }
    let mut current = name.to_owned();
    let mut seen = HashSet::new();
    let mut ttl = u32::MAX;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(cfg.limits.handshake_secs))
        .ok_or(RCODE::ServerFailure)?;
    loop {
        let upstreams = servers(&current).map_err(|_| RCODE::ServerFailure)?;
        let mut response = None;
        for (i, &addr) in upstreams.iter().enumerate() {
            let now = Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                break;
            }
            let timeout = remaining / (upstreams.len() - i) as u32;
            if let Ok(result) = query(addr, &current, kind, now + timeout, pace) {
                response = Some(result);
                break;
            }
        }
        let records = response
            .ok_or(RCODE::ServerFailure)?
            .ok_or(RCODE::NameError)?;
        let start = current.clone();
        loop {
            let mut answers = vec![];
            let mut alias = None;
            let owner = Name::new(&current).map_err(|_| RCODE::ServerFailure)?;
            for rr in records
                .iter()
                .filter(|r| r.name == owner && r.class == CLASS::IN && !r.cache_flush)
            {
                let lifetime = if rr.ttl > i32::MAX as u32 { 0 } else { rr.ttl };
                let ip = match &rr.rdata {
                    RData::A(v) if kind == TYPE::A => IpAddr::V4(Ipv4Addr::from(v.address)),
                    RData::AAAA(v) if kind == TYPE::AAAA => IpAddr::V6(Ipv6Addr::from(v.address)),
                    RData::CNAME(c) => {
                        if alias.is_some() || !c.is_valid_hostname() {
                            return Err(RCODE::ServerFailure);
                        }
                        alias = Some(c.to_string().to_ascii_lowercase());
                        ttl = ttl.min(lifetime);
                        continue;
                    }
                    _ => continue,
                };
                answers.push(Answer {
                    ip,
                    ttl: ttl.min(lifetime),
                });
            }
            if let Some(next) = alias {
                if !answers.is_empty()
                    || seen.len() >= MAX_CNAME_HOPS
                    || !seen.insert(current)
                    || seen.contains(&next)
                {
                    return Err(RCODE::ServerFailure);
                }
                current = next;
            } else if answers.is_empty() && current != start {
                break; // The resolver supplied an alias without the target RRset.
            } else {
                return Ok(answers);
            }
        }
    }
}

fn remaining(until: Instant) -> Result<Duration> {
    let d = until.saturating_duration_since(Instant::now());
    ensure!(!d.is_zero(), "DNS timeout");
    Ok(d)
}

fn tcp(server: SocketAddr, request: &[u8], until: Instant) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&server, remaining(until)?)?;
    stream.set_write_timeout(Some(remaining(until)?))?;
    stream.write_all(&(request.len() as u16).to_be_bytes())?;
    stream.write_all(request)?;
    let mut read = |mut b: &mut [u8]| -> Result<()> {
        while !b.is_empty() {
            stream.set_read_timeout(Some(remaining(until)?))?;
            let n = stream.read(b)?;
            ensure!(n != 0, "short DNS response");
            b = &mut b[n..];
        }
        Ok(())
    };
    let mut len = [0; 2];
    read(&mut len)?;
    let mut b = vec![0; u16::from_be_bytes(len) as usize];
    read(&mut b)?;
    Ok(b)
}

// A fresh connected socket pins the replying address and port. Match the
// transaction and echoed question before trusting any address records.
fn query(
    addr: SocketAddr,
    name: &str,
    kind: TYPE,
    until: Instant,
    pace: Option<&Pacer>,
) -> Result<Option<Vec<simple_dns::ResourceRecord<'static>>>> {
    let id = crate::random_u64()? as u16;
    let mut req = Packet::new_query(id);
    req.set_flags(PacketFlag::RECURSION_DESIRED);
    req.questions.push(Question::new(
        Name::new(name)?,
        QTYPE::TYPE(kind),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let bytes = req.build_bytes_vec()?;
    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.connect(addr)?;
    let send = || -> Result<()> {
        if let Some(pace) = pace {
            pace.wait(until)?;
        }
        socket.set_write_timeout(Some(remaining(until)?))?;
        socket.send(&bytes)?;
        Ok(())
    };
    send()?;
    // Retransmit once on silence, keeping the original per-server deadline.
    let mut wake = until.min(Instant::now() + Duration::from_millis(250));
    let mut buf = vec![0; 65535];
    loop {
        let wait = wake.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            ensure!(wake < until, "DNS timeout");
            send()?;
            wake = until;
            continue;
        }
        socket.set_read_timeout(Some(wait))?;
        let n = match socket.recv(&mut buf) {
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => continue,
            result => result?,
        };
        if n < 12 || buf[..2] != id.to_be_bytes() || buf[2] & 0xf8 != 0x80 {
            continue;
        }
        let stream;
        let data = if buf[2] & 2 != 0 {
            stream = tcp(addr, &bytes, until)?;
            &stream[..]
        } else {
            &buf[..n]
        };
        let reply = Packet::parse(data)?;
        ensure!(
            reply.id() == id
                && reply.has_flags(PacketFlag::RESPONSE)
                && !reply.has_flags(PacketFlag::TRUNCATION)
                && reply.opcode() == OPCODE::StandardQuery,
            "invalid DNS header"
        );
        let question = reply.questions.first().context("missing DNS question")?;
        ensure!(
            reply.questions.len() == 1
                && question.qname == req.questions[0].qname
                && question.qclass == QCLASS::CLASS(CLASS::IN)
                && !question.unicast_response
                && question.qtype == QTYPE::TYPE(kind),
            "mismatched DNS question"
        );
        return match reply.rcode() {
            RCODE::NameError => Ok(None),
            RCODE::NoError => Ok(Some(
                reply
                    .answers
                    .into_iter()
                    .map(|rr| rr.into_owned())
                    .collect(),
            )),
            code => bail!("DNS server returned {code:?}"),
        };
    }
}

#[cfg(test)]
mod tests;

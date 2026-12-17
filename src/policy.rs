//! Strict config compilation, trusted DNS pairs and versioned flow decisions.
//! Resolve outside the policy lock. Discard answers racing a policy change.
mod pattern;
mod resolver;
use anyhow::{Context, Result, ensure};
pub use pattern::{Target, authority, canonical};
use resolver::{Answer, Answers, Pacer, Servers, family, lookup};
use serde::{Deserialize, Serialize};
use simple_dns::{RCODE, TYPE};
use std::{
    collections::{HashMap, HashSet},
    net::*,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub flows: usize,
    pub queue: usize,
    pub idle_secs: u64,
    pub dns: usize,
    pub handshakes: usize,
    pub bodies: usize,
    pub body_bytes: usize,
    pub buffer: usize,
    pub handshake_secs: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            flows: 512,
            queue: 128,
            idle_secs: 120,
            dns: 4096,
            handshakes: 64,
            bodies: 16,
            body_bytes: 1048576,
            buffer: 65536,
            handshake_secs: 10,
        }
    }
}
#[derive(Clone, Deserialize, Serialize, PartialEq, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
    #[serde(skip_serializing)]
    pub directory: String,
    pub budget: u64,
    pub retention_secs: u64,
    pub records: usize,
}
impl Default for Log {
    fn default() -> Self {
        Self {
            directory: "relai-logs".into(),
            budget: 1 << 30,
            retention_secs: 300,
            records: 1024,
        }
    }
}
#[derive(Clone, Deserialize, Serialize, PartialEq, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Pcap {
    pub enabled: bool,
    #[serde(skip_serializing)]
    pub directory: String,
    pub budget: u64,
    pub retention_secs: u64,
    pub segment_bytes: usize,
    pub segment_secs: u64,
}
impl Default for Pcap {
    fn default() -> Self {
        Self {
            enabled: false,
            directory: "relai-pcap".into(),
            budget: 1 << 30,
            retention_secs: 300,
            segment_bytes: 16 << 20,
            segment_secs: 10,
        }
    }
}
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub ipv4: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    ipv4_prefix_len: Option<u8>,
    pub ipv6: Option<String>,
    pub inbound: Vec<i32>,
    pub provider_port: Option<u16>,
    pub limits: Limits,
    pub log: Log,
    pub pcap: Pcap,
    settings: Option<PathBuf>,
    pub audit_socket: Option<PathBuf>,
    policies: Vec<PathBuf>,
    #[serde(skip)]
    pub layers: Vec<Layer>,
    pub ca_cert: Option<String>,
    pub ca_key: Option<String>,
    #[serde(skip)]
    pub issuer: Option<rcgen::Issuer<'static, rcgen::KeyPair>>,
}
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Layer {
    pub dns: HashMap<String, Vec<IpAddr>>,
    pub rules: Vec<Rule>,
    pub fetch: Vec<Fetch>,
    #[serde(skip)]
    pub targets: Vec<Target>,
}
// The flattened tag consumes the remaining fields. Reject unknown fields
// here so a pass rule cannot silently ignore a hook token.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
pub enum RuleMode {
    Pass {},
    Hook { hook_token: String },
}
impl RuleMode {
    pub fn hook_token(&self) -> Option<&str> {
        match self {
            Self::Pass {} => None,
            Self::Hook { hook_token } => Some(hook_token),
        }
    }
}
#[derive(Deserialize)]
pub struct Fetch {
    rule: Option<String>,
    rules: Option<Vec<String>>,
    #[serde(flatten)]
    pub mode: RuleMode,
}
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub protocol: Proto,
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(flatten)]
    pub mode: RuleMode,
    #[serde(default)]
    pub tls_mitm: bool,
}
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Udp,
    Icmp,
    Tcp,
    Tls,
    Fetch,
}
pub fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
impl Rule {
    pub fn route(&self) -> String {
        match self.mode {
            RuleMode::Hook { .. } => "hook",
            RuleMode::Pass {} => "pass",
        }
        .into()
    }
}
#[derive(PartialEq)]
pub struct Sources {
    config: String,
    settings: String,
    policies: Vec<(PathBuf, String)>,
}
impl Sources {
    pub fn read(path: &Path) -> Result<Self> {
        let read = |p: &Path| {
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))
        };
        let config = read(path)?;
        let c: Config = toml::from_str(&config)?;
        let dir = path.parent().context("missing config directory")?;
        let settings = c
            .settings
            .map(|p| read(&dir.join(p)))
            .transpose()?
            .unwrap_or_default();
        let mut policies = Vec::new();
        for file in c.policies {
            let file = dir.join(file);
            let text = read(&file)?;
            policies.push((file, text));
        }
        Ok(Self {
            config,
            settings,
            policies,
        })
    }
    pub fn compile(&self) -> Result<Config> {
        // The integration supplies defaults and all paths. Only merge leaf
        // settings into known sections, then run the normal strict decoder.
        let mut config: toml::value::Table = toml::from_str(&self.config)?;
        let settings: toml::value::Table = toml::from_str(&self.settings)?;
        for (section, values) in settings {
            ensure!(
                matches!(section.as_str(), "limits" | "log" | "pcap"),
                "unknown settings section {section}"
            );
            let toml::Value::Table(fields) = values else {
                anyhow::bail!("expected settings table")
            };
            ensure!(
                !fields.contains_key("directory"),
                "directories belong to the integration"
            );
            let defaults = config
                .entry(section)
                .or_insert_with(|| toml::Value::Table(Default::default()));
            defaults
                .as_table_mut()
                .context("expected settings table")?
                .extend(fields);
        }
        let mut c: Config = toml::Value::Table(config).try_into()?;
        for (path, text) in &self.policies {
            c.layers
                .push(Layer::parse(text).with_context(|| format!("policy {}", path.display()))?);
        }
        c.validate()
    }
}
impl Config {
    pub fn settings(&self) -> serde_json::Value {
        serde_json::json!({"limits":self.limits, "log":self.log, "pcap":self.pcap})
    }
    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.layers.iter().flat_map(|l| &l.rules)
    }
    pub fn providers_enabled(&self) -> bool {
        self.rules().any(|r| r.mode.hook_token().is_some())
    }
    pub fn provider_port(&self) -> u16 {
        self.provider_port.unwrap_or(1094)
    }
    pub fn gateway6(&self) -> Option<Ipv6Addr> {
        self.prefix().map(|p| Ipv6Addr::from_bits(p.to_bits() + 1))
    }
    pub fn internal(&self, addr: IpAddr) -> bool {
        addr == self.gw() || self.gateway6().is_some_and(|ip| addr == ip)
    }
    pub fn v4(&self) -> Ipv4Addr {
        self.ipv4.unwrap_or(Ipv4Addr::new(10, 0, 2, 15))
    }
    pub fn prefix_len_v4(&self) -> u8 {
        self.ipv4_prefix_len.unwrap_or(24)
    }
    pub fn netmask(&self) -> u32 {
        u32::MAX << (32 - self.prefix_len_v4())
    }
    pub fn gw(&self) -> Ipv4Addr {
        self.gateway.unwrap_or(Ipv4Addr::new(10, 0, 2, 2))
    }
    pub fn prefix(&self) -> Option<Ipv6Addr> {
        self.ipv6.as_ref()?.strip_suffix("/64")?.parse().ok()
    }
    pub fn client(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v) => v == self.v4(),
            IpAddr::V6(v) => self.prefix().is_some_and(|p| {
                v.octets()[..8] == p.octets()[..8] && v != p && v.to_bits() != p.to_bits() + 1
            }),
        }
    }
    // Tests can supply a single layer alongside runtime settings.
    #[cfg(test)]
    pub fn parse(text: &str) -> Result<Self> {
        let mut config: toml::value::Table = toml::from_str(text)?;
        let mut layer = toml::value::Table::new();
        for key in ["rules", "dns", "fetch"] {
            if let Some(value) = config.remove(key) {
                layer.insert(key.into(), value);
            }
        }
        let mut c: Self = toml::Value::Table(config).try_into()?;
        c.layers
            .push(Layer::compile(toml::Value::Table(layer).try_into()?)?);
        c.validate()
    }
    fn validate(mut self) -> Result<Self> {
        let c = &mut self;
        ensure!(
            (1..=30).contains(&c.prefix_len_v4()),
            "invalid IPv4 prefix length"
        );
        let mask = c.netmask();
        ensure!(
            c.v4() != c.gw()
                && c.v4().to_bits() & mask == c.gw().to_bits() & mask
                && [c.v4(), c.gw()].iter().all(|a| !a.is_multicast()
                    && !a.is_loopback()
                    && a.to_bits() & !mask != 0
                    && a.to_bits() & !mask != !mask),
            "invalid IPv4 subnet"
        );
        ensure!(
            c.ipv6.is_none()
                || c.prefix().is_some_and(|p| p.to_bits() as u64 == 0
                    && !p.is_unspecified()
                    && !p.is_multicast()
                    && !p.is_unicast_link_local()
                    && p.to_ipv4_mapped().is_none()),
            "expected IPv6 network/64"
        );
        let l = &c.limits;
        ensure!(
            l.buffer >= 1024
                && l.flows > 0
                && l.queue > 0
                && l.dns > 0
                && l.bodies > 0
                && l.handshakes > 0
                && l.idle_secs > 0
                && l.handshake_secs > 0
                && l.body_bytes > 0
                && c.log.budget > 0
                && c.pcap.budget > 0
                && c.log.records > 0
                && c.pcap.segment_bytes > 0
                && c.pcap.segment_secs > 0,
            "invalid limits"
        );
        let mut fds = HashSet::new();
        for &fd in &c.inbound {
            ensure!(fd >= 0 && fds.insert(fd), "invalid or duplicate fd")
        }
        ensure!(
            !matches!(c.provider_port, Some(0 | 53)),
            "invalid provider port"
        );
        if let (Some(cert), Some(key)) = (&c.ca_cert, &c.ca_key) {
            let pem = std::fs::read(cert)?;
            let (_, cert) = x509_parser::pem::parse_x509_pem(&pem)
                .map_err(|_| anyhow::anyhow!("invalid CA PEM"))?;
            let parsed = cert.parse_x509()?;
            let key = rcgen::KeyPair::from_pem(&std::fs::read_to_string(key)?)?;
            ensure!(
                parsed.is_ca()
                    && parsed.public_key().subject_public_key.data.as_ref() == key.public_key_raw(),
                "expected matching CA certificate and key"
            );
            c.issuer = Some(rcgen::Issuer::from_ca_cert_der(
                &cert.contents.as_slice().into(),
                key,
            )?);
        } else {
            ensure!(
                c.ca_key.is_none()
                    && c.ca_cert.is_none()
                    && !c.rules().any(|r| r.tls_mitm)
                    && !c.layers.iter().flat_map(|l| &l.targets).any(|t| t.https),
                "CA certificate and key required"
            )
        }
        Ok(self)
    }
}
impl Layer {
    pub fn parse(text: &str) -> Result<Self> {
        Self::compile(toml::from_str(text)?)
    }
    fn compile(mut c: Self) -> Result<Self> {
        for n in c.dns.keys() {
            ensure!(name(n) && n.parse::<IpAddr>().is_err(), "invalid DNS name")
        }
        for f in &c.fetch {
            let lines = match (&f.rule, &f.rules) {
                (Some(line), None) => std::slice::from_ref(line),
                (None, Some(lines)) if !lines.is_empty() => lines.as_slice(),
                _ => anyhow::bail!("expected either rule or a nonempty rules array in [[fetch]]"),
            };
            for line in lines {
                for t in Target::parse(line, f.mode.clone())? {
                    c.rules.push(t.rule.clone());
                    c.targets.push(t);
                }
            }
        }
        let mut seen = HashMap::new();
        for r in &c.rules {
            ensure!(
                r.host == "*" || name(&r.host) || r.host.parse::<IpAddr>().is_ok(),
                "invalid host"
            );
            ensure!((r.port == 0) == (r.protocol == Proto::Icmp), "invalid port");
            ensure!(
                r.mode.hook_token().is_none_or(|n| !n.is_empty()
                    && n.len() <= 256
                    && n.bytes().all(|b| b.is_ascii_graphic())
                    && r.port != 53),
                "expected a 1-256 byte printable ASCII hook_token outside DNS"
            );
            ensure!(
                !r.tls_mitm || r.protocol == Proto::Tls,
                "tls_mitm requires TLS"
            );
            ensure!(
                r.protocol != Proto::Fetch || c.targets.iter().any(|t| t.rule == *r),
                "use [[fetch]]"
            );
            if let Some(old) = seen.insert((r.protocol as u8, &r.host, r.port), r) {
                ensure!(old == r, "conflicting rules")
            }
        }
        Ok(c)
    }
    fn permitted(&self, n: &str) -> bool {
        n != "*" && (self.dns.contains_key(n) || self.rules.iter().any(|r| r.host == n))
    }
    fn addresses(&self, n: &str) -> Option<&[IpAddr]> {
        self.dns
            .get(n)
            .filter(|ips| !ips.is_empty())
            .map(Vec::as_slice)
    }
}
impl Config {
    // The requesting layer has already authorized the lookup. Delegation
    // stops at the first static answer or refusal on the way out.
    fn delegated(&self, depth: usize, n: &str) -> Result<Option<&[IpAddr]>, RCODE> {
        for (i, layer) in self.layers[..=depth].iter().enumerate().rev() {
            if i != depth && !layer.permitted(n) {
                return Err(RCODE::Refused);
            }
            if let Some(ips) = layer.addresses(n) {
                return Ok(Some(ips));
            }
        }
        Ok(None)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    // Innermost first, ending at a hook or the outermost layer.
    pub steps: Vec<(usize, Rule)>,
}
impl Decision {
    pub fn terminal(&self) -> &Rule {
        &self.steps.last().unwrap().1
    }
    pub fn protocol(&self) -> Proto {
        self.steps.iter().map(|(_, r)| r.protocol).max().unwrap()
    }
    pub fn requires_tls(&self) -> bool {
        self.steps.iter().any(|(_, r)| r.protocol == Proto::Tls)
    }
    // The outermost TLS terminator owns upstream certificate verification.
    pub fn upstream_mitm(&self) -> bool {
        self.steps
            .iter()
            .rev()
            .find(|(_, r)| r.tls_mitm || r.protocol == Proto::Fetch)
            .is_some_and(|(_, r)| r.tls_mitm)
    }
}
#[derive(Debug)]
enum Need {
    Authority,
    Lookup(usize),
    Denied,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct VerifiedPair {
    fresh_until: Instant,
    trusted_until: Instant,
}

impl VerifiedPair {
    fn new(now: Instant, ttl: u32) -> Self {
        let fresh_until = now + Duration::from_secs(u64::from(ttl));
        Self {
            fresh_until,
            trusted_until: fresh_until.max(now + Duration::from_secs(3600)),
        }
    }

    #[cfg(test)]
    fn expired() -> Self {
        let now = Instant::now();
        Self {
            fresh_until: now,
            trusted_until: now,
        }
    }
}

pub type Shared = Arc<Mutex<Policy>>;
pub struct Policy {
    pub cfg: Arc<Config>,
    pub generation: u64,
    // Only host answers expire. Static grants live in their defining layer.
    pairs: HashMap<(String, IpAddr), VerifiedPair>,
    servers: Servers,
    background_dns: Arc<Pacer>,
    pub bodies: usize,
}
impl Policy {
    pub fn dns_usage(&self) -> usize {
        self.pairs.len()
    }
    pub fn new(c: Config) -> Shared {
        Arc::new(Mutex::new(Self {
            cfg: Arc::new(c),
            generation: 0,
            pairs: HashMap::new(),
            servers: Arc::new(resolver::system_servers),
            background_dns: Arc::default(),
            bodies: 0,
        }))
    }
    #[cfg(test)]
    pub fn reload(&mut self, c: Config) -> Result<()> {
        self.reload_with(c, |_| Ok(()))
    }
    pub fn reload_with(
        &mut self,
        c: Config,
        apply: impl FnOnce(&Config) -> Result<()>,
    ) -> Result<()> {
        let old = &self.cfg;
        ensure!(
            old.ipv4 == c.ipv4
                && old.gateway == c.gateway
                && old.prefix_len_v4() == c.prefix_len_v4()
                && old.ipv6 == c.ipv6
                && old.inbound == c.inbound
                && old.provider_port == c.provider_port
                && old.audit_socket == c.audit_socket
                && old.log.directory == c.log.directory
                && old.pcap.directory == c.pcap.directory,
            "network devices, addresses and output paths require restart"
        );
        let keep = |(n, _): &(String, IpAddr)| {
            c.layers.first().is_some_and(|outer| {
                outer.addresses(n).is_none()
                    && (outer.permitted(n)
                        || outer
                            .rules
                            .iter()
                            .any(|r| r.host == "*" && r.protocol >= Proto::Tcp))
            })
        };
        apply(&c)?;
        self.pairs.retain(|k, _| keep(k));
        self.cfg = Arc::new(c);
        self.generation += 1;
        Ok(())
    }
    pub fn resolve(shared: &Shared, n: &str, kind: TYPE) -> Answers {
        let p = shared.lock().unwrap();
        if n == "relai.internal" {
            let ip = match kind {
                TYPE::A => Some(IpAddr::V4(p.cfg.gw())),
                TYPE::AAAA => p.cfg.gateway6().map(IpAddr::V6),
                _ => None,
            };
            return Ok(ip.into_iter().map(|ip| Answer { ip, ttl: 60 }).collect());
        }
        let c = &p.cfg;
        let depth = c.layers.len().checked_sub(1).ok_or(RCODE::Refused)?;
        if !c.layers[depth].permitted(n) {
            return Err(RCODE::Refused);
        }
        if let Some(ips) = c.delegated(depth, n)? {
            return Ok(ips
                .iter()
                .copied()
                .filter(|ip| family(*ip) == kind)
                .map(|ip| Answer { ip, ttl: 3600 })
                .collect());
        }
        // Authorization can outlast the DNS answer that established it.
        let now = Instant::now();
        let mut answers = Vec::new();
        for ((host, ip), pair) in &p.pairs {
            if host == n && family(*ip) == kind && pair.fresh_until > now {
                answers.push(Answer {
                    ip: *ip,
                    ttl: (pair.fresh_until - now).as_secs() as u32,
                });
            }
        }
        if !answers.is_empty() {
            return Ok(answers);
        }
        let (c, servers) = (c.clone(), p.servers.clone());
        drop(p);
        Self::query_and_cache(shared, &c, &servers, n, kind, None)
    }
    pub fn inspect(&self, dst: SocketAddr) -> bool {
        matches!(self.evaluate(dst, Proto::Tcp, None), Err(Need::Authority))
    }
    pub fn verify(shared: &Shared, n: &str, dst: SocketAddr) -> Result<()> {
        let (c, servers, depth) = {
            let p = shared.lock().unwrap();
            match p.evaluate(dst, Proto::Tcp, Some(n)) {
                Ok(_) => return Ok(()),
                Err(Need::Lookup(depth)) => (p.cfg.clone(), p.servers.clone(), depth),
                _ => anyhow::bail!("no matching rule"),
            }
        };
        ensure!(
            c.layers[depth].rules.iter().any(|r| r.port == dst.port()
                && r.protocol >= Proto::Tcp
                && (r.host == n || r.host == "*" && public(dst.ip())))
                && matches!(c.delegated(depth, n), Ok(None)),
            "DNS verification refused"
        );
        let answers = Self::query_and_cache(shared, &c, &servers, n, family(dst.ip()), None)
            .map_err(|code| anyhow::anyhow!("DNS verification failed ({code:?})"))?;
        ensure!(
            answers.iter().any(|a| a.ip == dst.ip()),
            "authority address mismatch"
        );
        Ok(())
    }
    pub fn refresh_rules(shared: &Shared) {
        let (c, servers, pace) = {
            let p = shared.lock().unwrap();
            (p.cfg.clone(), p.servers.clone(), p.background_dns.clone())
        };
        let mut hosts = HashSet::new();
        for (depth, rule) in c
            .layers
            .iter()
            .enumerate()
            .flat_map(|(i, l)| l.rules.iter().map(move |r| (i, r)))
        {
            let n = rule.host.as_str();
            // Static addresses are already trusted directly by known().
            if n != "*"
                && n != "relai.internal"
                && n.parse::<IpAddr>().is_err()
                && matches!(c.delegated(depth, n), Ok(None))
            {
                hosts.insert(n);
            }
        }

        // Share the queue so one slow name only occupies one worker. The
        // refresh thread also drains it, even if extra threads cannot start.
        const WORKERS: usize = 8;
        let workers = hosts.len().min(WORKERS);
        let pending = Mutex::new(hosts.into_iter());
        let drain = || loop {
            let Some(n) = pending.lock().unwrap().next() else {
                return;
            };
            for kind in [TYPE::A, TYPE::AAAA] {
                if !Arc::ptr_eq(&shared.lock().unwrap().cfg, &c) {
                    return;
                }
                // Retry failures on the next pass without shortening existing grants.
                let _ = Self::query_and_cache(shared, &c, &servers, n, kind, Some(&pace));
            }
        };
        std::thread::scope(|scope| {
            for _ in 1..workers {
                if std::thread::Builder::new()
                    .spawn_scoped(scope, drain)
                    .is_err()
                {
                    break;
                }
            }
            drain();
        });
    }
    fn query_and_cache(
        shared: &Shared,
        c: &Arc<Config>,
        servers: &Servers,
        n: &str,
        kind: TYPE,
        pace: Option<&Pacer>,
    ) -> Answers {
        let answers = lookup(c, servers, n, kind, pace)?;
        let mut p = shared.lock().unwrap();
        if !Arc::ptr_eq(&p.cfg, c) {
            return Err(RCODE::ServerFailure);
        }
        let keys: HashSet<_> = answers.iter().map(|a| (n.to_owned(), a.ip)).collect();
        let added = keys.iter().filter(|k| !p.pairs.contains_key(k)).count();
        if added > c.limits.dns.saturating_sub(p.pairs.len()) {
            return Err(RCODE::ServerFailure);
        }
        // A newly verified specific rule may supersede an open wildcard flow.
        if added > 0 && c.rules().any(|r| r.host == n) {
            p.generation += 1;
        }
        let now = Instant::now();
        for answer in &answers {
            let pair = VerifiedPair::new(now, answer.ttl);
            p.pairs
                .entry((n.to_owned(), answer.ip))
                .and_modify(|old| {
                    old.fresh_until = pair.fresh_until;
                    old.trusted_until = old.trusted_until.max(pair.trusted_until);
                })
                .or_insert(pair);
        }
        Ok(answers)
    }
    pub fn expire(shared: &Shared) {
        let now = Instant::now();
        let mut due = HashMap::new();
        let (cfg, servers, pace) = {
            let p = shared.lock().unwrap();
            for ((n, ip), pair) in &p.pairs {
                if pair.trusted_until <= now {
                    due.entry((n.clone(), family(*ip)))
                        .or_insert_with(Vec::new)
                        .push((*ip, *pair))
                }
            }
            (p.cfg.clone(), p.servers.clone(), p.background_dns.clone())
        };
        for ((n, kind), expired) in due {
            let answers = lookup(&cfg, &servers, &n, kind, Some(&pace)).unwrap_or_default();
            let now = Instant::now();
            let mut renewed = HashMap::new();
            for answer in answers {
                renewed
                    .entry(answer.ip)
                    .and_modify(|ttl: &mut u32| *ttl = (*ttl).max(answer.ttl))
                    .or_insert(answer.ttl);
            }
            let mut p = shared.lock().unwrap();
            if !Arc::ptr_eq(&p.cfg, &cfg) {
                return;
            }
            for (ip, pair) in expired {
                let key = (n.clone(), ip);
                // A concurrent DNS request may already have renewed this pair.
                if p.pairs.get(&key) != Some(&pair) {
                    continue;
                }
                if let Some(&ttl) = renewed.get(&ip) {
                    p.pairs.insert(key, VerifiedPair::new(now, ttl));
                } else {
                    p.pairs.remove(&key);
                    p.generation += 1;
                }
            }
        }
    }
    fn known(&self, depth: usize, n: &str, ip: IpAddr) -> bool {
        n.parse::<IpAddr>() == Ok(ip)
            || self.pairs.contains_key(&(n.into(), ip))
            || self.cfg.layers[..=depth]
                .iter()
                .any(|l| l.addresses(n).is_some_and(|ips| ips.contains(&ip)))
    }
    pub fn choose(
        &self,
        dst: SocketAddr,
        proto: Proto,
        authority: Option<&str>,
    ) -> Option<Decision> {
        self.evaluate(dst, proto, authority).ok()
    }
    fn evaluate(
        &self,
        dst: SocketAddr,
        proto: Proto,
        authority: Option<&str>,
    ) -> Result<Decision, Need> {
        let mut steps = Vec::new();
        for (depth, layer) in self.cfg.layers.iter().enumerate().rev() {
            let first = self.select(depth, dst, proto, None);
            let inspect = proto == Proto::Tcp
                && first.as_ref().is_none_or(|r| {
                    r.protocol != Proto::Tcp
                        || r.host == "*"
                            && layer.rules.iter().any(|s| {
                                s.host != "*" && s.port == dst.port() && s.protocol >= Proto::Tcp
                            })
                });
            let rule = if inspect {
                let name = authority.ok_or(Need::Authority)?;
                if !self.known(depth, name, dst.ip()) {
                    return Err(Need::Lookup(depth));
                }
                self.select(depth, dst, proto, Some(name))
            } else {
                first
            }
            .ok_or(Need::Denied)?;
            let hook = rule.mode.hook_token().is_some();
            steps.push((depth, rule));
            if hook {
                break;
            }
        }
        if steps.is_empty() {
            return Err(Need::Denied);
        }
        Ok(Decision { steps })
    }
    fn select(
        &self,
        depth: usize,
        dst: SocketAddr,
        proto: Proto,
        authority: Option<&str>,
    ) -> Option<Rule> {
        let layer = &self.cfg.layers[depth];
        let mut matches = layer.rules.iter().filter(|r| {
            r.port == dst.port()
                && (r.protocol == proto || proto == Proto::Tcp && r.protocol >= Proto::Tcp)
        });
        let exact = matches
            .clone()
            .filter(|r| r.host != "*" && self.known(depth, &r.host, dst.ip()))
            .collect::<Vec<_>>();
        if !exact.is_empty() {
            let level = exact.iter().map(|r| r.protocol).max()?;
            return exact
                .into_iter()
                .find(|r| {
                    r.protocol == level
                        && authority
                            .is_none_or(|a| a == r.host || r.host.parse::<IpAddr>() == Ok(dst.ip()))
                })
                .cloned();
        }
        let r = matches
            .by_ref()
            .filter(|r| r.host == "*")
            .max_by_key(|r| r.protocol)?;
        if authority.is_some_and(|n| {
            layer
                .rules
                .iter()
                .any(|s| s.host == n && s.port == dst.port() && s.protocol >= Proto::Tcp)
        }) {
            return None;
        }
        public(dst.ip()).then(|| r.clone())
    }
}
fn public(ip: IpAddr) -> bool {
    let global = match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && a > 0
                && a < 224
                && !matches!(
                    (a, b, c),
                    (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _)
                )
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (0x2000..0x4000).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b < 512 || b == 0xdb8))
                && a != 0x3fff
        }
    };
    global
        && nix::ifaddrs::getifaddrs().is_ok_and(|mut it| {
            !it.any(|i| {
                i.address.is_some_and(|s| {
                    s.as_sockaddr_in()
                        .is_some_and(|v| IpAddr::V4(Ipv4Addr::from(v.ip())) == ip)
                        || s.as_sockaddr_in6()
                            .is_some_and(|v| IpAddr::V6(v.ip()) == ip)
                })
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stack(layers: &[&str]) -> Shared {
        let c = Config {
            layers: layers
                .iter()
                .map(|text| Layer::parse(text).unwrap())
                .collect(),
            ..Config::default()
        };
        let shared = Policy::new(c.validate().unwrap());
        shared.lock().unwrap().servers = Arc::new(|_| panic!("unexpected host lookup"));
        shared
    }
    #[test]
    fn delegated_dns_stops_at_static_answers_or_refusals() {
        let local = "[dns]\n'a.test'=['192.0.2.1']";
        let delegate = "[dns]\n'a.test'=[]";
        let inner = "[[rules]]\nmode='pass'\nprotocol='tls'\nhost='a.test'\nport=443";
        let p = stack(&["", delegate, inner]);
        assert!(matches!(
            Policy::resolve(&p, "a.test", TYPE::A),
            Err(RCODE::Refused)
        ));
        Policy::refresh_rules(&p);
        assert!(Policy::verify(&p, "a.test", "192.0.2.1:443".parse().unwrap()).is_err());
        let p = stack(&["", local, inner]);
        Policy::refresh_rules(&p);
        let ip = Policy::resolve(&p, "a.test", TYPE::A).unwrap()[0].ip;
        let s = p.lock().unwrap();
        assert!(!s.known(0, "a.test", ip));
        assert!(s.known(1, "a.test", ip));
        assert!(s.known(2, "a.test", ip));
        assert!(s.pairs.is_empty());
    }
    #[test]
    fn inner_static_cannot_authorize_outer_udp() {
        let rule = "[[rules]]\nmode='pass'\nprotocol='udp'\nhost='a.test'\nport=123";
        let p = stack(&[
            &format!("[dns]\n'a.test'=['192.0.2.1']\n{rule}"),
            &format!("[dns]\n'a.test'=['192.0.2.2']\n{rule}"),
        ]);
        let inner = Policy::resolve(&p, "a.test", TYPE::A).unwrap()[0].ip;
        assert_eq!(inner.to_string(), "192.0.2.2");
        let s = p.lock().unwrap();
        assert!(
            s.choose(SocketAddr::new(inner, 123), Proto::Udp, None)
                .is_none()
        );
        assert!(
            s.choose("192.0.2.1:123".parse().unwrap(), Proto::Udp, None)
                .is_some()
        );
    }
    #[test]
    fn first_hook_terminates_a_chain_of_passes() {
        let pass = "[[rules]]\nprotocol='icmp'\nhost='192.0.2.1'\nmode='pass'";
        let hook = "[[rules]]\nprotocol='icmp'\nhost='192.0.2.1'\nmode='hook'\nhook_token='vpn'";
        let dst = "192.0.2.1:0".parse().unwrap();
        for (layers, count) in [
            (vec!["", hook], 1),
            (vec!["", hook, pass], 2),
            (vec![hook, pass], 2),
        ] {
            let p = stack(&layers);
            let d = p.lock().unwrap().choose(dst, Proto::Icmp, None).unwrap();
            assert_eq!(d.steps.len(), count);
            assert_eq!(d.terminal().mode.hook_token(), Some("vpn"));
        }
        assert!(
            stack(&["", pass])
                .lock()
                .unwrap()
                .choose(dst, Proto::Icmp, None)
                .is_none()
        );
    }
    #[test]
    fn tcp_pass_still_requires_outer_tls() {
        let tls = "[[rules]]\nmode='pass'\nprotocol='tls'\nhost='a.test'\nport=443";
        let tcp = "[[rules]]\nmode='pass'\nprotocol='tcp'\nhost='192.0.2.1'\nport=443";
        let p = stack(&[&format!("[dns]\n'a.test'=['192.0.2.1']\n{tls}"), tcp]);
        let s = p.lock().unwrap();
        let dst = "192.0.2.1:443".parse().unwrap();
        assert!(s.inspect(dst));
        assert!(
            s.choose(dst, Proto::Tcp, Some("a.test"))
                .unwrap()
                .requires_tls()
        );
        assert!(s.choose(dst, Proto::Tcp, Some("b.test")).is_none());
    }
    #[test]
    fn lowering_global_dns_limit_preserves_entries() {
        let config = "[dns]\n'a.test'=[]";
        let shared = Policy::new(Config::parse(config).unwrap());
        let mut s = shared.lock().unwrap();
        for ip in ["192.0.2.1", "192.0.2.2"] {
            s.pairs.insert(
                ("a.test".into(), ip.parse().unwrap()),
                VerifiedPair::expired(),
            );
        }
        let smaller = Config::parse(&format!("{config}\n[limits]\ndns=1")).unwrap();
        s.reload(smaller).unwrap();
        assert_eq!(s.cfg.limits.dns, 1);
        assert_eq!(s.pairs.len(), 2);
        assert_eq!(s.generation, 1);
    }
    #[test]
    fn static_entries_never_enter_the_global_cache() {
        let shared = Policy::new(Config::parse("[dns]\n'a.test'=['192.0.2.1']").unwrap());
        Policy::resolve(&shared, "a.test", TYPE::A).unwrap();
        Policy::expire(&shared);
        let mut s = shared.lock().unwrap();
        assert!(s.pairs.is_empty());
        s.reload(Config::parse("[dns]\n'a.test'=['192.0.2.4']").unwrap())
            .unwrap();
        assert!(!s.known(0, "a.test", "192.0.2.1".parse().unwrap()));
    }
    #[test]
    fn fetch_list_shares_hook_across_targets() {
        let c = Config::parse(
            "[[fetch]]
             mode='hook'
             hook_token='vpn'
             rules=[
                 'GET http://a.test/foo',
                 'GET http://a.test/bar',
                 'GITCLONE http://b.test/org/repo',
             ]",
        )
        .unwrap();
        assert_eq!(c.layers[0].targets.len(), 4);
        assert!(
            c.layers[0]
                .targets
                .iter()
                .all(|t| t.rule.mode.hook_token() == Some("vpn"))
        );
    }
    #[test]
    fn reject_invalid_fetch_lists() {
        for fields in [
            "",
            "rules=[]",
            "rule='GET http://a.test/foo'\nrules=['GET http://a.test/bar']",
            "rules=['GET http://a.test/foo', 'invalid']",
            "rules='GET http://a.test/foo'",
        ] {
            assert!(
                Config::parse(&format!("[[fetch]]\nmode='pass'\n{fields}")).is_err(),
                "{fields}"
            );
        }
    }
    #[test]
    fn require_unambiguous_mode() {
        for base in [
            "[[rules]]\nprotocol='tls'\nhost='a.test'\nport=443",
            "[[fetch]]\nrule='GET http://a.test/files/*'",
        ] {
            for invalid in [
                "",
                "token='test'",
                "transport='passthrough'",
                "mode='passthrough'",
                "mode='unknown'",
                "mode='hook'",
                "mode='hook'\nhook_token=''",
                "mode='pass'\nhook_token='test'",
                "mode='pass'\ntoken='test'",
                "mode='hook'\nhook_token='test'\nextra=true",
            ] {
                assert!(
                    Config::parse(&format!("{base}\n{invalid}")).is_err(),
                    "{invalid}"
                );
            }
            let claimed =
                Config::parse(&format!("{base}\nmode='hook'\nhook_token='test'")).unwrap();
            assert!(claimed.providers_enabled());
            let direct = Config::parse(&format!("{base}\nmode='pass'")).unwrap();
            assert!(!direct.providers_enabled());
        }
    }
    #[test]
    fn provider_selection_is_independent_of_tls_passthrough() {
        let base = "[[rules]]\nprotocol='tls'\nhost='a.test'\nport=443";
        let direct = format!("{base}\nmode='pass'");
        let claimed = format!("{base}\nmode='hook'\nhook_token='test'");
        for (rule, expected) in [(direct.as_str(), None), (claimed.as_str(), Some("test"))] {
            let config = Config::parse(&format!(
                "[dns]\n'a.test'=['192.0.2.1']\n[[rules]]\nmode='pass'\nprotocol='tcp'\nhost='*'\nport=443\n{rule}"
            )).unwrap();
            let policy = Policy::new(config);
            let selected = policy
                .lock()
                .unwrap()
                .choose("192.0.2.1:443".parse().unwrap(), Proto::Tcp, Some("a.test"))
                .unwrap();
            assert_eq!(selected.terminal().mode.hook_token(), expected);
            assert!(!selected.terminal().tls_mitm);
        }
        assert!(Config::parse(&format!("{direct}\n{claimed}")).is_err());
    }
    #[test]
    fn no_broader_retry() {
        let c=Config::parse("[dns]\n'a.test'=['127.0.0.1']\n'b.test'=['127.0.0.1']\n[[rules]]\nmode='pass'\nprotocol='tcp'\nhost='*'\nport=80\n[[rules]]\nmode='pass'\nprotocol='tls'\nhost='a.test'\nport=80\n[[fetch]]\nmode='pass'\nrule='GET http://a.test/files/*'").unwrap();
        let s = Policy::new(c);
        let p = s.lock().unwrap();
        let addr = "127.0.0.1:80".parse().unwrap();
        assert_eq!(
            p.choose(addr, Proto::Tcp, Some("a.test"))
                .unwrap()
                .protocol(),
            Proto::Fetch
        );
        assert!(p.choose(addr, Proto::Tcp, Some("b.test")).is_none());
        assert!(
            p.choose("10.0.0.1:80".parse().unwrap(), Proto::Tcp, None)
                .is_none()
        );
    }
}

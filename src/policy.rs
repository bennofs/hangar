//! Strict config compilation, trusted DNS pairs and versioned flow decisions.
//! Resolve outside the policy lock. Discard answers racing a policy change.
mod pattern;
mod resolver;
use anyhow::{Result, ensure};
pub use pattern::{Target, authority, canonical};
use resolver::{Answer, Answers, Servers, family, lookup};
use serde::Deserialize;
use simple_dns::{RCODE, TYPE};
use std::{
    collections::{HashMap, HashSet},
    net::*,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Deserialize, Clone, Debug, PartialEq)]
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
#[derive(Clone, Deserialize, PartialEq, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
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
#[derive(Clone, Deserialize, PartialEq, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Pcap {
    pub enabled: bool,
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
    pub ipv6: Option<String>,
    pub inbound: Vec<i32>,
    pub provider_port: Option<u16>,
    pub limits: Limits,
    pub log: Log,
    pub pcap: Pcap,
    pub dns: HashMap<String, Vec<IpAddr>>,
    pub rules: Vec<Rule>,
    pub fetch: Vec<Fetch>,
    pub ca_cert: Option<String>,
    pub ca_key: Option<String>,
    #[serde(skip)]
    pub issuer: Option<rcgen::Issuer<'static, rcgen::KeyPair>>,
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
impl Config {
    pub fn providers_enabled(&self) -> bool {
        self.rules.iter().any(|r| r.mode.hook_token().is_some())
    }
    pub fn provider_port(&self) -> u16 {
        self.provider_port.unwrap_or(7443)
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
    pub fn parse(text: &str) -> Result<Self> {
        let mut c: Self = toml::from_str(text)?;
        ensure!(
            c.v4() != c.gw()
                && c.v4().octets()[..3] == c.gw().octets()[..3]
                && [c.v4(), c.gw()].iter().all(|a| !a.is_multicast()
                    && !a.is_loopback()
                    && !matches!(a.octets()[3], 0 | 255)),
            "invalid IPv4 /24"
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
                    && !c.rules.iter().any(|r| r.tls_mitm)
                    && !c.targets.iter().any(|t| t.https),
                "CA certificate and key required"
            )
        }
        Ok(c)
    }
    fn permitted(&self, n: &str) -> bool {
        n != "*" && (self.dns.contains_key(n) || self.rules.iter().any(|r| r.host == n))
    }
}
pub type Shared = Arc<Mutex<Policy>>;
pub struct Policy {
    pub cfg: Arc<Config>,
    pub generation: u64,
    pairs: HashMap<(String, IpAddr), Instant>,
    servers: Servers,
    pub bodies: usize,
}
impl Policy {
    pub fn new(c: Config) -> Shared {
        Arc::new(Mutex::new(Self {
            cfg: Arc::new(c),
            generation: 0,
            pairs: HashMap::new(),
            servers: Arc::new(resolver::system_servers),
            bodies: 0,
        }))
    }
    pub fn reload(&mut self, c: Config) -> Result<()> {
        let old = &self.cfg;
        ensure!(
            old.ipv4 == c.ipv4
                && old.gateway == c.gateway
                && old.ipv6 == c.ipv6
                && old.inbound == c.inbound
                && old.provider_port == c.provider_port
                && old.log == c.log
                && old.pcap == c.pcap,
            "network devices, addresses, logging and capture require restart"
        );
        let keep = |(n, _): &(String, IpAddr)| {
            (c.permitted(n)
                || c.rules
                    .iter()
                    .any(|r| r.host == "*" && r.protocol >= Proto::Tcp))
                && c.dns.get(n) == old.dns.get(n)
        };
        ensure!(
            self.pairs.keys().filter(|k| keep(k)).count() <= c.limits.dns,
            "DNS limit below current use"
        );
        self.pairs.retain(|k, _| keep(k));
        self.cfg = Arc::new(c);
        self.generation += 1;
        Ok(())
    }
    pub fn resolve(shared: &Shared, n: &str, kind: TYPE) -> Answers {
        if n == "relai.internal" {
            let p = shared.lock().unwrap();
            let ip = match kind {
                TYPE::A => Some(IpAddr::V4(p.cfg.gw())),
                TYPE::AAAA => p.cfg.gateway6().map(IpAddr::V6),
                _ => None,
            };
            return Ok(ip.into_iter().map(|ip| Answer { ip, ttl: 60 }).collect());
        }
        Self::lookup_and_cache(shared, n, kind, None)
    }
    pub fn verify(shared: &Shared, n: &str, dst: SocketAddr) -> Result<()> {
        if shared.lock().unwrap().known(n, dst.ip()) {
            return Ok(());
        }
        let answers = Self::lookup_and_cache(shared, n, family(dst.ip()), Some(dst))
            .map_err(|code| anyhow::anyhow!("DNS verification failed ({code:?})"))?;
        ensure!(
            answers.iter().any(|a| a.ip == dst.ip()),
            "authority address mismatch"
        );
        Ok(())
    }
    fn lookup_and_cache(shared: &Shared, n: &str, kind: TYPE, dst: Option<SocketAddr>) -> Answers {
        let (c, servers) = {
            let p = shared.lock().unwrap();
            (p.cfg.clone(), p.servers.clone())
        };
        let permitted = match dst {
            None => c.permitted(n),
            Some(addr) => c.rules.iter().any(|r| {
                r.port == addr.port()
                    && r.protocol >= Proto::Tcp
                    && (r.host == n || r.host == "*" && public(addr.ip()))
            }),
        };
        if !permitted {
            return Err(RCODE::Refused);
        }
        Self::query_and_cache(shared, &c, &servers, n, kind)
    }
    pub fn refresh_rules(shared: &Shared) {
        let (c, servers) = {
            let p = shared.lock().unwrap();
            (p.cfg.clone(), p.servers.clone())
        };
        let mut seen = HashSet::new();
        for rule in &c.rules {
            let n = rule.host.as_str();
            // Static addresses are already trusted directly by known().
            if n == "*"
                || n == "relai.internal"
                || n.parse::<IpAddr>().is_ok()
                || c.dns.get(n).is_some_and(|ips| !ips.is_empty())
                || !seen.insert(n)
            {
                continue;
            }
            for kind in [TYPE::A, TYPE::AAAA] {
                if !Arc::ptr_eq(&shared.lock().unwrap().cfg, &c) {
                    return;
                }
                // Retry failures on the next pass without shortening existing grants.
                let _ = Self::query_and_cache(shared, &c, &servers, n, kind);
            }
        }
    }
    fn query_and_cache(
        shared: &Shared,
        c: &Arc<Config>,
        servers: &Servers,
        n: &str,
        kind: TYPE,
    ) -> Answers {
        let answers = lookup(c, servers, n, kind)?;
        let mut p = shared.lock().unwrap();
        if !Arc::ptr_eq(&p.cfg, c) {
            return Err(RCODE::ServerFailure);
        }
        let keys: HashSet<_> = answers.iter().map(|a| (n.to_owned(), a.ip)).collect();
        if p.pairs.len() + keys.iter().filter(|k| !p.pairs.contains_key(k)).count() > c.limits.dns {
            return Err(RCODE::ServerFailure);
        }
        // A newly verified specific rule may supersede an open wildcard flow.
        if keys.iter().any(|k| !p.known(&k.0, k.1)) && c.rules.iter().any(|r| r.host == n) {
            p.generation += 1;
        }
        let now = Instant::now();
        for answer in &answers {
            let until = deadline(now, answer);
            // DNS rotation and shorter follow-up TTLs cannot revoke an earlier grant.
            p.pairs
                .entry((n.to_owned(), answer.ip))
                .and_modify(|old| *old = (*old).max(until))
                .or_insert(until);
        }
        Ok(answers)
    }
    pub fn expire(shared: &Shared) {
        let now = Instant::now();
        let mut due = HashMap::new();
        let (cfg, servers) = {
            let p = shared.lock().unwrap();
            for ((n, ip), t) in &p.pairs {
                if *t <= now {
                    due.entry((n.clone(), family(*ip)))
                        .or_insert_with(Vec::new)
                        .push((*ip, *t))
                }
            }
            (p.cfg.clone(), p.servers.clone())
        };
        for ((n, kind), expired) in due {
            let answers = lookup(&cfg, &servers, &n, kind).unwrap_or_default();
            let now = Instant::now();
            let mut renewed = HashMap::new();
            for answer in answers {
                let until = deadline(now, &answer);
                renewed
                    .entry(answer.ip)
                    .and_modify(|t: &mut Instant| *t = (*t).max(until))
                    .or_insert(until);
            }
            let mut p = shared.lock().unwrap();
            if !Arc::ptr_eq(&p.cfg, &cfg) {
                return;
            }
            for (ip, t) in expired {
                let key = (n.clone(), ip);
                // A concurrent DNS request may already have renewed this pair.
                if p.pairs.get(&key) != Some(&t) {
                    continue;
                }
                if let Some(&until) = renewed.get(&ip) {
                    p.pairs.insert(key, until);
                } else {
                    p.pairs.remove(&key);
                    p.generation += 1;
                }
            }
        }
    }
    pub fn known(&self, n: &str, ip: IpAddr) -> bool {
        n.parse::<IpAddr>() == Ok(ip)
            || self.pairs.contains_key(&(n.into(), ip))
            || self.cfg.dns.get(n).is_some_and(|v| v.contains(&ip))
    }
    pub fn choose(&self, dst: SocketAddr, proto: Proto, authority: Option<&str>) -> Option<Rule> {
        if authority.is_some_and(|n| !self.known(n, dst.ip())) {
            return None;
        }
        let mut matches = self.cfg.rules.iter().filter(|r| {
            r.port == dst.port()
                && (r.protocol == proto || proto == Proto::Tcp && r.protocol >= Proto::Tcp)
        });
        let exact = matches
            .clone()
            .filter(|r| r.host != "*" && self.known(&r.host, dst.ip()))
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
            self.cfg
                .rules
                .iter()
                .any(|s| s.host == n && s.port == dst.port() && s.protocol >= Proto::Tcp)
        }) {
            return None;
        }
        public(dst.ip()).then(|| r.clone())
    }
}
fn deadline(now: Instant, answer: &Answer) -> Instant {
    now + Duration::from_secs(u64::from(answer.ttl.max(3600)))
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
    #[test]
    fn rotation_expiry_and_atomic_reload() {
        let text = "[dns]\n'a.test'=['192.0.2.1']\n'b.test'=['192.0.2.2']";
        let shared = Policy::new(Config::parse(text).unwrap());
        for n in ["a.test", "b.test"] {
            Policy::resolve(&shared, n, TYPE::A).unwrap();
        }
        let old = "192.0.2.3".parse().unwrap();
        {
            let mut s = shared.lock().unwrap();
            s.pairs.insert(("a.test".into(), old), Instant::now());
            for t in s.pairs.values_mut() {
                *t = Instant::now()
            }
            assert!(
                s.reload(Config::parse(&format!("{text}\n'c.test'=[]\n[limits]\ndns=1")).unwrap())
                    .is_err()
            );
            assert_eq!(s.pairs.len(), 3);
        }
        Policy::expire(&shared);
        let mut s = shared.lock().unwrap();
        assert_eq!(s.generation, 1);
        assert!(!s.known("a.test", old));
        assert_eq!(s.pairs.len(), 2);
        s.reload(Config::parse("[dns]\n'a.test'=['192.0.2.4']").unwrap())
            .unwrap();
        assert_eq!(s.generation, 2);
        assert!(!s.known("a.test", "192.0.2.1".parse().unwrap()));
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
        assert_eq!(c.targets.len(), 4);
        assert!(
            c.targets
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
            assert_eq!(selected.mode.hook_token(), expected);
            assert!(!selected.tls_mitm);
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
            p.choose(addr, Proto::Tcp, Some("a.test")).unwrap().protocol,
            Proto::Fetch
        );
        assert!(p.choose(addr, Proto::Tcp, Some("b.test")).is_none());
        assert!(
            p.choose("10.0.0.1:80".parse().unwrap(), Proto::Tcp, None)
                .is_none()
        );
    }
}

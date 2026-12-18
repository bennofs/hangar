//! Process supervision and bounded nonblocking Ethernet framing. In passt
//! mode a fresh child acknowledges initialization over a private pipe.
mod app;
mod audit;
mod engine;
#[cfg(target_os = "linux")]
mod pod;
mod policy;
mod provider;
mod stack;
mod tls;
#[cfg(target_os = "linux")]
mod vhost;
mod wire;
use anyhow::{Context, Result, ensure};
use engine::Engine;
use nix::{
    errno::Errno,
    fcntl::{FcntlArg, OFlag, fcntl},
    sys::socket::{self, SockType, UnixAddr},
    unistd,
};
use policy::{Policy, Sources};
use std::{
    env,
    io::{Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
#[cfg(test)]
use {policy::Config, std::fs};

fn random_u64() -> Result<u64> {
    let mut data = [0; 8];
    getrandom::getrandom(&mut data).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(u64::from_ne_bytes(data))
}

// Readiness and packet handling must never wait for upstream DNS.
fn start_refresh(policy: policy::Shared) -> Result<mpsc::SyncSender<()>> {
    let (refresh, reloads) = mpsc::sync_channel(1);
    thread::Builder::new().spawn(move || {
        loop {
            Policy::refresh_rules(&policy);
            if reloads.recv_timeout(Duration::from_secs(60))
                == Err(mpsc::RecvTimeoutError::Disconnected)
            {
                break;
            }
        }
    })?;
    Ok(refresh)
}

fn nonblock(fd: i32) -> Result<()> {
    let flags = fcntl(fd, FcntlArg::F_GETFL)?;
    fcntl(
        fd,
        FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK),
    )?;
    Ok(())
}
enum Ingress {
    Stream(Link),
    Raw(Link),
    #[cfg(target_os = "linux")]
    Pod(pod::Interface),
    #[cfg(target_os = "linux")]
    Vhost(Box<vhost::Backend>),
}
impl Ingress {
    fn pump(&mut self, e: &mut Engine, buf: &mut [u8]) -> Result<bool> {
        match self {
            Self::Stream(link) => link.pump(e, buf, true),
            Self::Raw(link) => link.pump(e, buf, false),
            #[cfg(target_os = "linux")]
            Self::Pod(interface) => interface.pump(e, buf),
            #[cfg(target_os = "linux")]
            Self::Vhost(v) => v.pump(e, buf),
        }
    }
}
#[derive(Default)]
struct Link {
    fd: i32,
    rx: Vec<u8>,
    tx: Vec<u8>,
    pos: usize,
}
impl Link {
    fn pump(&mut self, e: &mut Engine, buf: &mut [u8], stream: bool) -> Result<bool> {
        for _ in 0..e.cfg.limits.queue {
            match unistd::read(self.fd, buf) {
                Ok(0) => return Ok(false),
                Err(Errno::EAGAIN | Errno::EINTR) => break,
                Err(Errno::ECONNRESET) => return Ok(false),
                Err(x) => return Err(x.into()),
                Ok(n) => {
                    if stream {
                        self.rx.extend(&buf[..n]);
                        let mut off = 0;
                        while self.rx.len() - off >= 4 {
                            let len =
                                u32::from_be_bytes(self.rx[off..off + 4].try_into()?) as usize;
                            ensure!((14..=65589).contains(&len), "invalid Ethernet frame length");
                            if self.rx.len() - off < 4 + len {
                                break;
                            }
                            let _ = e.frame(&self.rx[off + 4..off + 4 + len]);
                            off += 4 + len;
                        }
                        self.rx.drain(..off);
                    } else {
                        let _ = e.frame(&buf[..n]);
                    }
                }
            }
        }
        e.tick(buf);
        for _ in 0..e.cfg.limits.queue {
            if self.tx.is_empty() {
                let Some(b) = e.out.pop_front() else { break };
                if stream {
                    self.tx.extend((b.len() as u32).to_be_bytes())
                }
                self.tx.extend(b)
            }
            match unistd::write(self.fd, &self.tx[self.pos..]) {
                Ok(0) | Err(Errno::EPIPE | Errno::ECONNRESET) => return Ok(false),
                Ok(n) => {
                    self.pos += n;
                    if self.pos == self.tx.len() {
                        self.tx.clear();
                        self.pos = 0
                    } else {
                        ensure!(stream, "short Ethernet write")
                    }
                }
                Err(Errno::EAGAIN | Errno::EINTR) => break,
                Err(x) => return Err(x.into()),
            }
        }
        Ok(true)
    }
}
// Managed workers inherit the host journal. A parser error can quote
// credentials from a policy. Keep full diagnostics for the check command.
fn failure(stage: &'static str, error: anyhow::Error) -> anyhow::Error {
    if env::var_os("PASIV_MANAGED_RELAI").is_none() {
        return error.context(stage);
    }
    if let Some(code) = error
        .downcast_ref::<std::io::Error>()
        .and_then(|e| e.raw_os_error())
    {
        return anyhow::Error::new(std::io::Error::from_raw_os_error(code)).context(stage);
    }
    let cause = error
        .downcast_ref::<&'static str>()
        .copied()
        .unwrap_or("operation failed");
    anyhow::anyhow!("{stage}: {cause}")
}

fn main() -> Result<()> {
    run().map_err(|e| failure("Relai", e))
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let value = |key: &str| args.windows(2).find(|a| a[0] == key).map(|p| p[1].as_str());
    let flag = |key: &str| args.iter().any(|a| a == key);
    if flag("--version") {
        println!("passt 2026_12_16 (relai {})", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    match args.first().map(String::as_str) {
        Some("check") => {
            let config = Sources::read(args.get(1).context("config path")?.as_ref())?.compile()?;
            if flag("--settings") {
                println!("{}", config.settings());
            }
            return Ok(());
        }
        Some("logs" | "pcap") => {
            return audit::export(
                args.get(1).context("log directory")?,
                args[0] == "pcap",
                value("--filter").unwrap_or(""),
                flag("--follow"),
            );
        }
        None | Some("--help" | "-h") => {
            println!(
                "relai check FILE [--settings]\nrelai run --config FILE (--fd STREAM | --ethernet-fd RAW | --vhost-user PATH) [--ready-fd FD]\nrelai pod eth1 FILE [eth2 FILE ...] [--ready-fd FD] (Linux)\nrelai logs DIR [--filter TEXT] [--follow]\nrelai pcap DIR [--follow]"
            );
            return Ok(());
        }
        _ => (),
    }
    let pod = args[0] == "pod";
    let passt = !pod && flag("--one-off") && flag("--ipv4-only");
    let path = value("--config")
        .map(PathBuf::from)
        .unwrap_or(env::current_exe()?.with_extension("toml"));
    if passt && !flag("--foreground") {
        let mut child = Command::new(env::current_exe()?)
            .args(&args)
            .arg("--foreground")
            .stdout(Stdio::piped())
            .spawn()?;
        let mut b = [0];
        child
            .stdout
            .take()
            .unwrap()
            .read_exact(&mut b)
            .context("daemon failed before readiness")?;
        ensure!(b == [1], "daemon not ready");
        return Ok(());
    }
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(sig, stop.clone())?;
    }

    let mut workers = Vec::new();
    if pod {
        let pairs = match &args[1..] {
            [pairs @ .., key, _] if key == "--ready-fd" => pairs,
            pairs => pairs,
        };
        ensure!(
            !pairs.is_empty() && pairs.len() % 2 == 0,
            "expected INTERFACE CONFIG pairs"
        );
        let mut names = std::collections::HashSet::new();
        for pair in pairs.chunks_exact(2) {
            let name = &pair[0];
            let index = name
                .strip_prefix("eth")
                .and_then(|i| i.parse::<u32>().ok())
                .context("expected ethN")?;
            ensure!(
                index > 0 && *name == format!("eth{index}") && names.insert(name),
                "expected distinct pod interfaces, eth0 is reserved for the uplink"
            );
        }
        for pair in pairs.chunks_exact(2) {
            workers.push(Worker::open(
                (&pair[1]).into(),
                Some(&pair[0]),
                false,
                &stop,
                &args,
            )?);
        }
    } else {
        workers.push(Worker::open(path, None, passt, &stop, &args)?);
    }
    if let Some(f) = value("--ready-fd") {
        ensure!(unistd::write(f.parse()?, b"1")? == 1, "readiness failed")
    }
    if passt {
        std::io::stdout().write_all(&[1])?;
        std::io::stdout().flush()?
    } else {
        eprintln!("ready")
    }
    let mut buf = vec![0; 65590];
    let mut last = Instant::now();
    let result = (|| -> Result<()> {
        while !stop.load(Ordering::Relaxed) {
            for worker in &mut workers {
                if !worker.ingress.pump(&mut worker.engine, &mut buf)? {
                    return Ok(());
                }
                if let Some(requests) = &worker.usage
                    && let Ok(reply) = requests.try_recv()
                {
                    let _ = reply.send(worker.engine.usage());
                }
            }
            if last.elapsed() >= Duration::from_millis(200) {
                last = Instant::now();
                for worker in &mut workers {
                    worker.reload()?;
                }
            }
            thread::sleep(Duration::from_millis(1))
        }
        Ok(())
    })();
    stop.store(true, Ordering::Relaxed);
    let mut shutdown = Ok(());
    for worker in &mut workers {
        shutdown = shutdown.and(worker.engine.shutdown());
    }
    result.and(shutdown)
}

fn compile(sources: &Sources, interface: Option<&str>) -> Result<policy::Config> {
    let mut c = sources.compile()?;
    if let Some(name) = interface {
        ensure!(
            c.inbound.is_empty(),
            "pod mode does not take inherited packet descriptors"
        );
        // Even when all peers use the same policy, rotation and retention
        // must never operate on another peer's files.
        for dir in [&mut c.log.directory, &mut c.pcap.directory] {
            *dir = format!("{dir}/{name}");
        }
    }
    Ok(c)
}

struct Worker<'a> {
    path: PathBuf,
    interface: Option<&'a str>,
    sources: Sources,
    engine: Engine,
    ingress: Ingress,
    usage: Option<mpsc::Receiver<mpsc::Sender<serde_json::Value>>>,
    refresh: mpsc::SyncSender<()>,
}

impl<'a> Worker<'a> {
    fn open(
        path: PathBuf,
        interface: Option<&'a str>,
        passt: bool,
        stop: &Arc<AtomicBool>,
        args: &[String],
    ) -> Result<Self> {
        let value = |key: &str| args.windows(2).find(|a| a[0] == key).map(|p| p[1].as_str());
        let flag = |key: &str| args.iter().any(|a| a == key);
        let sources = Sources::read(&path).context("reading configuration")?;
        let c = compile(&sources, interface).context("compiling policy")?;
        if passt {
            ensure!(
                c.prefix().is_none() && c.inbound.is_empty(),
                "passt is outbound IPv4 only"
            );
            for (key, expected) in [
                ("--address", c.v4().to_string()),
                ("--gateway", c.gw().to_string()),
                ("--netmask", c.prefix_len_v4().to_string()),
                ("--mac-addr", "02:02:02:02:02:03".into()),
                ("--tcp-ports", "none".into()),
                ("--udp-ports", "none".into()),
            ] {
                if let Some(v) = value(key) {
                    ensure!(v == expected, "unsupported {key} {v}")
                }
            }
        }
        for &p in &c.inbound {
            ensure!(
                socket::getsockopt(p, socket::sockopt::SockType)? == SockType::Datagram,
                "invalid packet fd"
            );
            socket::getpeername::<UnixAddr>(p)?;
        }
        let audit = audit::Journal::open(c.log.clone(), &c.pcap)?;
        let usage = c
            .audit_socket
            .as_ref()
            .map(|path| audit::live::listen(path, audit.clone(), c.pcap.directory.clone()))
            .transpose()?;
        let mut e = Engine::new(c, audit.clone(), passt);
        e.providers.listen(&e.cfg)?;
        let link = |key| -> Result<Link> {
            let fd = value(key).context("missing Ethernet fd")?.parse()?;
            ensure!(fd >= 0, "invalid ingress");
            ensure!(!e.cfg.inbound.contains(&fd), "invalid packet fd");
            nonblock(fd)?;
            Ok(Link {
                fd,
                ..Link::default()
            })
        };
        let ingress = if let Some(name) = interface {
            #[cfg(target_os = "linux")]
            {
                Ingress::Pod(pod::Interface::open(name).with_context(|| format!("opening {name}"))?)
            }
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("pod networking requires Linux: {name}");
        } else {
            match (flag("--fd"), flag("--ethernet-fd"), value("--vhost-user")) {
                (true, false, None) => {
                    let link = link("--fd")?;
                    ensure!(
                        socket::getsockopt(link.fd, socket::sockopt::SockType)? == SockType::Stream,
                        "expected stream"
                    );
                    socket::getpeername::<UnixAddr>(link.fd)?;
                    Ingress::Stream(link)
                }
                (false, true, None) => Ingress::Raw(link("--ethernet-fd")?),
                #[cfg(target_os = "linux")]
                (false, false, Some(path)) => {
                    Ingress::Vhost(Box::new(vhost::Backend::open(path.as_ref())?))
                }
                _ => anyhow::bail!("select exactly one Ethernet ingress"),
            }
        };
        let s = stop.clone();
        let policy = e.policy.clone();
        thread::Builder::new().spawn(move || {
            while !s.load(Ordering::Relaxed) {
                Policy::expire(&policy);
                thread::sleep(Duration::from_millis(250))
            }
        })?;
        let refresh = start_refresh(e.policy.clone())?;
        Ok(Self {
            path,
            interface,
            sources,
            engine: e,
            ingress,
            usage,
            refresh,
        })
    }
    fn reload(&mut self) -> Result<()> {
        match Sources::read(&self.path) {
            Ok(new) if new != self.sources => {
                self.sources = new;
                match compile(&self.sources, self.interface).and_then(|c| self.engine.reload(c)) {
                    Ok(()) => {
                        // A pending refresh will pick up the latest config.
                        let _ = self.refresh.try_send(());
                    }
                    Err(err) => eprintln!("{:#}", failure("reload rejected", err)),
                }
            }
            Err(err) => eprintln!("{:#}", failure("reload failed", err)),
            _ => (),
        }
        self.engine.audit.lock().unwrap().tick()
    }
}
#[cfg(test)]
mod tests;

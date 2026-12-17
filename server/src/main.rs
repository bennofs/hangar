use anyhow::{Context, Result, bail, ensure};
use pasiv_guest::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File},
    io::{BufReader, Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
pub fn run(c: &mut Command) -> Result<String> {
    let program = c.get_program().to_string_lossy().into_owned();
    let o = c.output().with_context(|| format!("running {program}"))?;
    check_output(&program, &o)?;
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}
// Never include argv, environment or stdout. They can contain credentials.
pub fn check_output(program: &str, output: &std::process::Output) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = stderr.trim();
    let mut error = anyhow::Error::msg(output.status);
    if !detail.is_empty() {
        error = error.context(format!("{program} failed: {detail}"));
    } else {
        error = error.context(format!("{program} failed"));
    }
    Err(error)
}

pub fn random(n: usize) -> Result<String> {
    let mut b = vec![0; n];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(hex::encode(b))
}
use rusqlite::{Connection, params};
use std::collections::{BTreeSet, VecDeque};
use std::os::unix::{fs::PermissionsExt, net::UnixListener};

macro_rules! checkpoint {
    ($name:literal) => {
        #[cfg(feature = "fault-injection")]
        if fs::read_to_string(root().join("fault")).is_ok_and(|s| s.trim() == $name) {
            fs::remove_file(root().join("fault"))?;
            bail!("injected {}", $name);
        }
    };
}
mod catalog;
mod metrics;
mod network;
mod runtime;
mod supervisor;
mod tunnel;
use catalog::*;
fn diagnostic(e: &anyhow::Error) -> String {
    format!("{e:#}")
}
fn start_unit(c: &mut Command, _unit: &str, role: &'static str) -> Result<()> {
    checkpoint!("unit.start");
    run(c).context(role)?;
    checkpoint!("unit.started");
    Ok(())
}
fn root() -> PathBuf {
    PathBuf::from("/var/lib/pasiv")
}
#[derive(Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Backend {
    #[default]
    Firecracker,
    CloudHypervisor,
}
impl Backend {
    fn exe(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::CloudHypervisor => "cloud-hypervisor",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum BootMode {
    #[default]
    Initrd,
    Container,
    Systemd,
    Uefi,
    Windows,
}
impl BootMode {
    fn firmware(self) -> bool {
        matches!(self, Self::Uefi | Self::Windows)
    }
}
enum Start {
    Cold,
    Restore(PathBuf),
}
type Link = [(usize, u8); 2];

#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct Machine {
    backend: Backend,
    mode: BootMode,
    args: Vec<String>,
    tty: bool,
    stop_on_exit: bool,
    copy_ram: bool,
    uplink: bool,
    #[serde(default = "five")]
    interfaces: u8,
    #[serde(skip)]
    cpus: u16,
    #[serde(skip)]
    memory: u64,
}
fn five() -> u8 {
    5
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Runtime {
    uid: u32,
    running: bool,
    exit: Option<(i32, u64)>,
    #[serde(skip)]
    watch: Option<Arc<runtime::Watch>>,
    #[serde(skip)]
    report: Arc<Mutex<Option<i32>>>,
    #[serde(skip)]
    log: Arc<Mutex<VecDeque<u8>>>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Vm {
    network_group: u32,
    pod: String,
    id: String,
    lease: Option<network::Lease>,
    generation: u64,
    machine: Machine,
    live: Runtime,
    saved: bool,
    index: usize,
}
impl Vm {
    fn dir(&self) -> PathBuf {
        root().join(&self.id)
    }
    fn unit(&self) -> String {
        format!("pasiv-{}.service", self.id)
    }
    fn iface(&self) -> String {
        format!("pz{}", &self.id[..12])
    }
    fn mac(&self, i: u8) -> String {
        format!(
            "02:50:00:{:02x}:{:02x}:{i:02x}",
            self.index >> 8,
            self.index & 255
        )
    }
    fn spec(&self) -> Value {
        json!({"pod":self.pod,"vm":self.index,"id":self.id,"generation":self.generation,"config":self.machine,
        "status":{"running":self.live.running,"exit":self.live.exit,"saved":self.saved,"network":self.lease.map(network::Lease::addresses)}})
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Pod {
    namespace: String,
    id: String,
    generation: u64,
    frozen: bool,
    links: Vec<Link>,
    state: String,
    vms: Vec<Vm>,
}
impl Pod {
    fn spec(&self) -> Value {
        json!({"pod":self.id,"generation":self.generation,"frozen":self.frozen,"links":self.links,
        "status":{"state":self.state},"vms":self.vms.iter().map(Vm::spec).collect::<Vec<_>>()})
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            !self.vms.is_empty() && self.vms.len() <= 65536,
            "main VM required"
        );
        ensure!(
            self.vms.iter().filter(|v| v.machine.uplink).count() <= 1,
            "multiple uplinks"
        );
        for v in &self.vms {
            let m = &v.machine;
            ensure!(
                !m.mode.firmware() || m.backend == Backend::CloudHypervisor,
                "firmware requires cloud-hypervisor"
            );
            ensure!(
                m.mode != BootMode::Windows || cfg!(target_arch = "x86_64"),
                "Windows requires x86-64"
            );
            ensure!(m.interfaces > 0 || !m.uplink, "no uplink interface");
        }
        let mut used = BTreeSet::new();
        for link in &self.links {
            ensure!(link[0].0 != link[1].0, "loopback link");
            for &(n, i) in link {
                let v = self.vms.get(n).context("unknown VM")?;
                ensure!(
                    i < v.machine.interfaces
                        && !(i == 0 && v.machine.uplink)
                        && used.insert((n, i)),
                    "unavailable interface"
                );
            }
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
enum Owner {
    #[default]
    Global,
    #[serde(untagged)]
    Resource {
        pod: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        vm: Option<u16>,
    },
}

// Preserve the distinction between an omitted payload and explicit null.
fn payload<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Request {
    namespace: String,
    version: u8,
    fresh: Option<bool>,
    timeout: Option<std::num::NonZeroU16>,
    op: String,
    metadata: Option<String>,
    name: Option<String>,
    owner: Option<Owner>,
    extension: Option<String>,
    #[serde(
        default,
        deserialize_with = "payload",
        skip_serializing_if = "Option::is_none"
    )]
    data: Option<Value>,
    pod: Option<String>,
    vm: Option<usize>,
    generation: Option<u64>,
    vms: Option<Vec<Machine>>,
    config: Option<Machine>,
    links: Option<Vec<Link>>,
    frozen: Option<bool>,
    args: Option<Vec<String>>,
    tty: Option<bool>,
}
impl Request {
    fn check(&self, g: u64) -> Result<()> {
        ensure!(self.generation == Some(g), "expected generation {g}");
        Ok(())
    }
}
fn read<T: serde::de::DeserializeOwned>(mut s: &UnixStream, limit: usize) -> Result<T> {
    let mut b = [0; 4];
    s.read_exact(&mut b)?;
    let len = u32::from_be_bytes(b) as usize;
    ensure!(len <= limit, "frame too large");
    let mut data = vec![0; len];
    s.read_exact(&mut data)?;
    Ok(serde_cbor::from_slice(&data)?)
}
fn write(mut s: &UnixStream, v: &impl Serialize) -> Result<()> {
    let b = serde_cbor::to_vec(v)?;
    s.write_all(&u32::try_from(b.len())?.to_be_bytes())?;
    s.write_all(&b)?;
    Ok(())
}
fn reply(s: &UnixStream, r: Result<Value>) -> Result<()> {
    write(s, &r.unwrap_or_else(|e| json!({"error":format!("{e:#}")})))
}
fn bind(path: &Path) -> Result<UnixListener> {
    let _ = fs::remove_file(path);
    let l = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(l)
}
fn connect(p: &Pod) -> Result<UnixStream> {
    let id = p.id.as_str();
    ensure!(
        id.len() == 24 && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid pod"
    );
    let path = root().join(format!("{id}.sock"));
    if let Ok(s) = UnixStream::connect(&path) {
        return Ok(s);
    }
    let unit = format!("pasiv-pod-{id}");
    let result = run(Command::new("systemd-run").args([
        "--collect",
        "--service-type=exec",
        "--property=Restart=on-failure",
        "--unit",
        &unit,
        &env::var("PASIV_BIN")?,
        "supervise",
        id,
    ]));
    for _ in 0..200 {
        if let Ok(s) = UnixStream::connect(&path) {
            return Ok(s);
        }
        thread::sleep(Duration::from_millis(25));
    }
    result?;
    bail!("supervisor unavailable")
}
fn dispatch(s: &UnixStream) -> Result<Value> {
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let r: Request = read(s, 4 << 20)?;
    ensure!(r.version == 1, "unsupported version");
    ensure!(
        !r.namespace.trim().is_empty() && r.namespace.len() <= 255,
        "invalid namespace"
    );
    let mut c = db()?;
    let metadata = r.metadata.is_some()
        || r.extension.is_some()
        || r.data.is_some()
        || r.name.is_some()
        || r.owner.is_some()
        || r.op == "create_metadata";
    if metadata {
        ensure!(
            r.pod.is_none() && r.vm.is_none(),
            "ambiguous metadata target"
        );
        if !matches!(r.op.as_str(), "get" | "watch") {
            return mutate_metadata(&mut c, &r);
        }
        ensure!(
            r.owner.is_none() && r.data.is_none(),
            "unexpected owner or data"
        );
    }
    match r.op.as_str() {
        "get" | "watch" => observe(&mut c, s, &r),
        "create" => create(&mut c, &r, None),
        "metrics" if r.pod.is_none() => metrics::namespace(&list(&c, &r.namespace)?),
        _ => {
            let id = r.pod.as_deref().context("missing pod")?;
            let p = load(&c, &r.namespace, id)?;
            if matches!(r.op.as_str(), "exec" | "attach") {
                let v = p
                    .vms
                    .get(r.vm.context("missing vm")?)
                    .context("unknown VM")?;
                ensure!(
                    p.state == "running" && !v.machine.mode.firmware(),
                    "agent unavailable"
                );
                runtime::verify(v)?;
                let msg = if r.op == "attach" {
                    Guest::Attach
                } else {
                    Guest::Run(Job {
                        args: r.args.context("missing args")?,
                        tty: r.tty.unwrap_or(false),
                    })
                };
                let attach = matches!(msg, Guest::Attach);
                let guest = runtime::stream(v, &msg)?;
                guest.set_read_timeout(None)?;
                s.set_read_timeout(None)?;
                let input = s.try_clone()?;
                let writer = guest.try_clone()?;
                thread::spawn(move || {
                    while let Ok(f) = read::<Frame>(&input, 4 << 20) {
                        let result = match f {
                            Frame::Data(bytes) if attach => send(&writer, &Frame::Data(bytes)),
                            Frame::Data(bytes) => send(&writer, &Frame::Input(bytes.len() as u32))
                                .and_then(|_| Ok((&writer).write_all(&bytes)?)),
                            Frame::Size(..) | Frame::Interrupt | Frame::Detach | Frame::Eof => {
                                send(&writer, &f)
                            }
                            _ => break,
                        };
                        if result.is_err() {
                            break;
                        }
                    }
                    let _ = writer.shutdown(std::net::Shutdown::Write);
                });
                let mut reader = BufReader::new(guest);
                loop {
                    let f: Frame = recv(&mut reader)?;
                    if matches!(f, Frame::Exit(_) | Frame::ShellExit(_) | Frame::Detached) {
                        return Ok(serde_json::to_value(f)?);
                    }
                    write(s, &f)?;
                }
            }
            let supervisor = connect(&p)?;
            write(&supervisor, &r)?;
            read(&supervisor, 64 << 20)
        }
    }
}
fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let first = args.next();
    match first.as_deref() {
        Some("router") => {
            return network::advertisements::serve(serde_json::from_str(
                &args.next().context("lease")?,
            )?);
        }
        Some("supervise") => return supervisor::serve(&args.next().context("pod")?),
        Some("reload") => return network::reload_firewall(),
        Some("--help") => {
            println!("pasivd [--ipv4-subnet CIDR] [--ipv6-subnet CIDR]");
            return Ok(());
        }
        _ => (),
    }
    let pool = network::Pool::parse(first.into_iter().chain(args))?;
    fs::create_dir_all(root())?;
    fs::set_permissions(root(), fs::Permissions::from_mode(0o700))?;
    let lock = File::create(root().join("lock"))?;
    lock.try_lock()?;
    init(pool)?;
    network::reload_firewall()?;
    for p in all_pods(&db()?)? {
        if !matches!(p.state.as_str(), "stopped" | "suspended") {
            connect(&p)?;
        }
    }
    for stream in bind(Path::new("/run/pasiv.sock"))?.incoming() {
        let s = stream?;
        thread::spawn(move || {
            let result = dispatch(&s);
            let _ = reply(&s, result);
            let _ = s.shutdown(std::net::Shutdown::Both);
        });
    }
    Ok(())
}

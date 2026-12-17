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
type Link = [(String, u8); 2];

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PodSpec {
    frozen: bool,
    links: Vec<Link>,
}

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
    #[serde(skip)]
    serial_writer: Option<Arc<File>>,
    #[serde(skip)]
    poweroff: Option<Arc<UnixStream>>,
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
    fn resource(&self) -> Value {
        json!({"pod":self.pod,"vm":self.id,"generation":self.generation,"spec":self.machine,
        "status":{"running":self.live.running,"exit":self.live.exit,"saved":self.saved,"network":self.lease.map(network::Lease::addresses)}})
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Pod {
    namespace: String,
    id: String,
    generation: u64,
    spec: PodSpec,
    state: String,
    #[serde(default)]
    graceful: bool,
    vms: Vec<Vm>,
}
impl Pod {
    fn vm(&self, id: &str) -> Result<&Vm> {
        self.vms.iter().find(|v| v.id == id).context("unknown VM")
    }
    fn resource(&self) -> Value {
        json!({"pod":self.id,"generation":self.generation,"spec":self.spec,
        "status":{"state":self.state},"vms":self.vms.iter().map(Vm::resource).collect::<Vec<_>>()})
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
        let vms: BTreeMap<_, _> = self.vms.iter().map(|v| (&v.id, v)).collect();
        let mut used = BTreeSet::new();
        for link in &self.spec.links {
            ensure!(link[0].0 != link[1].0, "loopback link");
            for (id, i) in link {
                let i = *i;
                let v = vms.get(id).context("unknown VM")?;
                ensure!(
                    i < v.machine.interfaces
                        && !(i == 0 && v.machine.uplink)
                        && used.insert((id, i)),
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
    Pod(String),
    Vm(String),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataSpec {
    owner: Owner,
    data: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Spec {
    Pod(PodSpec),
    Metadata(MetadataSpec),
    Vm(Machine),
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Request {
    namespace: String,
    version: u8,
    op: String,
    #[serde(default)]
    fresh: bool,
    #[serde(default)]
    watch: bool,
    metadata: Option<String>,
    name: Option<String>,
    extension: Option<String>,
    spec: Option<Spec>,
    pod: Option<String>,
    vm: Option<String>,
    generation: Option<u64>,
    args: Option<Vec<String>>,
    tty: Option<bool>,
}
impl Request {
    fn machine(&self) -> Result<Machine> {
        let Some(Spec::Vm(machine)) = &self.spec else {
            bail!("expected VM spec")
        };
        Ok(machine.clone())
    }
    fn check(&self, g: u64) -> Result<()> {
        ensure!(self.generation == Some(g), "expected generation {g}");
        Ok(())
    }
}
fn reply(s: &UnixStream, r: Result<Value>) -> Result<()> {
    send(s, &r.unwrap_or_else(|e| json!({"error":format!("{e:#}")})))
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
    let mut input = BufReader::new(s.try_clone()?);
    let r: Request = recv(&mut input)?;
    ensure!(!r.fresh || r.op == "copy", "fresh requires copy");
    ensure!(!r.watch || r.op == "get", "watch requires get");
    ensure!(r.version == 1, "unsupported version");
    ensure!(
        !r.namespace.trim().is_empty() && r.namespace.len() <= 255,
        "invalid namespace"
    );
    ensure!(
        r.spec.is_none() || matches!(r.op.as_str(), "create" | "create_metadata" | "update"),
        "unexpected spec"
    );
    ensure!(r.vm.is_none() || r.pod.is_none(), "specify a pod or a VM");
    if r.op == "create" {
        ensure!(
            r.vm.is_none() && r.generation.is_none(),
            "unexpected VM ID or generation"
        );
    }
    let mut c = db()?;
    let metadata = r.metadata.is_some()
        || r.extension.is_some()
        || r.name.is_some()
        || r.op == "create_metadata";
    if metadata {
        ensure!(
            r.pod.is_none() && r.vm.is_none(),
            "ambiguous metadata target"
        );
        if r.op != "get" {
            return mutate_metadata(&mut c, &r);
        }
    }
    match r.op.as_str() {
        "get" => observe(&mut c, s, &r),
        "create" if r.pod.is_none() => create_pod(&mut c, &r, None),
        "metrics" if r.pod.is_none() && r.vm.is_none() => {
            metrics::namespace(&list(&c, &r.namespace)?)
        }
        _ => {
            let p = target_pod(&c, &r)?;
            if matches!(r.op.as_str(), "exec" | "attach") {
                let v = p.vm(r.vm.as_deref().context("missing VM")?)?;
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
                let guest = runtime::stream(v, &msg)?;
                guest.set_read_timeout(None)?;
                s.set_read_timeout(None)?;
                let writer = guest.try_clone()?;
                thread::spawn(move || {
                    while let Ok(
                        f @ (Frame::Data(_)
                        | Frame::Size(..)
                        | Frame::Interrupt
                        | Frame::Detach
                        | Frame::Eof),
                    ) = recv(&mut input)
                    {
                        if send(&writer, &f).is_err() {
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
                    send(s, &f)?;
                }
            }
            let supervisor = connect(&p)?;
            send(&supervisor, &r)?;
            recv_limited(&mut BufReader::new(supervisor), 64 << 20)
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

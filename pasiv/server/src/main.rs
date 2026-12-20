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

#[cfg(any(test, feature = "fault-injection"))]
fn fault_point(name: &str) -> Result<()> {
    if cfg!(test) && env::var_os("PASIV_TEST_ROOT").is_none() {
        return Ok(());
    }
    inject_fault(&root().join("fault"), name)
}
macro_rules! fault_point {
    ($name:literal) => {
        #[cfg(any(test, feature = "fault-injection"))]
        fault_point($name)?;
    };
    ($name:literal, $on_error:expr) => {
        #[cfg(any(test, feature = "fault-injection"))]
        if fault_point($name).is_err() {
            $on_error
        }
    };
}
mod catalog;
mod export;
mod metrics;
mod network;
mod poll;
mod runtime;
mod supervisor;
use catalog::*;
fn diagnostic(e: &anyhow::Error) -> String {
    format!("{e:#}")
}
fn start_unit(c: &mut Command, role: &'static str) -> Result<()> {
    fault_point!("unit.start");
    run(c).context(role)?;
    fault_point!("unit.started");
    Ok(())
}
fn root() -> PathBuf {
    #[cfg(any(test, feature = "fault-injection"))]
    if let Some(path) = env::var_os("PASIV_TEST_ROOT") {
        return path.into();
    }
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
    Initrd,
    Exec,
    #[default]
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
fn persistent_mode<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BootMode, D::Error> {
    match BootMode::deserialize(d)? {
        BootMode::Initrd | BootMode::Exec => {
            Err(serde::de::Error::custom("temporary boot requires start"))
        }
        mode => Ok(mode),
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Checkpoint {
    None,
    Disk,
    #[default]
    Full,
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
    nested: bool,
    memory_mib: u64,
    balloon_mib: u32,
    #[serde(deserialize_with = "persistent_mode")]
    mode: BootMode,
    checkpoint: Checkpoint,
    guest_checkpoint: bool,
    tty: bool,
    uplink: bool,
    #[serde(default = "default_interfaces")]
    interfaces: u8,
}
fn default_interfaces() -> u8 {
    10
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Runtime {
    active: Option<BootMode>,
    // Only full snapshots resume the saved boot environment.
    saved_mode: Option<BootMode>,
    #[serde(skip)]
    cpus: u16,
    #[serde(skip)]
    memory: u64,
    #[serde(default)]
    plugged_mib: Option<u64>,
    #[serde(skip)]
    memory_poll: Option<Instant>,
    #[serde(default)]
    balloon_mib: Option<u32>,
    #[serde(skip)]
    balloon_poll: Option<Instant>,
    #[serde(skip)]
    balloon_applied: Option<Instant>,
    #[serde(default)]
    oom: bool,
    #[serde(skip)]
    booted: Option<Instant>,
    #[serde(skip)]
    retry: Option<Instant>,
    #[serde(skip)]
    failures: u32,
    // A replacement publishes a new storage directory without changing the VM ID.
    #[serde(default)]
    storage: Option<String>,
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
// Publish a complete, multi-VM checkpoint with a single catalog transaction.
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Slot {
    A,
    B,
}
impl Slot {
    fn dir(self, vm: &Vm) -> PathBuf {
        vm.dir().join(self.name())
    }
    fn name(self) -> &'static str {
        match self {
            Self::A => "checkpoint-a",
            Self::B => "checkpoint-b",
        }
    }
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
    checkpoint: Option<Slot>,
    index: usize,
}
impl Vm {
    fn mode(&self) -> BootMode {
        self.live.active.unwrap_or(self.machine.mode)
    }
    fn saved(&self) -> Checkpoint {
        match (self.checkpoint, self.live.saved_mode) {
            (None, _) => Checkpoint::None,
            (_, None) => Checkpoint::Disk,
            _ => Checkpoint::Full,
        }
    }
    fn next_slot(&self) -> Slot {
        if self.checkpoint == Some(Slot::A) {
            Slot::B
        } else {
            Slot::A
        }
    }
    fn storage(&self) -> &str {
        self.live.storage.as_deref().unwrap_or(&self.id)
    }
    fn dir(&self) -> PathBuf {
        root().join(self.storage())
    }
    fn unit(&self) -> String {
        format!("pasiv-{}.service", self.id)
    }
    fn iface(&self) -> String {
        format!("pz{}", &self.id[..12])
    }
    fn mac(&self, i: u8) -> String {
        let hash = blake3::hash(format!("{}:{i}", self.id).as_bytes());
        let b = hash.as_bytes();
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            (b[0] & 0xfc) | 2,
            b[1],
            b[2],
            b[3],
            b[4],
            b[5]
        )
    }
    fn resource(&self) -> Value {
        json!({
            "pod":self.pod, "vm":self.id, "generation":self.generation,
            "spec":VmSpec {pod:Some(self.pod.clone()),machine:self.machine.clone()},
            "status":{
                "running":self.live.running,"exit":self.live.exit,
                "memory_mib":self.live.plugged_mib.filter(|_|self.live.running),
                "balloon_mib":self.live.balloon_mib.filter(|_|self.live.running),
                "oom":(self.live.running && !self.mode().firmware()).then_some(self.live.oom),
                "checkpoint":self.saved(),"checkpoint_slot":self.checkpoint,
                "checkpoint_boot":self.live.saved_mode,
                "boot":self.live.active.filter(|_|self.live.running),
                "network":self.lease.map(network::Lease::addresses)
            }
        })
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
        "status":{"state":self.state,"checkpoint":self.vms.iter().any(|v| v.checkpoint.is_some())},"vms":self.vms.iter().map(Vm::resource).collect::<Vec<_>>()})
    }
    fn validate(&self) -> Result<()> {
        ensure!(!self.vms.is_empty(), "main VM required");
        ensure!(self.vms.len() <= 65536, "too many VMs");
        ensure!(
            self.vms.iter().filter(|v| v.machine.uplink).count() <= 1,
            "multiple uplinks"
        );
        for v in &self.vms {
            let m = &v.machine;
            ensure!(
                !m.guest_checkpoint || m.checkpoint == Checkpoint::Full,
                "guest_checkpoint requires full checkpoints"
            );
            if m.memory_mib != 0 || m.balloon_mib != 0 {
                runtime::memory::validate(m, supervisor::host_capacity()?.1)?;
            }
            ensure!(
                !m.mode.firmware() || m.backend == Backend::CloudHypervisor,
                "firmware requires cloud-hypervisor"
            );
            ensure!(
                m.mode != BootMode::Windows || cfg!(target_arch = "x86_64"),
                "Windows requires x86-64"
            );
            ensure!(
                !m.nested || cfg!(target_arch = "x86_64"),
                "nested virtualization requires x86-64"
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
                    i > 0 && i < v.machine.interfaces && used.insert((id, i)),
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
struct VmSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pod: Option<String>,
    #[serde(flatten)]
    machine: Machine,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataSpec {
    extension: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    owner: Owner,
    data: Value,
}

mod api;
use api::*;

enum Resource<'a> {
    Pod(&'a str),
    Vm(&'a str),
}

impl SupervisorOp {
    fn target(&self) -> Resource<'_> {
        use SupervisorOp::*;
        match self {
            Start { pod, .. }
            | Restore { pod }
            | Stop { pod }
            | Hash { pod }
            | Replace { pod, .. }
            | Copy { pod, .. }
            | Checkpoint { pod }
            | Discard { pod }
            | Kill(KillTarget::Pod { pod }) => Resource::Pod(pod),
            Sync { vm }
            | Export { vm }
            | Metrics { vm }
            | Serial { vm }
            | Kill(KillTarget::Vm { vm }) => Resource::Vm(vm),
        }
    }
}

#[derive(Serialize, Deserialize)]
enum SpecUpdate {
    Pod {
        generation: u64,
        spec: PodSpec,
    },
    Vm {
        vm: String,
        generation: u64,
        spec: Machine,
    },
}

// Only the private pod socket accepts prepared definition changes.
#[derive(Serialize, Deserialize)]
enum PodCommand {
    Control(SupervisorOp),
    Move {
        source: String,
        vm: String,
        generation: u64,
        spec: Machine,
    },
    DeleteVm(String),
    Update(SpecUpdate),
    Remove,
}

#[derive(Serialize, Deserialize)]
struct PodRequest {
    namespace: String,
    pod: String,
    command: PodCommand,
}

fn open_command(p: &Pod, command: PodCommand) -> Result<UnixStream> {
    let supervisor = connect(p)?;
    send(
        &supervisor,
        &PodRequest {
            namespace: p.namespace.clone(),
            pod: p.id.clone(),
            command,
        },
    )?;
    Ok(supervisor)
}

fn submit(p: &Pod, command: PodCommand) -> Result<Value> {
    recv_limited(&mut BufReader::new(open_command(p, command)?), 64 << 20)
}

impl Pod {
    // The broker checks the catalog snapshot. Repeat against serialized live
    // state because membership and other resources can change independently.
    fn apply_update(&self, update: &SpecUpdate) -> Result<(Pod, Option<usize>)> {
        let mut next = self.clone();
        let index = match update {
            SpecUpdate::Vm {
                vm,
                generation,
                spec,
            } => {
                let i = self.vm(vm)?.index;
                check_generation(*generation, self.vms[i].generation)?;
                next.vms[i].machine = spec.clone();
                next.vms[i].generation += 1;
                Some(i)
            }
            SpecUpdate::Pod {
                generation, spec, ..
            } => {
                check_generation(*generation, self.generation)?;
                next.spec = spec.clone();
                next.generation += 1;
                None
            }
        };
        next.validate()?;
        Ok((next, index))
    }
}

fn create(c: &mut Connection, ns: &str, kind: Kind, spec: serde_cbor::Value) -> Result<Value> {
    use serde_cbor::value::from_value;
    match kind {
        Kind::Namespace => bail!("cannot create namespace"),
        Kind::Pod => bail!("create a VM without a pod"),
        Kind::Metadata => mutate_metadata(c, ns, MetadataOp::Create(from_value(spec)?)),
        Kind::Vm => create_pod(c, ns, NewPod::Blank(from_value(spec)?)),
    }
}

fn update(
    c: &mut Connection,
    ns: &str,
    kind: Kind,
    id: String,
    generation: u64,
    spec: serde_cbor::Value,
) -> Result<Value> {
    use serde_cbor::value::from_value;
    kind.validate_id(&id)?;
    let (p, change) = match kind {
        Kind::Namespace => bail!("cannot update namespace"),
        Kind::Metadata => {
            return mutate_metadata(
                c,
                ns,
                MetadataOp::Update {
                    id,
                    generation,
                    spec: from_value(spec)?,
                },
            );
        }
        Kind::Vm => {
            let VmSpec { pod, machine: spec } = from_value(spec)?;
            let vm = id;
            let p = target_pod(c, ns, Resource::Vm(&vm))?;
            if let Some(id) = pod.filter(|id| *id != p.id) {
                return submit(
                    &load(c, ns, &id)?,
                    PodCommand::Move {
                        source: p.id,
                        vm,
                        generation,
                        spec,
                    },
                );
            }
            (
                p,
                SpecUpdate::Vm {
                    vm,
                    generation,
                    spec,
                },
            )
        }
        Kind::Pod => {
            let spec = from_value(spec)?;
            (load(c, ns, &id)?, SpecUpdate::Pod { generation, spec })
        }
    };
    p.apply_update(&change)?;
    submit(&p, PodCommand::Update(change))
}

fn check_generation(generation: u64, current: u64) -> Result<()> {
    ensure!(generation == current, "expected generation {current}");
    Ok(())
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
    let bin = env::var("PASIV_BIN")?;
    let pool_args = startup_pool()?.args();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(s) = UnixStream::connect(&path) {
            return Ok(s);
        }
        let mut command = Command::new("systemd-run");
        #[cfg(feature = "fault-injection")]
        if env::var_os("PASIV_TEST_ROOT").is_some() {
            command.arg("--setenv=PASIV_TEST_ROOT");
        }
        let result = run(command
            .args([
                "--collect",
                "--service-type=exec",
                "--property=Restart=on-failure",
                "--unit",
                &unit,
                &bin,
                "supervise",
                id,
            ])
            .args(&pool_args));
        match result {
            Ok(_) => {
                for _ in 0..200 {
                    if let Ok(s) = UnixStream::connect(&path) {
                        return Ok(s);
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                bail!("supervisor unavailable");
            }
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(e);
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}
fn validate_namespace(ns: &str) -> Result<()> {
    ensure!(
        !ns.trim().is_empty() && ns.len() <= 255,
        "invalid namespace"
    );
    Ok(())
}

fn validate_request(r: &Request) -> Result<()> {
    ensure!(r.version == 1, "unsupported version");
    if !matches!(r.op, Operation::Broker(BrokerOp::ListNamespaces { .. })) {
        validate_namespace(&r.namespace)?;
    }
    if let Operation::Supervisor(SupervisorOp::Copy {
        to_namespace: Some(ns),
        ..
    }) = &r.op
    {
        validate_namespace(ns)?;
    }
    Ok(())
}

fn dispatch(s: &UnixStream) -> Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut input = BufReader::new(s.try_clone()?);
    let r: Request = recv(&mut input)?;
    validate_request(&r)?;
    if let Operation::Supervisor(op @ (SupervisorOp::Export { .. } | SupervisorOp::Serial { .. })) =
        r.op
    {
        let mut sent = false;
        let result = (|| -> Result<()> {
            let p = target_pod(&db()?, &r.namespace, op.target())?;
            let mut source = open_command(&p, PodCommand::Control(op))?;
            // Forward the sequence verbatim. EOF before done signals an incomplete export.
            s.set_write_timeout(Some(Duration::from_secs(30)))?;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = source.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                (&*s).write_all(&buf[..n])?;
                sent = true;
            }
            Ok(())
        })();
        if let Err(e) = result
            && !sent
        {
            return reply(s, Err(e));
        }
        return Ok(());
    }
    reply(s, dispatch_regular(s, input, r))
}

fn dispatch_regular(s: &UnixStream, mut input: BufReader<UnixStream>, r: Request) -> Result<Value> {
    let mut c = db()?;
    let ns = &r.namespace;
    let (vm, msg) = match r.op {
        Operation::Supervisor(op) => {
            return submit(&target_pod(&c, ns, op.target())?, PodCommand::Control(op));
        }
        Operation::Broker(op) => match op {
            BrokerOp::ListNamespaces { prefix } => {
                return Ok(json!(list_namespaces(&c, prefix.as_deref())?));
            }
            BrokerOp::Get { kind, id, watch } => {
                kind.validate_id(&id)?;
                return observe(&mut c, s, ns, Lookup::Id(kind, id), watch);
            }
            BrokerOp::GetByName {
                extension,
                name,
                watch,
            } => return observe(&mut c, s, ns, Lookup::Named { extension, name }, watch),
            BrokerOp::Update {
                kind,
                id,
                generation,
                spec,
            } => return update(&mut c, ns, kind, id, generation, spec),
            BrokerOp::Create { kind, spec } => return create(&mut c, ns, kind, spec),
            BrokerOp::Delete { kind, id } => {
                kind.validate_id(&id)?;
                return match kind {
                    Kind::Metadata => {
                        mutate_metadata(&mut c, ns, MetadataOp::Delete { metadata: id })
                    }
                    Kind::Pod => submit(&load(&c, ns, &id)?, PodCommand::Remove),
                    Kind::Vm => submit(
                        &target_pod(&c, ns, Resource::Vm(&id))?,
                        PodCommand::DeleteVm(id),
                    ),
                    Kind::Namespace => bail!("cannot delete namespace"),
                };
            }
            BrokerOp::Metrics {} => return metrics::namespace(&list(&c, ns)?),
            BrokerOp::Exec {
                vm,
                args,
                tty,
                main,
            } => {
                ensure!(!args.is_empty(), "exec requires a command");
                let job = Job { args, tty };
                (
                    vm,
                    if main {
                        Guest::Main(job)
                    } else {
                        Guest::Run(job)
                    },
                )
            }
            BrokerOp::Attach { vm } => (vm, Guest::Attach),
        },
    };
    let p = target_pod(&c, ns, Resource::Vm(&vm))?;
    let v = p.vm(&vm)?;
    ensure!(
        p.state == "running" && v.live.running && !v.mode().firmware(),
        "agent unavailable"
    );
    if matches!(msg, Guest::Main(_)) {
        ensure!(
            v.index == 0 && v.mode() != BootMode::Systemd,
            "main exec requires the primary VM with Pasiv init"
        );
    }
    runtime::verify(v)?;
    let guest = runtime::stream(v, &msg)?;
    guest.set_read_timeout(None)?;
    guest.set_write_timeout(None)?;
    s.set_read_timeout(None)?;
    let writer = guest.try_clone()?;
    thread::spawn(move || {
        while let Ok(
            f @ (Frame::Data(_) | Frame::Size(..) | Frame::Interrupt | Frame::Detach | Frame::Eof),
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
static POOL: std::sync::OnceLock<network::Pool> = std::sync::OnceLock::new();

fn startup_pool() -> Result<network::Pool> {
    POOL.get()
        .copied()
        .context("missing startup network configuration")
}
fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let first = args.next();
    match first.as_deref() {
        Some("pmem") => return runtime::pmem::serve(&args.next().context("pmem state")?),
        Some("router") => {
            return network::advertisements::serve(serde_json::from_str(
                &args.next().context("lease")?,
            )?);
        }
        Some("supervise") => {
            let id = args.next().context("pod")?;
            POOL.set(network::Pool::parse(args)?).unwrap();
            return supervisor::serve(&id);
        }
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
    fault_point!("lock.daemon");
    POOL.set(pool).unwrap();
    let interrupted = init()?;
    network::reload_firewall()?;
    let pods = all_pods(&db()?)?;
    let live_ids: BTreeSet<&str> = pods.iter().map(|p| p.id.as_str()).collect();
    if let Ok(entries) = fs::read_dir(root()) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".sock"))
                && !live_ids.contains(id)
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    for p in &pods {
        if p.state != "stopped" || interrupted.contains(&p.id) {
            connect(p)?;
        }
    }
    for stream in bind(Path::new("/run/pasiv.sock"))?.incoming() {
        let s = stream?;
        thread::spawn(move || {
            if let Err(e) = dispatch(&s) {
                let _ = reply(&s, Err(e));
            }
            let _ = s.shutdown(std::net::Shutdown::Both);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_spec_defaults_and_unknown_fields() {
        let spec: VmSpec = serde_json::from_value(json!({"pod":"p","tty":true})).unwrap();
        assert_eq!(spec.pod.as_deref(), Some("p"));
        assert!(spec.machine.tty);
        assert!(!spec.machine.nested);
        assert!(!spec.machine.guest_checkpoint);
        assert_eq!(spec.machine.memory_mib, 0);
        assert_eq!(spec.machine.balloon_mib, 0);
        let nested: VmSpec = serde_json::from_value(json!({"nested":true})).unwrap();
        assert!(nested.machine.nested);
        assert_eq!(serde_json::to_value(nested).unwrap()["nested"], true);
        assert!(spec.machine.mode == BootMode::Container);
        assert!(spec.machine.checkpoint == Checkpoint::Full);
        for invalid in [
            json!({"mode":"initrd"}),
            json!({"mode":"exec"}),
            json!({"args":[]}),
            json!({"stop_on_exit":false}),
            json!({"checkpoint":false}),
            json!({"nested":"true"}),
            json!({"balloon_mib":-1}),
            json!({"pod":"p"}),
        ] {
            assert!(
                serde_json::from_value::<Machine>(invalid.clone()).is_err(),
                "{invalid}"
            );
        }
        assert_eq!(spec.machine.interfaces, 10);
        let explicit: VmSpec = serde_json::from_value(json!({"interfaces": 5})).unwrap();
        assert_eq!(explicit.machine.interfaces, 5);
        assert!(serde_json::from_value::<VmSpec>(json!({"pod":"p","extra":0})).is_err());
    }

    #[test]
    fn list_namespaces_request() -> Result<()> {
        for (fields, owner) in [
            (json!({"version":1,"op":"list_namespaces"}), None),
            (
                json!({"version":1,"op":"list_namespaces","namespace":"","prefix":"alice"}),
                Some("alice"),
            ),
        ] {
            let r: Request = serde_cbor::from_slice(&serde_cbor::to_vec(&fields)?)?;
            validate_request(&r)?;
            let Operation::Broker(BrokerOp::ListNamespaces { prefix }) = r.op else {
                panic!()
            };
            assert_eq!(prefix.as_deref(), owner);
        }
        let fields = json!({"version":1,"op":"metrics"});
        let r: Request = serde_cbor::from_slice(&serde_cbor::to_vec(&fields)?)?;
        assert!(validate_request(&r).is_err());
        Ok(())
    }

    #[test]
    fn broker_checks_update_specs_before_lookup() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        for fields in [
            json!({"kind":"vm","id":"v","spec":{"links":[],"frozen":false}}),
            json!({"kind":"pod","id":"p","spec":{}}),
            json!({"kind":"metadata","id":"m","spec":{}}),
            json!({"kind":"metadata","id":"m","spec":{"extension":"app","owner":"global","data":0,"extra":false}}),
        ] {
            let mut request = fields.clone();
            request["namespace"] = json!("test");
            request["version"] = json!(1);
            request["op"] = json!("update");
            request["generation"] = json!(1);
            let r: Request =
                serde_cbor::from_slice(&serde_cbor::to_vec(&request).unwrap()).unwrap();
            let Operation::Broker(BrokerOp::Update {
                kind,
                id,
                generation,
                spec,
            }) = r.op
            else {
                panic!()
            };
            let err = update(&mut c, "test", kind, id, generation, spec).unwrap_err();
            assert!(err.is::<serde_cbor::Error>(), "{fields}: {err}");
        }
        let err = update(
            &mut c,
            "test",
            Kind::Namespace,
            String::new(),
            1,
            serde_cbor::Value::Null,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "cannot update namespace");
    }

    #[test]
    fn private_commands_round_trip() {
        for command in [
            PodCommand::Control(SupervisorOp::Copy {
                pod: "p".into(),
                to_namespace: Some("other".into()),
            }),
            PodCommand::DeleteVm("v".into()),
            PodCommand::Update(SpecUpdate::Pod {
                generation: 1,
                spec: PodSpec::default(),
            }),
            PodCommand::Update(SpecUpdate::Vm {
                vm: "v".into(),
                generation: 2,
                spec: Machine::default(),
            }),
            PodCommand::Remove,
        ] {
            let request = PodRequest {
                namespace: "test".into(),
                pod: "p".into(),
                command,
            };
            let bytes = serde_cbor::to_vec(&request).unwrap();
            assert!(serde_cbor::from_slice::<Request>(&bytes).is_err());
            let decoded: PodRequest = serde_cbor::from_slice(&bytes).unwrap();
            assert_eq!(serde_cbor::to_vec(&decoded).unwrap(), bytes);
        }
    }
}

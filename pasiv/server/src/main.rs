use anyhow::{Context, Result, bail, ensure};
use pasiv_guest::*;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    env,
    fs::{self, File},
    io::{BufReader, Read, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "fault-injection")]
fn fault_point(name: &str, trace: bool) -> Result<()> {
    if cfg!(test) && env::var_os("PASIV_TEST_ROOT").is_none() {
        return Ok(());
    }
    // A trace exists only during a successful discovery request. Background
    // monitor hooks (the two-argument macro) run independently of requests.
    if trace {
        match File::options().append(true).open(root().join("trace")) {
            Ok(mut f) => f.write_all(format!("{name}\n").as_bytes())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    inject_fault(&root().join("fault"), name)
}
macro_rules! fault_point {
    ($name:literal) => {
        #[cfg(feature = "fault-injection")]
        fault_point($name, true)?;
    };
    ($name:literal, $on_error:expr) => {
        #[cfg(feature = "fault-injection")]
        if fault_point($name, false).is_err() {
            $on_error
        }
    };
}

mod api;
mod broker;
mod catalog;
mod export;
mod invariants;
mod metrics;
mod network;
mod poll;
mod runtime;
mod supervisor;
use api::*;
use catalog::*;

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
        #[cfg(feature = "fault-injection")]
        Some("check-invariants") => return invariants::check(),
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
    broker::serve(pool)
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

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct Machine {
    extensions: BTreeMap<String, Value>,
    backend: Backend,
    nested: bool,
    memory_mib: u64,
    balloon_mib: u32,
    #[serde(deserialize_with = "persistent_mode")]
    mode: BootMode,
    checkpoint: Checkpoint,
    guest_checkpoint: bool,
    exportable: bool,
    tty: bool,
    uplink: bool,
    interfaces: u8,
}

fn require_extension(identifier: &str, allowed: &[String]) -> Result<()> {
    let name = identifier.split('/').next().unwrap();
    ensure!(!name.is_empty(), "missing extension name");
    ensure!(
        allowed.iter().any(|a| a == name),
        "extension {name} is not allowed"
    );
    Ok(())
}

impl Machine {
    fn check_extensions(&self, next: &Self, allowed: &[String]) -> Result<()> {
        for (key, value) in &next.extensions {
            ensure!(
                key.split_once('/')
                    .is_some_and(|(name, path)| !name.is_empty() && !path.is_empty()),
                "expected extension/path, got {key}"
            );
            if self.extensions.get(key) != Some(value) {
                require_extension(key, allowed)?;
            }
        }
        for key in self.extensions.keys() {
            if !next.extensions.contains_key(key) {
                require_extension(key, allowed)?;
            }
        }
        Ok(())
    }
}

impl Default for Machine {
    fn default() -> Self {
        Self {
            extensions: BTreeMap::new(),
            backend: Backend::default(),
            nested: false,
            memory_mib: 0,
            balloon_mib: 0,
            mode: BootMode::default(),
            checkpoint: Checkpoint::default(),
            guest_checkpoint: false,
            exportable: true,
            tty: false,
            uplink: false,
            interfaces: 10,
        }
    }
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
    fn mac_bytes(&self, i: u8) -> [u8; 6] {
        let hash = blake3::hash(format!("{}:{i}", self.id).as_bytes());
        let b = hash.as_bytes();
        [(b[0] & 0xfc) | 2, b[1], b[2], b[3], b[4], b[5]]
    }
    fn mac(&self, i: u8) -> String {
        self.mac_bytes(i).map(|b| format!("{b:02x}")).join(":")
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
                "network":self.lease.map(|l| l.addresses(self.mac_bytes(0)))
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
                    (i != 0 || !v.machine.uplink)
                        && i < v.machine.interfaces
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
        allowed_extensions: Vec<String>,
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
        allowed_extensions: Vec<String>,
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
                allowed_extensions,
            } => {
                let i = self.vm(vm)?.index;
                check_generation(*generation, self.vms[i].generation)?;
                self.vms[i]
                    .machine
                    .check_extensions(spec, allowed_extensions)?;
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

fn check_generation(generation: u64, current: u64) -> Result<()> {
    ensure!(generation == current, "expected generation {current}");
    Ok(())
}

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

fn diagnostic(e: &anyhow::Error) -> String {
    format!("{e:#}")
}

fn exec_unit(name: &str) -> Command {
    let mut command = Command::new("systemd-run");
    command.args(["--collect", "--service-type=exec", "--unit", name]);
    command
}

fn start_unit(c: &mut Command, role: &'static str) -> Result<()> {
    fault_point!("unit.start");
    run(c).context(role)?;
    fault_point!("unit.started");
    Ok(())
}

fn root() -> PathBuf {
    #[cfg(feature = "fault-injection")]
    if let Some(path) = env::var_os("PASIV_TEST_ROOT") {
        return path.into();
    }
    PathBuf::from("/var/lib/pasiv")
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

fn validate_namespace(ns: &str) -> Result<()> {
    ensure!(
        !ns.trim().is_empty() && ns.len() <= 255,
        "invalid namespace"
    );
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
        assert!(spec.machine.exportable);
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
    fn interface_zero_has_one_upstream() -> Result<()> {
        let mut pod = Pod::default();
        pod.append_vm(1, Machine::default())?;
        pod.append_vm(
            1,
            Machine {
                uplink: true,
                ..Machine::default()
            },
        )?;
        let client = pod.vms[0].id.clone();
        let router = pod.vms[1].id.clone();
        pod.spec
            .links
            .push([(client.clone(), 0), (router.clone(), 1)]);
        pod.validate()?;
        pod.spec.links.push([(client, 0), (router, 2)]);
        assert!(pod.validate().is_err());
        pod.spec.links.pop();
        pod.spec.links[0][1].1 = 0;
        assert!(pod.validate().is_err());
        pod.vms[1].machine.uplink = false;
        pod.validate()?;
        pod.vms[0].machine.interfaces = 0;
        assert!(pod.validate().is_err());
        Ok(())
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
                allowed_extensions: vec![],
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

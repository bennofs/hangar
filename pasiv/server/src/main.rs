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
mod control;
mod export;
mod invariants;
mod metrics;
mod network;
mod poll;
mod runtime;
mod supervisor;
mod volumes;
use api::*;
use catalog::*;
use volumes::{Attachment, Volume, VolumeRef};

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
            let id = args.next().context("VM")?;
            POOL.set(network::Pool::parse(args)?).unwrap();
            return supervisor::serve(&id);
        }
        Some("reload") => return network::reload_firewall(),
        Some("--help") => {
            println!(
                "pasivd [--ipv4-subnet CIDR] [--ipv6-subnet CIDR] [--weirwall-address IP:PORT]"
            );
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
    Linux,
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
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Link {
    vm: String,
    interface: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    vlan: Option<u16>,
}

impl Link {
    fn key(&self) -> String {
        match self.vlan {
            Some(vid) => format!("{}.{vid}", self.interface),
            None => self.interface.to_string(),
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Access {
    #[default]
    None,
    Outbound,
    Shared,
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
    uplink: Access,
    frozen: bool,
    links: BTreeMap<String, Link>,
    interfaces: u8,
    volumes: BTreeMap<String, Volume>,
    disk: VolumeRef,
    init_args: Vec<String>,
    pmems: u8,
    pmem_links: BTreeMap<String, VolumeRef>,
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
    fn eth0_trunk(&self) -> bool {
        self.links.keys().any(|key| key.starts_with("0."))
    }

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
            uplink: Access::None,
            frozen: false,
            links: Default::default(),
            interfaces: 2,
            volumes: BTreeMap::from([("root".into(), Volume::default())]),
            disk: VolumeRef {
                volume: "root".into(),
                vm: None,
            },
            init_args: Vec::new(),
            pmems: 0,
            pmem_links: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Runtime {
    active: Option<BootMode>,
    #[serde(default)]
    devices: BTreeMap<String, Attachment>,
    #[serde(default)]
    saved_devices: BTreeMap<String, Attachment>,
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
    #[serde(skip)]
    balloon_pending: bool,
    #[serde(default)]
    oom: bool,
    // A replacement publishes a new storage directory without changing the VM ID.
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    cgroup: u64,
    #[serde(skip)]
    publishing_boot: bool,
    #[serde(skip)]
    deferred_recovery: bool,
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
// Publish a complete checkpoint with a single catalog transaction.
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
    namespace: String,
    cpu_weight: u16,
    state: String,
    graceful: bool,
    id: String,
    lease: Option<network::Lease>,
    generation: u64,
    machine: Machine,
    live: Runtime,
    checkpoint: Option<Slot>,
}

impl Vm {
    fn mode(&self) -> BootMode {
        self.live.active.unwrap_or(self.machine.mode)
    }
    fn linux_init(&self) -> bool {
        self.machine.mode == BootMode::Linux
            && matches!(self.mode(), BootMode::Linux | BootMode::Exec)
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
            "vm":self.id, "generation":self.generation,
            "spec":self.machine,
            "status":{
                "cpu_weight":self.cpu_weight,"state":self.state,"running":self.live.running,"exit":self.live.exit,
                "memory_mib":self.live.plugged_mib.filter(|_|self.live.running),
                "balloon_mib":self.live.balloon_mib.filter(|_|self.live.running),
                "oom":(self.live.running && !self.mode().firmware()).then_some(self.live.oom),
                "checkpoint":self.saved(),"checkpoint_slot":self.checkpoint,
                "checkpoint_boot":self.live.saved_mode,
                "boot":self.live.active.filter(|_|self.live.running),
                "weirwall_url":network::weirwall::url(POOL.get().and_then(|p| p.weirwall), self.lease),
                "network":self.lease.map(|l| l.addresses(self.mac_bytes(0)))
            }
        })
    }
}

impl Vm {
    fn new(namespace: &str, machine: Machine) -> Result<Self> {
        Ok(Self {
            namespace: namespace.into(),
            id: random(12)?,
            generation: 1,
            cpu_weight: 100,
            state: "stopped".into(),
            graceful: false,
            lease: None,
            machine,
            live: Runtime::default(),
            checkpoint: None,
        })
    }
    fn validate(&self) -> Result<()> {
        let m = &self.machine;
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
        ensure!(
            m.interfaces > 0 || m.uplink == Access::None,
            "no uplink interface"
        );
        volumes::validate(self)?;
        for (key, peer) in &m.links {
            let (port, vlan) = key
                .split_once('.')
                .map_or((key.as_str(), None), |(p, v)| (p, Some(v)));
            let i = port.parse::<u8>().context("invalid interface")?;
            if let Some(tag) = vlan {
                let vid = tag.parse::<u16>().context("invalid VLAN")?;
                ensure!(
                    vid.to_string() == tag && (1..=4094).contains(&vid),
                    "invalid VLAN"
                );
                ensure!(
                    !m.links.contains_key(port),
                    "cannot mix direct and VLAN links on one interface"
                );
            }
            ensure!(
                peer.vlan.is_none_or(|vid| (1..=4094).contains(&vid)),
                "invalid peer VLAN"
            );
            ensure!(
                i.to_string() == port && i < m.interfaces && (i != 0 || m.uplink == Access::None),
                "unavailable interface"
            );
            ensure!(!peer.vm.is_empty() && peer.vm != self.id, "invalid peer");
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
enum Owner {
    #[default]
    Global,
    Vm(String),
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

impl SupervisorOp {
    fn target(&self) -> &str {
        use SupervisorOp::*;
        match self {
            Start { vm, .. }
            | Restore { vm }
            | Stop { vm }
            | CloneRange { vm, .. }
            | Hash { vm }
            | Replace { vm, .. }
            | Copy { vm, .. }
            | Checkpoint { vm }
            | Discard { vm }
            | Restart { vm }
            | Pause { vm }
            | Resume { vm }
            | Sync { vm }
            | Export { vm }
            | Metrics { vm }
            | Serial { vm } => vm,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct SpecUpdate {
    generation: u64,
    spec: Machine,
    allowed_extensions: Vec<String>,
}

#[derive(Serialize, Deserialize)]
enum VmCommand {
    Control(SupervisorOp),
    Update(SpecUpdate),
    Remove,
}

#[derive(Serialize, Deserialize)]
struct VmRequest {
    namespace: String,
    vm: String,
    command: VmCommand,
}

impl Vm {
    fn apply_update(&self, update: &SpecUpdate) -> Result<Self> {
        check_generation(update.generation, self.generation)?;
        self.machine
            .check_extensions(&update.spec, &update.allowed_extensions)?;
        let mut next = self.clone();
        next.machine = update.spec.clone();
        next.generation += 1;
        next.validate()?;
        Ok(next)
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
        let spec: Machine = serde_json::from_value(json!({"tty":true})).unwrap();
        assert!(spec.uplink == Access::None && !spec.frozen && spec.links.is_empty());
        assert!(spec.tty);
        assert!(!spec.nested);
        assert!(!spec.guest_checkpoint);
        assert!(spec.exportable);
        assert_eq!(spec.memory_mib, 0);
        assert_eq!(spec.balloon_mib, 0);
        let nested: Machine = serde_json::from_value(json!({"nested":true})).unwrap();
        assert!(nested.nested);
        assert_eq!(serde_json::to_value(nested).unwrap()["nested"], true);
        assert!(spec.mode == BootMode::Container);
        assert!(spec.checkpoint == Checkpoint::Full);
        for invalid in [
            json!({"mode":"initrd"}),
            json!({"mode":"exec"}),
            json!({"args":[]}),
            json!({"stop_on_exit":false}),
            json!({"checkpoint":false}),
            json!({"nested":"true"}),
            json!({"balloon_mib":-1}),
            json!({"uplink":true}),
            json!({"uplink":"invalid"}),
            json!({"links":{"0":{"vm":"v","interface":1,"extra":false}}}),
        ] {
            assert!(
                serde_json::from_value::<Machine>(invalid.clone()).is_err(),
                "{invalid}"
            );
        }
        assert_eq!(spec.interfaces, 2);
        let explicit: Machine = serde_json::from_value(json!({"interfaces": 5})).unwrap();
        assert_eq!(explicit.interfaces, 5);
        assert!(serde_json::from_value::<Machine>(json!({"vm":"v","extra":0})).is_err());
    }

    #[test]
    fn interface_zero_has_one_upstream() -> Result<()> {
        let mut v = Vm::new(
            "test",
            serde_json::from_value(json!({"links":{"0":{"vm":"other","interface":1}}}))?,
        )?;
        v.validate()?;
        v.machine.uplink = Access::Outbound;
        assert!(v.validate().is_err());
        v.machine.uplink = Access::None;
        let mut link = v.machine.links.remove("0").unwrap();
        for key in [
            "01", "2", "-1", "256", "0.", "1.0", "1.4095", "1.01", "1.1.1", "01.2", "2.1",
        ] {
            v.machine.links.insert(key.into(), link.clone());
            assert!(v.validate().is_err());
            v.machine.links.clear();
        }
        link.vlan = Some(4094);
        for key in ["0.1", "0.4094", "1"] {
            v.machine.links.insert(key.into(), link.clone());
        }
        v.validate()?;
        v.machine.uplink = Access::Shared;
        assert!(v.validate().is_err());
        v.machine.uplink = Access::None;
        v.machine.links.insert("0".into(), link.clone());
        assert!(v.validate().is_err());
        v.machine.links.clear();
        for vid in [0, 4095] {
            link.vlan = Some(vid);
            v.machine.links.insert("1".into(), link.clone());
            assert!(v.validate().is_err());
        }
        link.vlan = None;
        link.vm = v.id.clone();
        v.machine.links.insert("1".into(), link);
        assert!(v.validate().is_err());
        Ok(())
    }
}

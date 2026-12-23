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
        $crate::fault_point($name, true)?;
    };
    ($name:literal, $on_error:expr) => {
        #[cfg(feature = "fault-injection")]
        if $crate::fault_point($name, false).is_err() {
            $on_error
        }
    };
}

mod api;
mod broker;
mod catalog;
mod coordination;
use coordination::{Report, save};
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
    Linux,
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

enum Start {
    Cold,
    Restore(PathBuf, Saved),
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
struct BootConfig {
    backend: Backend,
    nested: bool,
    #[serde(deserialize_with = "persistent_mode")]
    mode: BootMode,
    interfaces: u8,
    tty: bool,
    init_args: Vec<String>,
}
impl Default for BootConfig {
    fn default() -> Self {
        Self {
            backend: Backend::default(),
            nested: false,
            mode: BootMode::default(),
            interfaces: 2,
            tty: false,
            init_args: Vec::new(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct Machine {
    #[serde(flatten)]
    boot: BootConfig,
    extensions: BTreeMap<String, Value>,
    memory_mib: u64,
    balloon_mib: u32,
    guest_checkpoint: bool,
    exportable: bool,
    uplink: Access,
    frozen: bool,
    links: BTreeMap<String, Link>,
    volumes: BTreeMap<String, Volume>,
    disk: VolumeRef,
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

// Catalog keys, storage and supervisor names never depend on display width.
fn internal_id(id: &str) -> String {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return id.into();
    }
    let digits = id.trim_start_matches('0');
    if digits.is_empty() {
        "0".into()
    } else {
        digits.to_ascii_lowercase()
    }
}

impl Machine {
    fn map_ids(&mut self, map: impl Fn(&str) -> String) {
        for link in self.links.values_mut() {
            link.vm = map(&link.vm);
        }
        for r in std::iter::once(&mut self.disk).chain(self.pmem_links.values_mut()) {
            if let Some(vm) = &mut r.vm {
                *vm = map(vm);
            }
        }
        for volume in self.volumes.values_mut() {
            volume.share = std::mem::take(&mut volume.share)
                .into_iter()
                .map(|(id, grant)| (map(&id), grant))
                .collect();
        }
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
            boot: BootConfig::default(),
            extensions: BTreeMap::new(),
            memory_mib: 0,
            balloon_mib: 0,
            guest_checkpoint: false,
            exportable: true,
            uplink: Access::None,
            frozen: false,
            links: Default::default(),
            volumes: BTreeMap::from([("root".into(), Volume::default())]),
            disk: VolumeRef {
                size_bytes: None,
                volume: "root".into(),
                vm: None,
            },
            pmems: 0,
            pmem_links: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct Observed {
    active: Option<BootMode>,
    plugged_mib: Option<u64>,
    balloon_mib: Option<u32>,
    oom: bool,
    cgroup: u64,
    uid: u32,
    running: bool,
    exit: Option<(i32, u64)>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Runtime {
    #[serde(flatten)]
    observed: Observed,
    boot_id: String,
    applied_generation: u64,
    errors: BTreeMap<String, String>,
    owned: BTreeMap<String, Volume>,
    storage_revision: u64,
    transition: Option<volumes::Transition>,
    #[serde(skip)]
    settings: Option<(u64, u32)>,
    #[serde(skip)]
    network: Option<(Access, BTreeMap<String, Link>)>,
    #[serde(skip)]
    gate: Option<Arc<UnixStream>>,

    devices: BTreeMap<String, Attachment>,
    #[serde(skip)]
    cpus: u16,
    #[serde(skip)]
    memory: u64,
    #[serde(skip)]
    memory_poll: Option<Instant>,
    #[serde(skip)]
    balloon_poll: Option<Instant>,
    #[serde(skip)]
    balloon_applied: Option<Instant>,
    // Deferred inflation uses the latest target, even if it changed during hotplug.
    #[serde(skip)]
    balloon_pending: bool,
    // A replacement publishes a new storage directory without changing the VM ID.
    storage: Option<String>,

    #[serde(skip)]
    deferred_recovery: bool,
    #[serde(skip)]
    watch: Option<Arc<runtime::Watch>>,
    #[serde(skip)]
    report: Option<runtime::ExitReport>,
    #[serde(skip)]
    log: Arc<Mutex<VecDeque<u8>>>,
    #[serde(skip)]
    serial_writer: Option<Arc<File>>,
    #[serde(skip)]
    poweroff: Option<Arc<UnixStream>>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Saved {
    id: String,
    mode: Option<BootMode>,
    devices: BTreeMap<String, Attachment>,
}
impl Saved {
    fn name(&self) -> String {
        format!("checkpoint-{}", self.id)
    }
    fn dir(&self, vm: &Vm) -> PathBuf {
        vm.dir().join(self.name())
    }
    fn kind(&self) -> Capture {
        if self.mode.is_some() {
            Capture::Full
        } else {
            Capture::Disk
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Vm {
    id_width: usize,
    namespace: String,
    cpu_weight: u16,
    state: String,
    graceful: bool,
    id: String,
    lease: Option<network::Lease>,
    generation: u64,
    machine: Machine,
    live: Runtime,
    checkpoints: Vec<Saved>,
}

impl Vm {
    fn booting(&self) -> bool {
        matches!(self.state.as_str(), "starting" | "restoring")
    }
    fn mode(&self) -> BootMode {
        self.live.observed.active.unwrap_or(self.machine.boot.mode)
    }
    fn saved(&self, id: Option<&str>) -> Result<&Saved> {
        match id {
            Some(id) => self
                .checkpoints
                .iter()
                .find(|c| c.id == id)
                .context("unknown checkpoint"),
            None => self.checkpoints.last().context("no checkpoint"),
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
        format!("pz{}", self.id)
    }
    fn mac_bytes(&self, i: u8) -> [u8; 6] {
        // Keep the ID in the low 38 bits. The interface spans the remaining
        // eight bits around Ethernet's local and unicast flags.
        let [_, _, _, a, b, c, d, e] = u64::from_str_radix(&self.id, 16).unwrap().to_be_bytes();
        [(i & 0xfc) | 2, (i << 6) | a, b, c, d, e]
    }
    fn mac(&self, i: u8) -> String {
        self.mac_bytes(i).map(|b| format!("{b:02x}")).join(":")
    }
    fn public_id(&self, id: &str) -> String {
        format!("{id:0>width$}", width = self.id_width)
    }
    fn resource(&self) -> Value {
        let mut machine = self.machine.clone();
        machine.map_ids(|id| self.public_id(id));
        let observed = &self.live.observed;
        let mut disk = Value::Null;
        let mut pmems = BTreeMap::new();
        for (slot, a) in volumes::observed(self) {
            let state = match &self.live.transition {
                _ if self.booting() => "attaching",
                Some(t) if t.slot == slot => {
                    if t.detach {
                        "detaching"
                    } else {
                        "attaching"
                    }
                }
                _ => "attached",
            };
            let mut reference = a.reference.clone();
            reference.vm = reference.vm.map(|id| self.public_id(&id));
            let value = json!({"state":state,"reference":reference,"size_bytes":a.size,
                "access":if a.ro {"ro"} else {"rw"},"id":a.id});
            if slot == "disk" {
                disk = value
            } else if let Some(key) = slot.strip_prefix("slot") {
                pmems.insert(key, value);
            }
        }
        json!({
            "vm":self.public_id(&self.id), "generation":self.generation,
            "spec":machine,
            "status":{
                "applied_generation":self.live.applied_generation,"errors":self.live.errors,
                "boot_id":(self.state!="stopped").then_some(&self.live.boot_id),
                "disk":disk,"pmem_links":pmems,
                "cpu_weight":self.cpu_weight,"state":self.state,"running":observed.running,"exit":observed.exit,
                "memory_mib":observed.plugged_mib.filter(|_|observed.running),
                "balloon_mib":observed.balloon_mib.filter(|_|observed.running),
                "oom":(observed.running && !self.mode().firmware()).then_some(observed.oom),
                "checkpoints":self.checkpoints.iter().map(|c| json!({"id":c.id,"kind":c.kind(),"boot":c.mode})).collect::<Vec<_>>(),
                "boot":observed.active.filter(|_|observed.running),
                "weirwall_url":network::weirwall::url(POOL.get().and_then(|p| p.weirwall), self.lease),
                "network":self.lease.map(|l| l.addresses(self.mac_bytes(0)))
            }
        })
    }
}

impl Vm {
    #[cfg(test)]
    fn new(namespace: &str, machine: Machine) -> Result<Self> {
        Self::with_id(namespace, machine, internal_id(&random(4)?), 1)
    }
    fn with_id(namespace: &str, machine: Machine, id: String, id_width: usize) -> Result<Self> {
        Ok(Self {
            namespace: namespace.into(),
            id_width,
            id,
            generation: 1,
            cpu_weight: 100,
            state: "stopped".into(),
            graceful: false,
            lease: None,
            machine,
            live: Runtime {
                boot_id: random(12)?,
                applied_generation: 1,
                ..Default::default()
            },
            checkpoints: vec![],
        })
    }
    fn validate(&self) -> Result<()> {
        let m = &self.machine;
        if m.memory_mib != 0 || m.balloon_mib != 0 {
            runtime::memory::validate(m, supervisor::host_capacity()?.1)?;
        }
        ensure!(
            !m.boot.mode.firmware() || m.boot.backend == Backend::CloudHypervisor,
            "firmware requires cloud-hypervisor"
        );
        ensure!(
            m.boot.mode != BootMode::Windows || cfg!(target_arch = "x86_64"),
            "Windows requires x86-64"
        );
        ensure!(
            !m.boot.nested || cfg!(target_arch = "x86_64"),
            "nested virtualization requires x86-64"
        );
        ensure!(
            m.boot.interfaces > 0 || m.uplink == Access::None,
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
                i.to_string() == port
                    && i < m.boot.interfaces
                    && (i != 0 || m.uplink == Access::None),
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

#[derive(Serialize, Deserialize)]
struct SpecUpdate {
    generation: u64,
    spec: Machine,
    allowed_extensions: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct VmRequest {
    namespace: String,
    vm: String,
    command: SupervisorOp,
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
        assert!(spec.boot.tty);
        assert!(!spec.boot.nested);
        assert!(!spec.guest_checkpoint);
        assert!(spec.exportable);
        assert_eq!(spec.memory_mib, 0);
        assert_eq!(spec.balloon_mib, 0);
        let nested: Machine = serde_json::from_value(json!({"nested":true})).unwrap();
        assert!(nested.boot.nested);
        assert_eq!(serde_json::to_value(nested).unwrap()["nested"], true);
        assert!(spec.boot.mode == BootMode::Linux);
        assert!(serde_json::from_value::<Machine>(json!({"checkpoint":"disk"})).is_err());
        for invalid in [
            json!({"mode":"initrd"}),
            json!({"mode":"exec"}),
            json!({"mode":"container"}),
            json!({"mode":"systemd"}),
            json!({"boot":{}}),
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
        assert_eq!(spec.boot.interfaces, 2);
        let explicit: Machine = serde_json::from_value(json!({"interfaces": 5})).unwrap();
        assert_eq!(explicit.boot.interfaces, 5);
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

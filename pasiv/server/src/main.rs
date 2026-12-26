use crate::volumes::{Attachment, Volume, VolumeRef};
use anyhow::{Context, Result, ensure};
use pasiv_guest::send;
use rusqlite::Connection;
use rustix::event::{PollFd, PollFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{env, fs, io};

#[macro_use]
mod faults;

mod broker;
mod catalog;
mod coordination;
mod devices;
mod handoff;
mod network;
mod runtime;
mod session;
mod storage;
mod supervisor;
mod volumes;
mod watches;

fn main() -> Result<()> {
    let mut args = env::args().skip(1).peekable();
    let supervisor = match args.peek().map(String::as_str) {
        #[cfg(feature = "fault-injection")]
        Some("check-invariants") => return faults::check(),
        Some("supervise") => {
            args.next();
            Some(args.next().context("VM")?)
        }
        Some("reload") => return network::reload_firewall(),
        Some("--help") => {
            println!(
                "pasivd [--ipv4-subnet CIDR] [--ipv6-subnet CIDR] [--weirwall-address IP:PORT]"
            );
            return Ok(());
        }
        _ => None,
    };
    POOL.set(network::Pool::parse(args)?)
        .map_err(|_| anyhow::anyhow!("network configuration already initialized"))?;
    match supervisor {
        Some(id) => supervisor::serve(&id),
        None => broker::serve(),
    }
}

static POOL: std::sync::OnceLock<network::Pool> = std::sync::OnceLock::new();

fn startup_pool() -> Result<network::Pool> {
    POOL.get()
        .copied()
        .context("missing startup network configuration")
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
    Restore(PathBuf, Saved, bool, Option<Vec<u8>>),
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
    cpu_weight: u16,
    #[serde(flatten)]
    boot: BootConfig,
    #[serde(flatten)]
    targets: LiveConfig,
    extensions: BTreeMap<String, Value>,
    exportable: bool,
    frozen: bool,
    volumes: BTreeMap<String, Volume>,
    pmems: u8,
}

impl Machine {
    fn map_ids(&mut self, map: impl Fn(&str) -> String) {
        for link in self.targets.links.values_mut() {
            link.vm = map(&link.vm);
        }
        for r in self.targets.volume_refs_mut() {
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
            cpu_weight: 100,
            boot: BootConfig::default(),
            extensions: BTreeMap::new(),
            targets: LiveConfig::default(),
            exportable: true,
            frozen: false,
            volumes: BTreeMap::from([("root".into(), Volume::default())]),
            pmems: 0,
        }
    }
}

// Only these fields require supervisor reconciliation.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
struct LiveConfig {
    memory_mib: u64,
    balloon_mib: u32,
    uplink: Access,
    links: BTreeMap<String, Link>,
    disk: VolumeRef,
    pmem_links: BTreeMap<String, VolumeRef>,
    // Set for a VM whose sandbox outlives its guests. Lists the volumes that
    // a reset may map into each PMEM slot instead of the slot's own.
    #[serde(skip_serializing_if = "Option::is_none")]
    reset: Option<BTreeMap<String, Vec<VolumeRef>>>,
}

impl LiveConfig {
    fn volume_refs(&self) -> impl Iterator<Item = &VolumeRef> {
        std::iter::once(&self.disk)
            .chain(self.pmem_links.values())
            .chain(self.reset.iter().flat_map(BTreeMap::values).flatten())
    }

    fn volume_refs_mut(&mut self) -> impl Iterator<Item = &mut VolumeRef> {
        std::iter::once(&mut self.disk)
            .chain(self.pmem_links.values_mut())
            .chain(
                self.reset
                    .iter_mut()
                    .flat_map(BTreeMap::values_mut)
                    .flatten(),
            )
    }
}

impl Default for LiveConfig {
    fn default() -> Self {
        Self {
            memory_mib: 0,
            balloon_mib: 0,
            uplink: Access::None,
            links: Default::default(),
            disk: VolumeRef {
                size_bytes: None,
                volume: "root".into(),
                vm: None,
            },
            pmem_links: BTreeMap::new(),
            reset: None,
        }
    }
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

fn require_extension(identifier: &str, allowed: &[String]) -> Result<()> {
    let name = identifier.split('/').next().unwrap();
    ensure!(!name.is_empty(), "missing extension name");
    ensure!(
        allowed.iter().any(|a| a == name),
        "extension {name} is not allowed"
    );
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
struct Vm {
    incarnation: String,
    id_width: usize,
    namespace: String,
    state: State,
    id: String,
    lease: Option<network::Lease>,
    generation: u64,
    machine: Machine,
    live: VmStatus,
    #[serde(skip)]
    runtime: Runtime,
    checkpoints: Vec<Saved>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Stopped,
    Starting,
    Restoring,
    Running,
    Paused,
    Restarting,
    Poweroff,
    Stopping,
}

impl State {
    fn public(self) -> Self {
        if self == Self::Poweroff {
            Self::Stopping
        } else {
            self
        }
    }

    fn controllable(self) -> bool {
        matches!(
            self,
            Self::Running | Self::Paused | Self::Poweroff | Self::Stopping
        )
    }

    fn running(self) -> bool {
        self.controllable() || self == Self::Restarting
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct VmStatus {
    #[serde(flatten)]
    observed: Observed,
    boot_id: String,
    applied_generation: u64,
    errors: BTreeMap<String, String>,
    // A restore publishes the checkpoint volume set only after boot succeeds.
    restored_volumes: Option<BTreeMap<String, Volume>>,
    restoring_checkpoint: Option<String>,
    storage_revision: u64,
    transition: Option<volumes::Transition>,
    devices: BTreeMap<String, Attachment>,
    // A replacement publishes a new storage directory without changing the VM ID.
    storage: Option<String>,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct Observed {
    active: Option<BootMode>,
    plugged_mib: Option<u64>,
    balloon_mib: Option<u32>,
    oom: bool,
    cgroup: u64,
    uid: u32,
    exit: Option<(i32, u64)>,
}

#[derive(Clone, Default)]
struct Runtime {
    settings: Option<(u64, u32)>,
    network: Option<(Access, BTreeMap<String, Link>)>,
    cpus: u16,
    memory: u64,
    memory_poll: Option<Instant>,
    balloon_poll: Option<Instant>,
    balloon_applied: Option<Instant>,
    balloon_pending: bool,
    deferred_recovery: bool,
    watch: Option<Arc<runtime::Watch>>,
    report: Option<runtime::ExitReport>,
    log: Arc<Mutex<VecDeque<u8>>>,
    serial_writer: Option<Arc<File>>,
    poweroff: Option<Arc<UnixStream>>,
    sandbox: Option<Arc<runtime::Sandbox>>,
    // The sandbox's VMM has loaded a guest.
    guest: bool,
    // Set in the VM's supervisor.
    hub: Option<Arc<session::Hub>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Saved {
    id: String,
    #[serde(default)]
    volumes: Option<BTreeSet<String>>,
    // Private checkpoint filename -> source attachment.
    #[serde(default)]
    imports: BTreeMap<String, VolumeRef>,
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
            incarnation: random(16)?,
            generation: 1,
            state: State::Stopped,
            lease: None,
            machine,
            runtime: Runtime::default(),
            live: VmStatus {
                boot_id: random(12)?,
                applied_generation: 1,
                ..Default::default()
            },
            checkpoints: vec![],
        })
    }

    fn validate(&self) -> Result<()> {
        let machine = &self.machine;
        ensure!(
            machine.cpu_weight <= 10000,
            "CPU weight must be in 0..10000"
        );
        if machine.targets.memory_mib != 0 || machine.targets.balloon_mib != 0 {
            devices::validate_memory(machine, supervisor::host_capacity()?.1)?;
        }
        ensure!(
            !machine.boot.mode.firmware() || machine.boot.backend == Backend::CloudHypervisor,
            "firmware requires cloud-hypervisor"
        );
        ensure!(
            machine.boot.mode != BootMode::Windows || cfg!(target_arch = "x86_64"),
            "Windows requires x86-64"
        );
        ensure!(
            !machine.boot.nested || cfg!(target_arch = "x86_64"),
            "nested virtualization requires x86-64"
        );
        ensure!(
            machine.boot.interfaces > 0 || machine.targets.uplink == Access::None,
            "no uplink interface"
        );
        if machine.targets.reset.is_some() {
            ensure!(
                machine.boot.backend == Backend::Firecracker
                    && machine.boot.mode == BootMode::Linux
                    && machine.targets.uplink == Access::None
                    && machine.targets.links.is_empty(),
                "reset requires a Linux guest on Firecracker without network links"
            );
        }
        volumes::validate(self)?;
        for (key, peer) in &machine.targets.links {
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
                    !machine.targets.links.contains_key(port),
                    "cannot mix direct and VLAN links on one interface"
                );
            }
            ensure!(
                peer.vlan.is_none_or(|vid| (1..=4094).contains(&vid)),
                "invalid peer VLAN"
            );
            ensure!(
                i.to_string() == port
                    && i < machine.boot.interfaces
                    && (i != 0 || machine.targets.uplink == Access::None),
                "unavailable interface"
            );
            ensure!(!peer.vm.is_empty() && peer.vm != self.id, "invalid peer");
        }
        Ok(())
    }

    fn apply_update(&self, conn: &Connection, update: &SpecUpdate) -> Result<Self> {
        check_generation(update.generation, self.generation)?;
        self.machine
            .check_extensions(&update.spec, &update.allowed_extensions)?;
        let mut next = self.clone();
        next.machine = update.spec.clone();
        next.generation += 1;
        next.validate()?;
        let stopped = self.state == State::Stopped;
        let machine = &next.machine;
        let cold = stopped && self.checkpoints.is_empty();
        ensure!(
            stopped || machine.targets.reset.is_none() || machine.targets == self.machine.targets,
            "stop before changing a resettable VM"
        );
        ensure!(
            stopped || machine.targets.reset.is_some() == self.machine.targets.reset.is_some(),
            "stop before changing reset"
        );
        let has_saved_ram = self
            .checkpoints
            .iter()
            .any(|checkpoint| checkpoint.mode.is_some());
        ensure!(!machine.frozen || stopped, "running VM");
        ensure!(
            machine.boot == self.machine.boot || cold,
            "configuration requires cold stopped VM"
        );
        ensure!(
            machine.targets.memory_mib == self.machine.targets.memory_mib
                || machine.boot.backend == Backend::Firecracker
                || (stopped && !has_saved_ram),
            "Cloud Hypervisor memory changes require a stopped VM without a full checkpoint"
        );
        volumes::identify(&mut next, Some(self))?;
        volumes::validate_change(conn, self, &next)?;
        next.live.errors.clear();
        let unchanged = self.machine.targets == next.machine.targets;
        let settled =
            self.live.errors.is_empty() && self.generation == self.live.applied_generation;
        if stopped || (unchanged && settled) {
            next.live.applied_generation = next.generation;
        }
        Ok(next)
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
            let mut value = json!({"state":state,"reference":reference,"size_bytes":a.size,
                "access":if a.ro {"ro"} else {"rw"},"id":a.id});
            if slot == "disk" {
                disk = value;
            } else if let Some(key) = slot.strip_prefix("slot") {
                value["pci"] = json!(a.pci);
                pmems.insert(key, value);
            }
        }
        json!({
            "vm":self.public_id(&self.id), "incarnation":self.incarnation, "generation":self.generation,
            "spec":machine,
            "status":{
                "applied_generation":self.live.applied_generation,"errors":self.live.errors,
                "boot_id":(self.state!=State::Stopped).then_some(&self.live.boot_id),
                "disk":disk,"pmem_links":pmems,
                "state":self.state.public(),"running":self.state.running(),"exit":observed.exit,
                "memory_mib":observed.plugged_mib.filter(|_|self.state.running()),
                "balloon_mib":observed.balloon_mib.filter(|_|self.state.running()),
                "oom":(self.state.running() && !self.mode().firmware()).then_some(observed.oom),
                "checkpoints":self.checkpoints.iter().map(|c| json!({"id":c.id,"kind":c.kind(),"boot":c.mode,"volumes":c.selection(self)})).collect::<Vec<_>>(),
                "boot":observed.active.filter(|_|self.state.running()),
                "weirwall_url":network::weirwall_url(POOL.get().and_then(|p| p.weirwall), self.lease),
                "network":self.lease.map(|l| l.addresses(self.mac_bytes(0)))
            }
        })
    }

    fn booting(&self) -> bool {
        matches!(self.state, State::Starting | State::Restoring)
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

    // A deleted VM's directory name can be reused by its successor.
    fn same_storage(&self, other: &Self) -> bool {
        self.incarnation == other.incarnation && self.storage() == other.storage()
    }

    fn storage(&self) -> &str {
        self.live.storage.as_deref().unwrap_or(&self.id)
    }

    fn dir(&self) -> PathBuf {
        storage_root().join(self.storage())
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
}

fn check_generation(generation: u64, current: u64) -> Result<()> {
    ensure!(generation == current, "expected generation {current}");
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

#[derive(Serialize, Deserialize)]
struct Request {
    #[serde(default)]
    namespace: String,
    version: u8,
    #[serde(flatten)]
    op: Operation,
}

// Metrics can address either the namespace or a supervised VM.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Operation {
    Broker(BrokerOp),
    Supervisor(VmControl),
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Namespace,
    Vm,
    Metadata,
}

impl Kind {
    fn validate_id(self, id: &str) -> Result<()> {
        ensure!(
            matches!(self, Self::Namespace) == id.is_empty(),
            "only namespace requires an empty id"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum BrokerOp {
    Bind {
        #[serde(deserialize_with = "de_vm_id")]
        vm: String,
        incarnation: String,
        client: String,
    },
    Unbind {
        #[serde(deserialize_with = "de_vm_id")]
        vm: String,
        incarnation: String,
        client: String,
    },
    ListBindings {
        client: String,
    },
    ListNamespaces {
        prefix: Option<String>,
    },
    Get {
        kind: Kind,
        id: String,
        #[serde(default)]
        watch: bool,
    },
    GetByName {
        extension: String,
        name: String,
        #[serde(default)]
        watch: bool,
    },
    Create {
        #[serde(default)]
        allowed_extensions: Vec<String>,
        kind: Kind,
        spec: serde_cbor::Value,
    },
    Update {
        #[serde(default)]
        allowed_extensions: Vec<String>,
        kind: Kind,
        id: String,
        generation: u64,
        spec: serde_cbor::Value,
    },
    Delete {
        #[serde(default)]
        allowed_extensions: Vec<String>,
        kind: Kind,
        id: String,
    },
    Replace {
        #[serde(deserialize_with = "de_vm_id")]
        vm: String,
        #[serde(default)]
        allowed_extensions: Vec<String>,
        #[serde(deserialize_with = "de_vm_id")]
        from: String,
        if_hash: String,
    },
    Copy {
        #[serde(deserialize_with = "de_vm_id")]
        vm: String,
        #[serde(
            default,
            deserialize_with = "optional_string",
            skip_serializing_if = "Option::is_none"
        )]
        to_namespace: Option<String>,
    },
    Kill {
        #[serde(deserialize_with = "de_vm_id")]
        vm: String,
    },
    Metrics {},
    Vsock {
        #[serde(deserialize_with = "de_vm_id")]
        vm: String,
        port: u32,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum SupervisorOp {
    Sync {},
    Metrics {},
    Serial {},
    Export {},
    Start {
        #[serde(default)]
        initrd: bool,
        #[serde(default)]
        exec: bool,
    },
    Restore {
        #[serde(
            default,
            deserialize_with = "optional_string",
            skip_serializing_if = "Option::is_none"
        )]
        checkpoint: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        reseed: bool,
        #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
        data: Option<Vec<u8>>,
    },
    // Keep the connection for more commands and for state changes.
    Attach {},
    // Run the checkpoint in a new VMM inside the sandbox of the previous one.
    Reset {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        reseed: bool,
        #[serde(default, with = "serde_bytes", skip_serializing_if = "Option::is_none")]
        data: Option<Vec<u8>>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        pmem_links: BTreeMap<String, VolumeRef>,
        // Set up the sandbox and an idle VMM without starting a guest.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        prepare: bool,
    },
    Stop {},
    // Only sessions send this here. Otherwise the broker kills the VM.
    Kill {},
    Restart {},
    Pause {},
    Resume {},
    CloneRange {
        source: LocalVolumeRef,
        destination: LocalVolumeRef,
        source_offset: u64,
        destination_offset: u64,
        length: u64,
    },
    Hash {},
    Checkpoint {
        #[serde(default)]
        kind: Capture,
        #[serde(default)]
        volumes: Option<Vec<CheckpointVolumeRef>>,
    },
    Discard {
        #[serde(
            default,
            deserialize_with = "optional_string",
            skip_serializing_if = "Option::is_none"
        )]
        checkpoint: Option<String>,
        #[serde(default)]
        kind: DiscardKind,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointVolumeRef {
    #[serde(
        default,
        deserialize_with = "optional_string",
        skip_serializing_if = "Option::is_none"
    )]
    vm: Option<String>,
    volume: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalVolumeRef {
    volume: String,
}

#[derive(Serialize, Deserialize)]
struct VmControl {
    #[serde(deserialize_with = "de_vm_id")]
    vm: String,
    #[serde(flatten)]
    op: SupervisorOp,
}

#[derive(Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Capture {
    Disk,
    #[default]
    Full,
}

#[derive(Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum DiscardKind {
    Ram,
    #[default]
    All,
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
    incarnation: String,
    namespace: String,
    vm: String,
    command: Option<SupervisorOp>,
    #[serde(default, with = "serde_bytes", skip_serializing_if = "Vec::is_empty")]
    prefix: Vec<u8>,
}

fn validate_namespace(ns: &str) -> Result<()> {
    ensure!(
        !ns.trim().is_empty() && ns.len() <= 255,
        "invalid namespace"
    );
    Ok(())
}

fn de_vm_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    String::deserialize(d).map(|id| internal_id(&id))
}

fn optional_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn run(c: &mut Command) -> Result<String> {
    let program = c.get_program().to_string_lossy().into_owned();
    let o = c.output().with_context(|| format!("running {program}"))?;
    check_output(&program, &o)?;
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

// Never include argv, environment or stdout. They can contain credentials.
fn check_output(program: &str, output: &std::process::Output) -> Result<()> {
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

fn diagnostic(e: &anyhow::Error) -> String {
    format!("{e:#}")
}

fn unit_cmd(name: &str, service_type: &str) -> Command {
    let mut command = Command::new("systemd-run");
    command.args([
        "--collect",
        &format!("--service-type={service_type}"),
        "--unit",
        name,
    ]);
    command
}

fn exec_unit(name: &str) -> Command {
    unit_cmd(name, "exec")
}

fn add_properties(cmd: &mut Command, props: &[&str]) {
    for prop in props {
        cmd.arg(format!("--property={prop}"));
    }
}

fn bind_closure(cmd: &mut Command, env_var: &str) -> Result<()> {
    for path in fs::read_to_string(env::var(env_var)?)?.lines() {
        cmd.arg(format!("--property=BindReadOnlyPaths={path}"));
    }
    Ok(())
}

fn start_unit(c: &mut Command, role: &'static str) -> Result<()> {
    fault_point!("unit.start");
    run(c).context(role)?;
    fault_point!("unit.started");
    Ok(())
}

fn random(n: usize) -> Result<String> {
    let mut b = vec![0; n];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(hex::encode(b))
}

#[cfg(not(test))]
fn root() -> PathBuf {
    #[cfg(feature = "fault-injection")]
    if let Some(path) = faults::test_root() {
        return path;
    }
    PathBuf::from("/var/lib/pasiv")
}

fn storage_root() -> PathBuf {
    root().join("storage")
}

#[cfg(not(test))]
fn runtime_dir() -> PathBuf {
    #[cfg(feature = "fault-injection")]
    if let Some(path) = faults::test_root() {
        return path.join("run");
    }
    PathBuf::from("/run/pasiv")
}

#[cfg(test)]
fn runtime_dir() -> PathBuf {
    root().join("run")
}

fn supervisor_path(id: &str) -> PathBuf {
    runtime_dir().join(format!("{id}.sock"))
}

fn lock_file(name: &str) -> Result<File> {
    let f = File::options()
        .create(true)
        .append(true)
        .open(runtime_dir().join(name))?;
    f.lock()?;
    Ok(f)
}

fn ignore_not_found(result: io::Result<()>) -> Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => Ok(other?),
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

fn readable(s: &impl AsFd) -> PollFd<'_> {
    PollFd::new(s, PollFlags::IN)
}

fn poll(fds: &mut [PollFd<'_>], timeout: Option<Duration>) -> io::Result<usize> {
    let start = Instant::now();
    loop {
        let remaining = timeout
            .map(|d| d.saturating_sub(start.elapsed()).try_into())
            .transpose()
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        match rustix::event::poll(fds, remaining.as_ref()) {
            Err(rustix::io::Errno::INTR) => continue,
            result => return result.map_err(Into::into),
        }
    }
}

#[cfg(test)]
fn root() -> PathBuf {
    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    thread_local! {
        static ROOT: Directory = {
            let path = env::temp_dir().join(random(12).unwrap());
            fs::create_dir_all(path.join("storage")).unwrap();
            fs::create_dir(path.join("run")).unwrap();
            Directory(path)
        };
    }
    ROOT.with(|dir| dir.0.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_spec_defaults_and_unknown_fields() {
        let spec: Machine = serde_json::from_value(json!({"tty":true})).unwrap();
        assert!(
            spec.targets.uplink == Access::None && !spec.frozen && spec.targets.links.is_empty()
        );
        assert!(spec.boot.tty);
        assert!(!spec.boot.nested);
        assert!(spec.exportable);
        assert_eq!(spec.targets.memory_mib, 0);
        assert_eq!(spec.targets.balloon_mib, 0);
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
            json!({"guest_checkpoint":true}),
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
        v.machine.targets.uplink = Access::Outbound;
        assert!(v.validate().is_err());
        v.machine.targets.uplink = Access::None;
        let mut link = v.machine.targets.links.remove("0").unwrap();
        for key in [
            "01", "2", "-1", "256", "0.", "1.0", "1.4095", "1.01", "1.1.1", "01.2", "2.1",
        ] {
            v.machine.targets.links.insert(key.into(), link.clone());
            assert!(v.validate().is_err());
            v.machine.targets.links.clear();
        }
        link.vlan = Some(4094);
        for key in ["0.1", "0.4094", "1"] {
            v.machine.targets.links.insert(key.into(), link.clone());
        }
        v.validate()?;
        v.machine.targets.uplink = Access::Shared;
        assert!(v.validate().is_err());
        v.machine.targets.uplink = Access::None;
        v.machine.targets.links.insert("0".into(), link.clone());
        assert!(v.validate().is_err());
        v.machine.targets.links.clear();
        for vid in [0, 4095] {
            link.vlan = Some(vid);
            v.machine.targets.links.insert("1".into(), link.clone());
            assert!(v.validate().is_err());
        }
        link.vlan = None;
        link.vm = v.id.clone();
        v.machine.targets.links.insert("1".into(), link);
        assert!(v.validate().is_err());
        Ok(())
    }

    fn wire(mut fields: Value) -> Vec<u8> {
        fields["namespace"] = json!("test");
        fields["version"] = json!(1);
        serde_cbor::to_vec(&fields).unwrap()
    }

    #[test]
    fn flat_requests_round_trip() {
        for fields in [
            json!({"op":"get","kind":"namespace","id":""}),
            json!({"op":"get_by_name","extension":"app","name":"key","watch":true}),
            json!({"op":"get","kind":"vm","id":"v"}),
            json!({"op":"create","allowed_extensions":["app"],"kind":"vm","spec":{}}),
            json!({"op":"checkpoint","vm":"v","kind":"disk"}),
            json!({"op":"checkpoint","vm":"v","volumes":[{"volume":"logs"},{"vm":"0000a","volume":"logs"}]}),
            json!({"op":"restore","vm":"v","checkpoint":"abc"}),
            json!({"op":"restore","vm":"v","checkpoint":"abc","reseed":true}),
            json!({"op":"attach","vm":"v"}),
            json!({"op":"reset","vm":"v","prepare":true}),
            json!({"op":"reset","vm":"v","reseed":true,"pmem_links":{"1":{"vm":"0000a","volume":"b"}}}),
            json!({"op":"discard","vm":"v","checkpoint":"abc","kind":"ram"}),
            json!({"op":"discard","vm":"v","kind":"ram"}),
            json!({"op":"create","kind":"metadata","spec":{"extension":"app","owner":{"vm":"v"},"data":null}}),
            json!({"op":"update","allowed_extensions":["app"],"kind":"metadata","id":"m","generation":1,"spec":{"extension":"app","owner":"global","data":0}}),
            json!({"op":"update","kind":"vm","id":"v","generation":1,"spec":{"tty":true}}),
            json!({"op":"kill","vm":"v"}),
            json!({"op":"update","kind":"vm","id":"v","generation":1,"spec":{"cpu_weight":0}}),
            json!({"op":"pause","vm":"v"}),
            json!({"op":"resume","vm":"v"}),
            json!({"op":"restart","vm":"v"}),
            json!({"op":"metrics"}),
            json!({"op":"metrics","vm":"v"}),
            json!({"op":"export","vm":"v"}),
            json!({"op":"hash","vm":"v"}),
            json!({"op":"clone_range","vm":"v","source":{"volume":"root"},"destination":{"volume":"data"},"source_offset":0,"destination_offset":4096,"length":4096}),
            json!({"op":"replace","allowed_extensions":["app"],"vm":"v","from":"q","if_hash":"h"}),
            json!({"op":"copy","vm":"v"}),
            json!({"op":"copy","vm":"v","to_namespace":"other"}),
            json!({"op":"checkpoint","vm":"v"}),
            json!({"op":"sync","vm":"v"}),
            json!({"op":"restore","vm":"v"}),
            json!({"op":"discard","vm":"v"}),
            json!({"op":"vsock","vm":"v","port":1025}),
            json!({"op":"start","vm":"v","exec":true}),
            json!({"op":"start","vm":"v","initrd":true}),
            json!({"op":"delete","allowed_extensions":["app"],"kind":"metadata","id":"m"}),
            json!({"op":"delete","kind":"vm","id":"p"}),
        ] {
            let req: Request = serde_cbor::from_slice(&wire(fields.clone()))
                .unwrap_or_else(|e| panic!("{fields}: {e}"));
            let bytes = serde_cbor::to_vec(&req).unwrap();
            let map: Value = serde_cbor::from_slice(&bytes).unwrap();
            for (key, value) in fields.as_object().unwrap() {
                if key == "spec" {
                    for (field, expected) in value.as_object().unwrap() {
                        assert_eq!(map[key][field], *expected);
                    }
                } else {
                    assert_eq!(map[key], *value);
                }
            }
            serde_cbor::from_slice::<Request>(&bytes).unwrap();
        }
    }

    #[test]
    fn supervisor_command_keeps_flat_vm_target() -> Result<()> {
        let fields = json!({"namespace":"test","vm":"v","incarnation":"a","command":{
            "op":"start","initrd":true,"exec":false
        }});
        let request: VmRequest = serde_cbor::from_slice(&serde_cbor::to_vec(&fields)?)?;
        assert_eq!(request.vm, "v");
        assert!(matches!(
            request.command.as_ref().unwrap(),
            SupervisorOp::Start {
                initrd: true,
                exec: false
            }
        ));
        let encoded: Value = serde_cbor::from_slice(&serde_cbor::to_vec(&request)?)?;
        assert_eq!(encoded, fields);
        Ok(())
    }

    #[test]
    fn restore_data_round_trips_as_cbor_bytes() -> Result<()> {
        // Accepts both CBOR byte strings and text strings, and serializes as CBOR bytes.
        let mut raw = BTreeMap::new();
        raw.insert(
            serde_cbor::Value::Text("namespace".into()),
            serde_cbor::Value::Text("default".into()),
        );
        raw.insert(
            serde_cbor::Value::Text("version".into()),
            serde_cbor::Value::Integer(1),
        );
        raw.insert(
            serde_cbor::Value::Text("op".into()),
            serde_cbor::Value::Text("restore".into()),
        );
        raw.insert(
            serde_cbor::Value::Text("vm".into()),
            serde_cbor::Value::Text("v".into()),
        );
        raw.insert(
            serde_cbor::Value::Text("data".into()),
            serde_cbor::Value::Bytes(vec![0, 1, 255]),
        );
        let req: Request = serde_cbor::from_slice(&serde_cbor::to_vec(&raw)?)?;
        let reencoded: serde_cbor::Value = serde_cbor::from_slice(&serde_cbor::to_vec(&req)?)?;
        let serde_cbor::Value::Map(map) = reencoded else {
            anyhow::bail!("expected map");
        };
        assert_eq!(
            map.get(&serde_cbor::Value::Text("data".into())),
            Some(&serde_cbor::Value::Bytes(vec![0, 1, 255]))
        );

        let from_text: Request =
            serde_cbor::from_slice(&wire(json!({"op":"restore","vm":"v","data":"hello"})))?;
        let Operation::Supervisor(req) = from_text.op else {
            anyhow::bail!("expected supervisor request");
        };
        assert!(matches!(
            req.op,
            SupervisorOp::Restore { data: Some(ref d), .. } if d == b"hello"
        ));
        Ok(())
    }

    #[test]
    fn clone_range_rejects_vm_qualified_endpoints() {
        let local = json!({"volume":"root"});
        let shared = json!({"vm":"peer","volume":"data"});
        for (source, destination) in [(&shared, &local), (&local, &shared), (&shared, &shared)] {
            let fields = json!({
                "op":"clone_range", "vm":"v", "source":source, "destination":destination,
                "source_offset":0, "destination_offset":4096, "length":4096
            });
            assert!(serde_cbor::from_slice::<Request>(&wire(fields)).is_err());
        }
    }

    #[test]
    fn validate_resource_ids() {
        assert!(Kind::Namespace.validate_id("").is_ok());
        assert!(Kind::Namespace.validate_id("x").is_err());
        for kind in [Kind::Vm, Kind::Metadata] {
            assert!(kind.validate_id("").is_err());
            assert!(kind.validate_id("x").is_ok());
        }
    }

    #[test]
    fn reject_invalid_fields_before_dispatch() {
        for fields in [
            json!({"op":"get","kind":"namespace"}),
            json!({"op":"get","kind":"vm","id":"v","fresh":false}),
            json!({"op":"get","vm":"v"}),
            json!({"op":"get","extension":"app","name":"key"}),
            json!({"op":"create_metadata","extension":"app","spec":{"owner":"global","data":0}}),
            json!({"op":"create","kind":"vm","id":"v","spec":{}}),
            json!({"op":"get_by_name","extension":"app","name":"key","kind":"metadata"}),
            json!({"op":"create","id":null,"spec":{}}),
            json!({"op":"update","vm":"v","id":"v","generation":1,"spec":{}}),
            json!({"op":"update","extension":"app","generation":1,"spec":{}}),
            json!({"op":"update","metadata":"m","extension":"app","name":"key","generation":1,"spec":{}}),
            json!({"op":"get","id":"v","vm":null}),
            json!({"op":"get","extension":"app"}),
            json!({"op":"get","metadata":"m","name":"n","extension":"app"}),
            json!({"op":"metrics","id":"v"}),
            json!({"op":"checkpoint","vm":"v","volumes":["logs"]}),
            json!({"op":"checkpoint","vm":"v","volumes":[{"volume":"data","size_bytes":4096}]}),
            json!({"op":"start","vm":"v","watch":false}),
            json!({"op":"kill","vm":"v","id":"v"}),
            json!({"op":"cpu","vm":"v","weight":100}),
            json!({"op":"export","id":"v"}),
            json!({"op":"replace","vm":"v","from":"q"}),
            json!({"op":"hash","id":"v"}),
            json!({"op":"copy","id":"v"}),
            json!({"op":"copy","vm":"v","to_namespace":null}),
            json!({"op":"copy","vm":"v","to_namespace":1}),
            json!({"op":"export","vm":"v","path":"disk"}),
            json!({"op":"copy","vm":"v","fresh":true}),
            json!({"op":"suspend","vm":"v"}),
            json!({"op":"resume","id":"v"}),
            json!({"op":"exec","vm":"v","args":["sh"],"main":true}),
            json!({"op":"exec","vm":"v","args":["sh"]}),
            json!({"op":"attach","vm":"v","tty":false}),
            json!({"op":"create","spec":{},"generation":null}),
            json!({"op":"create","vm":"v","spec":{}}),
            json!({"op":"update","vm":"v","spec":{}}),
            json!({"op":"update","vm":"v","generation":1,"spec":{},"watch":false}),
            json!({"op":"delete","metadata":"m","name":null}),
        ] {
            assert!(
                serde_cbor::from_slice::<Request>(&wire(fields.clone())).is_err(),
                "{fields}"
            );
        }
    }
}

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
    thread,
    time::Duration,
};

mod catalog;
mod checkpoint;
mod error;
mod export;
mod import;
mod nix;
mod terminal;
mod weirwall;
use catalog::Catalog;

#[derive(Parser)]
#[command(version, about = "Run isolated virtual machines")]
struct Cli {
    /// Weirwall origin (overrides weirwall_url in $XDG_CONFIG_HOME/pasiv/config.json)
    /// Defaults to http://127.0.0.1:8080 when local access is unavailable
    #[arg(long, env = "WEIRWALL_URL")]
    weirwall_url: Option<String>,
    /// Require a direct Pasiv socket (auto-try /run/pasiv.sock unless a Weirwall URL or token is set)
    #[arg(long, env = "PASIV_SOCKET")]
    socket: Option<PathBuf>,
    #[arg(long, env = "PASIV_NAMESPACE", default_value = "default")]
    namespace: String,
    #[command(subcommand)]
    op: Op,
}

#[derive(Clone)]
struct Endpoint {
    interface: u8,
    vlan: Option<u16>,
}

impl std::str::FromStr for Endpoint {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let (interface, vlan) = match s.split_once('.') {
            Some((interface, tag)) => {
                let vlan = tag.parse::<u16>().context("Expected interface.VLAN")?;
                ensure!((1..=4094).contains(&vlan), "VLAN must be 1–4094");
                (interface, Some(vlan))
            }
            None => (s, None),
        };
        Ok(Self {
            interface: interface.parse().context("Expected a numeric interface")?,
            vlan,
        })
    }
}

#[derive(Subcommand)]
enum Op {
    /// Print the private login link and wait for browser approval
    Login,
    #[command(about = "Revoke the current session\n")]
    Logout,

    /// Create a frozen VM from an OCI archive, registry, raw file or HTTPS URL
    Import(import::Import),
    /// Create a Nix VM, update NixOS or manage the shared store size
    Nix(nix::Nix),
    #[command(about = "Export a stopped or frozen VM as a sparse disk or state directory\n")]
    Export { vm: String, path: PathBuf },

    /// Boot a VM or execute a command in a running VM
    Run(Run),
    /// Request graceful shutdown
    Stop { vm: String },
    /// Request immediate power-off without waiting for cleanup
    Kill { vm: String },
    /// Restart a VM
    Restart { vm: String },
    /// Pause a running VM
    Pause { vm: String },
    /// Continue a paused VM
    Resume { vm: String },
    /// Set relative CPU weight (0 to 10000, default 100). Zero suspends the workload independently of pause
    Cpu {
        vm: String,
        #[arg(value_parser = clap::value_parser!(u16).range(0..=10000))]
        weight: u16,
    },
    /// List VMs, frozen first
    #[command(visible_alias = "list")]
    Ls {
        /// List VMs from all accessible namespaces
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Copy current storage and all checkpoints into a stopped VM. Live disks may be inconsistent.
    #[command(visible_alias = "copy")]
    Cp {
        source: String,
        dest: String,
        /// Create the copy in this namespace (defaults to the source namespace)
        #[arg(long, value_name = "NAME")]
        to_namespace: Option<String>,
    },
    /// Delete a stopped or frozen VM with no active volume imports by other VMs
    #[command(visible_aliases = ["delete", "remove"])]
    Rm { vm: String },
    #[command(about = "Execute a command over vsock\n")]
    Exec {
        vm: String,
        /// Launch the primary workload and stop the VM when it exits
        #[arg(long)]
        main: bool,
        /// Allocate a terminal (use --tty=false for pipes or binary data)
        #[arg(short, long, action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value_t = true)]
        tty: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Install or update /.pasiv-init on an unmounted Linux disk in a running tools VM
    InstallInit { vm: String },

    /// Connect to the selected workload (Ctrl-P Ctrl-Q to detach)
    Attach { vm: String },
    /// Change a VM's settings
    Update {
        vm: String,
        /// Allow this VM to request full checkpoints
        #[arg(long, action=clap::ArgAction::Set, num_args=0..=1, require_equals=true, default_missing_value="true", required_unless_present_any=["memory_mib","pmems","interfaces"])]
        guest_checkpoint: Option<bool>,
        /// Memory in MiB (0 = host capacity). Live on Firecracker, cold boot only on Cloud Hypervisor
        #[arg(long)]
        memory_mib: Option<u64>,
        /// Number of persistent memory slots
        #[arg(long)]
        pmems: Option<u8>,
        /// Number of network interfaces (requires a stopped VM without a checkpoint)
        #[arg(long)]
        interfaces: Option<u8>,
    },
    #[command(about = "Show a VM by name or ID\n")]
    Inspect { vm: String },

    /// Capture one or more VMs and print committed checkpoint IDs in argument order
    Checkpoint {
        #[arg(required = true, value_name = "VM")]
        targets: Vec<String>,
        /// Capture RAM and disk, or disk alone
        #[arg(long, default_value = "full", value_parser = ["full", "disk"])]
        kind: String,
        /// Snapshot only NAME or OWNER_ID/NAME. Repeat for more. Defaults to all owned volumes.
        /// Selected imports restore as private copies.
        #[arg(long = "volume", value_name = "NAME")]
        volumes: Vec<String>,
        /// Leave all volumes current on restore. Changes can invalidate guest filesystem caches.
        #[arg(long, conflicts_with = "volumes")]
        no_volumes: bool,
        /// Temporarily reduce memory for full Firecracker checkpoints. Interruption can leave targets reduced.
        #[arg(long)]
        compact: bool,
    },
    /// Roll a stopped VM back to its checkpoint and run it
    Restore {
        vm: String,
        /// Restore this ID instead of the newest checkpoint
        #[arg(long)]
        checkpoint: Option<String>,
        /// Update the guest clock and reseed the kernel RNG on restore
        #[arg(long)]
        reseed: bool,
        /// Optional user data (up to 4096 bytes) delivered to /run/pasiv-restore
        #[arg(long)]
        data: Option<String>,
    },
    #[command(about = "Discard all checkpoints or just the specified ID\n")]
    Discard {
        vm: String,
        #[arg(long)]
        checkpoint: Option<String>,
        /// Drop RAM only to keep a disk checkpoint, or discard everything
        #[arg(long, default_value = "all", value_parser = ["ram", "all"])]
        kind: String,
    },

    /// Freeze a stopped VM in place
    Freeze { vm: String },
    /// Set the uplink on interface 0
    Network { vm: String, mode: Uplink },
    /// Declare one end of a link. The peer must declare the exact reverse link.
    Link {
        vm: String,
        /// Local interface or interface.VLAN (1–4094). Interface 0 requires no uplink.
        interface: Endpoint,
        /// Global VM ID, including for peers in other namespaces
        peer: String,
        /// Peer interface or interface.VLAN. The two VLAN IDs may differ.
        peer_interface: Endpoint,
    },
    /// Remove the local end of a link
    Unlink {
        vm: String,
        /// Local interface or interface.VLAN
        interface: Endpoint,
    },
    /// Create or resize backing storage without changing live attachments
    Volume {
        vm: String,
        name: String,
        /// Omit for a sparse volume sized to host filesystem capacity
        size_bytes: Option<u64>,
    },
    /// Delete an owned volume once detached from all active VMs
    RemoveVolume { vm: String, name: String },
    /// Select a disk while stopped, or resize the current disk attachment
    Disk {
        vm: String,
        volume: String,
        /// Global VM ID of the owner (defaults to this VM)
        #[arg(long)]
        owner: Option<String>,
        /// Attachment size in bytes. New attachments must match the volume.
        #[arg(long)]
        size_bytes: Option<u64>,
    },
    /// Grant or revoke access to a named volume
    Share {
        vm: String,
        name: String,
        /// Global VM ID of the recipient
        peer: String,
        #[arg(value_parser = ["ro", "rw", "none"])]
        access: String,
    },
    /// Assign a local or shared volume to a zero-based persistent memory slot
    Pmem {
        vm: String,
        slot: u8,
        volume: String,
        /// Global VM ID of the volume owner (defaults to this VM)
        #[arg(long)]
        owner: Option<String>,
        /// Attachment size in bytes. New attachments must match the volume.
        #[arg(long)]
        size_bytes: Option<u64>,
    },
    /// Clear a persistent memory slot
    Unpmem { vm: String, slot: u8 },
    /// Reflink a byte range between this VM's own volumes, overwriting the destination
    CloneRange {
        vm: String,
        source: String,
        destination: String,
        length: u64,
        #[arg(long, default_value_t = 0)]
        source_offset: u64,
        #[arg(long, default_value_t = 0)]
        destination_offset: u64,
    },
    /// Read host or VM usage
    Metrics { vm: Option<String> },
    /// Print the recent serial log
    Serial { vm: String },
    /// Print the content hash of a stopped VM
    Hash { vm: String },
    /// Replace a stopped VM's contents if its hash still matches
    Replace {
        vm: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        if_hash: String,
    },
}

fn volume_ref(volume: String, owner: Option<String>, size_bytes: Option<u64>) -> Value {
    let mut reference = json!({"volume":volume});
    if let Some(n) = size_bytes {
        reference["size_bytes"] = json!(n);
    }
    if let Some(owner) = owner {
        reference["vm"] = json!(owner);
    }
    reference
}

#[derive(Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
enum Uplink {
    /// No uplink (default)
    None,
    /// Internet and IPv6 connections to shared VMs, with established replies only
    Outbound,
    /// Also accept IPv6 connections from all uplinked VMs across namespaces
    Shared,
}

#[derive(Args)]
#[group(multiple = true)]
struct Run {
    vm: String,

    /// Copy storage and all checkpoints. Live disks may be inconsistent.
    #[arg(help_heading = "VM creation", short, long)]
    from: Option<String>,
    /// Fail if the VM does not exist
    #[arg(help_heading = "VM creation", long, conflicts_with = "from")]
    no_create: bool,
    /// Start with an empty host-sized disk
    #[arg(help_heading = "VM creation", long,requires="initrd",conflicts_with_all=["from","no_create"])]
    blank: bool,

    /// Boot a tools VM with the disk unmounted
    #[arg(help_heading = "Boot mode", long, group = "boot")]
    initrd: bool,
    /// Boot the installed filesystem in the background without launching a command
    #[arg(
        help_heading = "Boot mode",
        long,
        group = "boot",
        conflicts_with = "command"
    )]
    no_command: bool,
    /// Run the installed Linux workload without systemd
    #[arg(help_heading = "Boot mode", long, group = "boot")]
    linux: bool,
    /// Boot the installed systemd in the background
    #[arg(help_heading = "Boot mode", long, group = "boot")]
    systemd: bool,
    /// Start a firmware guest with Cloud Hypervisor
    #[arg(help_heading = "Boot mode", long, group = "boot")]
    uefi: bool,
    /// Start an x86-64 firmware guest with Hyper-V support and TPM 2.0
    #[arg(help_heading = "Boot mode", long, group = "boot")]
    windows: bool,

    #[arg(help_heading = "VM settings", long,value_parser=["firecracker","cloud-hypervisor"])]
    backend: Option<String>,
    /// Set guest memory in MiB (0 = host capacity)
    #[arg(help_heading = "VM settings", long)]
    memory_mib: Option<u64>,
    /// Number of persistent memory slots
    #[arg(help_heading = "VM settings", long)]
    pmems: Option<u8>,
    /// Number of network interfaces (default 2, inherited on copy)
    #[arg(help_heading = "VM settings", long)]
    interfaces: Option<u8>,
    /// Enable or disable nested virtualization on x86-64
    #[arg(help_heading = "VM settings", long,num_args=0..=1,require_equals=true,default_missing_value="true")]
    nested: Option<bool>,
    /// Include VM files in exports (default true, inherited on copy). False exports only settings.json.
    #[arg(help_heading = "VM settings", long, num_args=0..=1, default_missing_value="true")]
    exportable: Option<bool>,
    /// Set the uplink on interface 0 (default none, inherited on copy)
    #[arg(help_heading = "VM settings", long)]
    uplink: Option<Uplink>,

    /// Allow this VM to request full checkpoints (off by default)
    #[arg(help_heading = "Checkpoints", long,num_args=0..=1,require_equals=true,default_missing_value="true")]
    guest_checkpoint: Option<bool>,

    /// Run in the background and print the VM ID
    #[arg(help_heading = "Session", short, long)]
    detach: bool,
    /// Allocate a terminal for managed workloads (default true, Ctrl-P Ctrl-Q to detach)
    #[arg(help_heading = "Session", short,long,num_args=0..=1,require_equals=true,default_missing_value="true")]
    tty: Option<bool>,
    /// Replace the default command for this boot, or run separately if the VM is running
    #[arg(trailing_var_arg = true)]
    command: Vec<String>,
}

#[path = "../init/src/protocol.rs"]
mod protocol;
use protocol::{Frame, Guest, Job};

enum Transport {
    Local {
        path: PathBuf,
        first: Mutex<Option<UnixStream>>,
    },
    Weirwall(weirwall::Client),
}

impl Transport {
    fn try_local(path: PathBuf) -> Option<Self> {
        // Use the probe for the first request. Later requests stay on this socket path.
        let stream = UnixStream::connect(&path).ok()?;
        Some(Self::Local {
            path,
            first: Mutex::new(Some(stream)),
        })
    }

    fn stream(&self, keepalive: bool) -> Result<UnixStream> {
        match self {
            Self::Weirwall(client) => client.stream(keepalive),
            Self::Local { path, first } => {
                if let Some(stream) = first.lock().unwrap().take() {
                    return Ok(stream);
                }
                UnixStream::connect(path)
                    .with_context(|| format!("Could not connect to {}", path.display()))
            }
        }
    }
}

#[derive(Clone)]
struct Api {
    transport: std::sync::Arc<Transport>,
    namespace: String,
}
fn send(mut s: &UnixStream, v: &impl Serialize) -> Result<()> {
    let data = serde_cbor::to_vec(v).context("Could not prepare the request")?;
    ensure!(data.len() <= 4 << 20, "The request exceeds the 4 MiB limit");
    s.write_all(&data)
        .map_err(|_| error::Disconnected("Lost the connection to Pasiv while sending data"))?;
    Ok(())
}
fn recv<T: serde::de::DeserializeOwned>(r: &mut BufReader<UnixStream>) -> Result<T> {
    recv_limited(r, 64 << 20)
}
fn recv_limited<T: serde::de::DeserializeOwned>(r: &mut impl Read, limit: u64) -> Result<T> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Reply<T> {
        Error { error: String },
        Ok(T),
    }
    let mut input = r.take(limit);
    let reply = Reply::deserialize(&mut serde_cbor::Deserializer::from_reader(&mut input)).map_err(|e| {
        if input.limit() == 0 {
            return anyhow::anyhow!("The response from Pasiv exceeded the size limit of {} KiB", limit / 1024);
        }
        if e.is_eof() || e.is_io() {
            anyhow::Error::new(error::Disconnected("Lost the connection to Pasiv before the response was complete"))
        } else {
            anyhow::anyhow!("Pasiv sent an invalid response. Check that the CLI and server versions are compatible")
        }
    })?;
    match reply {
        Reply::Error { error } => Err(error::remote(&error)),
        Reply::Ok(v) => Ok(v),
    }
}

impl Api {
    fn open(&self, op: &str, mut req: Value) -> Result<UnixStream> {
        req["version"] = json!(1);
        req["namespace"] = json!(self.namespace);
        req["op"] = json!(op);
        let s = self.transport.stream(op == "vsock")?;
        send(&s, &req)?;
        Ok(s)
    }
    fn call(&self, op: &str, mut req: Value) -> Result<Value> {
        // Only the CLI's own catalog records need extension write access.
        if req["kind"] == "metadata" && matches!(op, "create" | "update" | "delete") {
            req["allowed_extensions"] = json!(["pasiv"]);
        }
        recv(&mut BufReader::new(self.open(op, req)?))
    }
    fn create(&self, spec: &Value) -> Result<Value> {
        self.call("create", json!({"kind":"vm","spec":spec}))
    }
    fn mutate(&self, op: &str, target: &Value, fields: Value) -> Result<Value> {
        let result = self.submit(op, target, fields)?;
        if op == "update" && target.get("metadata").is_none() {
            return self.wait_applied(result);
        }
        Ok(result)
    }
    fn submit(&self, op: &str, target: &Value, mut fields: Value) -> Result<Value> {
        if op == "update" {
            fields["generation"] = target["generation"].clone();
        }
        let key = if target.get("metadata").is_some() {
            "metadata"
        } else {
            "vm"
        };
        if matches!(op, "update" | "delete") {
            fields["kind"] = json!(key);
            fields["id"] = target[key].clone();
        } else {
            fields[key] = target[key].clone();
        }
        self.call(op, fields)
    }
    fn start(&self, vm: &Value, initrd: bool, exec: bool) -> Result<Value> {
        let options = if initrd {
            json!({"initrd":true})
        } else if exec {
            json!({"exec":true})
        } else {
            json!({})
        };
        self.mutate("start", vm, options)
    }
    fn workload(&self, vm: &Value, request: &Guest) -> Result<UnixStream> {
        let stream = self.open("vsock", json!({"vm":vm["vm"], "port":protocol::PORT}))?;
        send(&stream, request)?;
        Ok(stream)
    }
    fn session(&self, vm: &Value, request: &Guest) -> Result<(BufReader<UnixStream>, bool)> {
        let stream = self.workload(vm, request)?;
        let mut reader = BufReader::new(stream);
        if let Guest::Run(job) = request {
            return Ok((reader, job.tty));
        }
        let tty = match recv(&mut reader)? {
            Frame::Attached(t) => t,
            Frame::Error(e) => return Err(error::remote(&String::from_utf8_lossy(&e))),
            _ => bail!("Pasiv did not confirm the attachment"),
        };
        Ok((reader, tty))
    }
    fn watch_vm(&self, vm: &Value) -> Result<BufReader<UnixStream>> {
        Ok(BufReader::new(self.open(
            "get",
            json!({"kind":"vm","id":vm["vm"],"watch":true}),
        )?))
    }
    fn wait_applied(&self, vm: Value) -> Result<Value> {
        let generation = &vm["generation"];
        let applied = |event: &Value| -> Result<bool> {
            ensure!(event["deleted"] != true, "VM deleted during update");
            ensure!(
                event["generation"] == *generation,
                "VM update superseded by generation {}",
                event["generation"]
            );
            let status = &event["status"];
            if let Some(errors) = status["errors"].as_object().filter(|e| !e.is_empty()) {
                let failures = errors
                    .iter()
                    .map(|(key, e)| format!("{key}: {}", e.as_str().unwrap_or("unknown error")))
                    .collect::<Vec<_>>();
                bail!("VM update failed: {}", failures.join("; "));
            }
            Ok(status
                .get("applied_generation")
                .is_none_or(|n| n == generation))
        };
        if applied(&vm)? {
            return Ok(vm);
        }
        let mut watch = self.watch_vm(&vm)?;
        loop {
            let event = recv(&mut watch)?;
            if applied(&event)? {
                return Ok(event);
            }
        }
    }
    fn wait_stopped(&self, vm: &Value) -> Result<()> {
        let mut watch = self.watch_vm(vm)?;
        loop {
            let event: Value = recv(&mut watch)?;
            if event["status"]["state"] == "stopped" || event["deleted"] == true {
                return Ok(());
            }
        }
    }
    fn process(&self, vm: &Value, request: Guest, detach: bool) -> Result<()> {
        let attached = !matches!(request, Guest::Run(_));
        let (mut reader, tty) = self.session(vm, &request)?;
        if detach {
            send(reader.get_ref(), &Frame::Detach)?;
            loop {
                match recv(&mut reader)? {
                    Frame::Detached | Frame::Exit(_) | Frame::ShellExit(_) => return Ok(()),
                    Frame::Data(_) | Frame::Error(_) => continue,
                    _ => bail!("Pasiv did not confirm detachment"),
                }
            }
        }
        let target = attached.then(|| (self.clone(), vm.clone()));
        let exit = terminal::interactive(reader, tty, target)?;
        if exit.is_some() && attached {
            // The supervisor records the exit and shuts down asynchronously.
            // Wait so a subsequent rm or run sees the completed transition.
            self.wait_stopped(vm)?;
        }
        std::process::exit(exit.unwrap_or(0))
    }
}

fn print_json(v: Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}
fn qualify(sub: Option<&str>, namespace: &str) -> Result<String> {
    ensure!(
        !namespace.trim().is_empty(),
        "Choose a nonempty namespace with --namespace"
    );
    let namespace = match sub {
        Some(sub) => format!("{sub}::{namespace}"),
        None => namespace.to_owned(),
    };
    ensure!(
        namespace.len() <= 255,
        "Choose a shorter namespace. The namespace including any account prefix must fit in 255 bytes"
    );
    Ok(namespace)
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pasiv: {}", error::message(&err));
            std::process::ExitCode::FAILURE
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    weirwall_url: Option<String>,
}

fn configured_weirwall_url() -> Result<Option<String>> {
    let Some(base) = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".config"))
        })
    else {
        return Ok(None);
    };
    let path = base.join("pasiv/config.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("Could not read {}", path.display())),
    };
    let config: Config = serde_json::from_slice(&bytes)
        .with_context(|| format!("Invalid Pasiv configuration in {}", path.display()))?;
    Ok(config.weirwall_url)
}

fn run() -> Result<()> {
    let Cli {
        mut weirwall_url,
        socket,
        namespace,
        op,
    } = Cli::parse();
    let progress = matches!(op, Op::Nix(_)).then(nix::Progress::new);
    let auth = matches!(op, Op::Login | Op::Logout);
    if weirwall_url.is_none() && (auth || socket.is_none()) {
        weirwall_url = configured_weirwall_url()?;
    }
    let local = if auth {
        None
    } else if let Some(path) = socket {
        Some(Transport::Local {
            path,
            first: Mutex::default(),
        })
    } else if weirwall_url.is_none() && std::env::var_os("WEIRWALL_TOKEN").is_none() {
        Transport::try_local("/run/pasiv.sock".into())
    } else {
        None
    };
    let (transport, sub) = if let Some(local) = local {
        (local, None)
    } else {
        let weirwall =
            weirwall::Client::new(weirwall_url.as_deref().unwrap_or("http://127.0.0.1:8080"))?;
        let Some(sub) = weirwall.authenticate(&op)? else {
            return Ok(());
        };
        (Transport::Weirwall(weirwall), Some(sub))
    };
    if let Op::Ls { all: true, json } = op {
        return catalog::list_all(
            Api {
                transport: transport.into(),
                namespace: String::new(),
            },
            json,
        );
    }
    let namespace = qualify(sub.as_deref(), &namespace)?;
    let api = Api {
        transport: transport.into(),
        namespace,
    };
    if matches!(op, Op::Metrics { vm: None }) {
        return print_json(api.call("metrics", json!({}))?);
    }
    if let Op::Cp {
        source,
        dest,
        to_namespace,
    } = op
    {
        let target = to_namespace
            .as_deref()
            .map(|name| qualify(sub.as_deref(), name))
            .transpose()?;
        let c = Catalog::load(&api)?;
        let Some(namespace) = target.filter(|ns| ns != &api.namespace) else {
            return c.copy(source, dest, &c);
        };
        let target = Api {
            transport: api.transport.clone(),
            namespace,
        };
        return c.copy(source, dest, &Catalog::load(&target)?);
    }
    if let Some(progress) = &progress {
        progress.stage("Loading the VM catalog");
    }
    let c = Catalog::load(&api)?;
    match op {
        Op::Ls { json, .. } => c.list(json),
        Op::Inspect { vm } => c.inspect(&vm),
        Op::Run(run) => c.run(run),
        Op::Freeze { vm } => c.freeze(&vm),
        Op::Import(args) => args.run(&c),
        Op::Nix(args) => args.run(&c, progress.unwrap()),
        Op::Export { vm, path } => export::export(&c, &vm, &path),
        Op::InstallInit { vm } => import::install_init(&api, c.find(&vm)?),
        Op::Attach { vm } => api.process(c.find(&vm)?, Guest::Attach, false),
        Op::Exec {
            vm,
            tty,
            command,
            main,
        } => {
            let job = Job { args: command, tty };
            let request = if main {
                Guest::Main(job)
            } else {
                Guest::Run(job)
            };
            api.process(c.find(&vm)?, request, false)
        }
        Op::Kill { vm } => c.lifecycle("kill", &vm),
        Op::Restart { vm } => c.lifecycle("restart", &vm),
        Op::Pause { vm } => c.lifecycle("pause", &vm),
        Op::Resume { vm } => c.lifecycle("resume", &vm),
        Op::Cpu { vm, weight } => {
            let vm = c.find(&vm)?;
            let mut spec = vm["spec"].clone();
            spec["cpu_weight"] = json!(weight);
            // The broker can thaw a VM even when the supervisor cannot acknowledge updates.
            api.submit("update", vm, json!({"spec":spec}))?;
            Ok(())
        }
        Op::Hash { vm } => {
            let result = api.mutate("hash", c.find(&vm)?, json!({}))?;
            println!("{}", result["hash"].as_str().context("Missing VM hash")?);
            Ok(())
        }
        Op::Replace { vm, from, if_hash } => c.replace(&vm, &from, &if_hash),
        Op::Stop { vm } => c.lifecycle("stop", &vm),
        Op::Rm { vm } => c.lifecycle("delete", &vm),
        Op::Checkpoint {
            targets,
            kind,
            volumes,
            no_volumes,
            compact,
        } => {
            let vms = targets
                .iter()
                .map(|name| c.find(name))
                .collect::<Result<Vec<_>>>()?;
            let selected = (no_volumes || !volumes.is_empty()).then_some(volumes.as_slice());
            api.checkpoint(&vms, &kind, compact, selected)
        }
        Op::Discard {
            vm,
            kind,
            checkpoint,
        } => {
            let mut fields = json!({"kind":kind});
            if let Some(id) = checkpoint {
                fields["checkpoint"] = json!(id);
            }
            api.mutate("discard", c.find(&vm)?, fields)?;
            Ok(())
        }
        Op::Restore {
            vm,
            checkpoint,
            reseed,
            data,
        } => {
            let mut fields = json!({});
            if let Some(id) = checkpoint {
                fields["checkpoint"] = json!(id);
            }
            if reseed {
                fields["reseed"] = json!(true);
            }
            if let Some(data) = data {
                fields["data"] = json!(data);
            }
            api.mutate("restore", c.find(&vm)?, fields)?;
            Ok(())
        }
        Op::Metrics { vm: Some(ref vm) } | Op::Serial { ref vm } => {
            let req = json!({"vm":c.find(vm)?["vm"]});
            if matches!(op, Op::Serial { .. }) {
                #[derive(Deserialize)]
                struct Serial {
                    #[serde(with = "serde_bytes")]
                    data: Vec<u8>,
                }
                let serial: Serial = recv(&mut BufReader::new(api.open("serial", req)?))?;
                io::stdout().write_all(&serial.data)?;
                Ok(())
            } else {
                print_json(api.call("metrics", req)?)
            }
        }
        Op::Login | Op::Logout | Op::Cp { .. } | Op::Metrics { vm: None } => {
            unreachable!()
        }
        Op::Update {
            vm,
            guest_checkpoint,
            memory_mib,
            pmems,
            interfaces,
        } => c.edit(&vm, |spec| {
            catalog::configure_vm(spec, guest_checkpoint, memory_mib, pmems, interfaces);
            Ok(())
        }),
        Op::Volume {
            vm,
            name,
            size_bytes,
        } => c.edit(&vm, |spec| {
            let item = &mut spec["volumes"][&name];
            if item.is_null() {
                *item = json!({"share":{}});
            }
            if let Some(size) = size_bytes {
                item["size_bytes"] = json!(size);
            } else {
                item.as_object_mut()
                    .context("Invalid volume")?
                    .remove("size_bytes");
            }
            Ok(())
        }),
        Op::RemoveVolume { vm, name } => c.edit(&vm, |spec| {
            ensure!(
                spec["volumes"]
                    .as_object_mut()
                    .and_then(|v| v.remove(&name))
                    .is_some(),
                "Unknown volume {name}"
            );
            Ok(())
        }),
        Op::Disk {
            vm,
            volume,
            owner,
            size_bytes,
        } => c.edit(&vm, |spec| {
            spec["disk"] = volume_ref(volume, owner, size_bytes);
            Ok(())
        }),
        Op::Share {
            vm,
            name,
            peer,
            access,
        } => c.edit(&vm, |spec| {
            ensure!(spec["volumes"][&name].is_object(), "Unknown volume {name}");
            let volume = &mut spec["volumes"][&name];
            if access == "none" {
                if let Some(grants) = volume.get_mut("share").and_then(Value::as_object_mut) {
                    grants.remove(&peer);
                }
            } else {
                volume["share"][peer] = json!(access);
            }
            Ok(())
        }),
        Op::Pmem {
            vm,
            slot,
            volume,
            owner,
            size_bytes,
        } => c.edit(&vm, |spec| {
            let link = &mut spec["pmem_links"][slot.to_string()];
            let desired = volume_ref(volume, owner, size_bytes);
            ensure!(
                link.is_null() || *link == desired,
                "Detach slot {slot} with pasiv unpmem before replacing it"
            );
            *link = desired;
            Ok(())
        }),
        Op::Unpmem { vm, slot } => c.edit(&vm, |spec| {
            if let Some(links) = spec["pmem_links"].as_object_mut() {
                links.remove(&slot.to_string());
            }
            Ok(())
        }),
        Op::CloneRange {
            vm,
            source,
            destination,
            length,
            source_offset,
            destination_offset,
        } => {
            api.mutate(
                "clone_range",
                c.find(&vm)?,
                json!({
                    "source": volume_ref(source, None, None),
                    "destination": volume_ref(destination, None, None),
                    "source_offset": source_offset,
                    "destination_offset": destination_offset,
                    "length": length
                }),
            )?;
            Ok(())
        }
        Op::Network { vm, mode } => c.network(&vm, mode),
        Op::Link {
            vm,
            interface,
            peer,
            peer_interface,
        } => c.link(&vm, interface, Some((peer, peer_interface))),
        Op::Unlink { vm, interface } => c.link(&vm, interface, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn local_probe_supplies_first_request_and_never_switches_servers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pasiv.sock");
        assert!(Transport::try_local(path.clone()).is_none());
        let listener = UnixListener::bind(&path).unwrap();
        let transport = Transport::try_local(path.clone()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        fs::remove_file(path).unwrap();
        let api = Api {
            transport: transport.into(),
            namespace: qualify(None, "default").unwrap(),
        };
        drop(api.open("metrics", json!({})).unwrap());
        let request: Value = serde_cbor::from_reader(BufReader::new(peer)).unwrap();
        assert_eq!(
            request,
            json!({"op":"metrics","version":1,"namespace":"default"})
        );
        assert!(api.transport.stream(false).is_err());
    }
}

//! Broker API and transfer helpers shared with the CLI.
use anyhow::{Context, Result};
use clap::{Args, Subcommand, ValueEnum};
pub use pasiv_guest::*;
pub mod api;
pub mod transport;
pub mod tunnel;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{env, fs::File, io::Read, path::PathBuf, process::Command};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, ValueEnum, PartialEq, Default)]
pub enum Backend {
    #[default]
    Firecracker,
    CloudHypervisor,
}
impl Backend {
    pub fn exe(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::CloudHypervisor => "cloud-hypervisor",
        }
    }
}

#[derive(Clone, Copy, ValueEnum, PartialEq)]
pub enum InstanceKind {
    Vm,
    Image,
}

#[derive(Serialize, Deserialize)]
pub struct ExportHeader {
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotHeader>,
}
#[derive(Serialize, Deserialize)]
pub struct SnapshotHeader {
    pub settings: serde_json::Value,
    pub state: Vec<(String, u64)>,
}

#[derive(Clone, Args)]
pub struct Request {
    #[arg(long, env = "PASIV_SCOPE")]
    pub scope: Option<String>,
    #[arg(skip)]
    pub token: Option<String>,
    #[command(subcommand)]
    pub op: Op,
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum Op {
    /// Sign in using a browser on any device
    Login,
    /// Forget saved OAuth credentials for this broker
    Logout,
    /// Copy a VM or image into a frozen image in the selected scope
    #[command(name = "cp")]
    Copy {
        name: String,
        #[arg(short, long)]
        from: String,
        /// Save only the disk and boot settings
        #[arg(long)]
        #[serde(default)]
        fresh: bool,
        /// Publish in global, including saved memory
        #[arg(long)]
        #[serde(default)]
        public: bool,
        /// Retain the previous image by ID and move its name to this image
        #[arg(long)]
        #[serde(default)]
        replace: bool,
        /// Keep only the first SIZE bytes of a stopped VM's disk
        #[arg(long, value_parser = disk_size)]
        size: Option<u64>,
        // The importer supplies the disk's default command, including an
        // empty command for raw disks. Regular copies preserve the VM job.
        #[arg(skip)]
        import_command: Option<Vec<String>>,
        /// Source digest supplied by the creator
        #[arg(long, hide = true)]
        digest: Option<String>,
        /// Filesystem label for image listings
        #[arg(long, hide = true)]
        filesystem: Option<String>,
    },
    /// Build a disk in a temporary initrd VM from a file, registry or HTTPS URL
    #[serde(skip)]
    Import {
        name: String,
        source: String,
        /// Root filesystem for OCI imports (default: ext4)
        #[arg(long, value_enum, conflicts_with = "raw")]
        fs: Option<RootFs>,
        /// Import a local or HTTPS raw disk, including partitioned disks, at its original size
        #[arg(long, conflicts_with = "client_pull")]
        raw: bool,
        /// Pull with local Skopeo credentials and upload the resulting archive
        #[arg(long)]
        client_pull: bool,
        /// Publish this image in global
        #[arg(long)]
        public: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    /// Export a sparse raw disk or a directory with disk, settings and saved memory
    Export {
        image: String,
        #[serde(skip)]
        path: PathBuf,
    },
    /// Create a scope or join it using a scope key
    Scope {
        name: String,
        /// Fail if the scope does not exist
        #[arg(long)]
        #[serde(default)]
        join: bool,
        #[arg(long, env = "PASIV_INVITE", hide_env_values = true)]
        key: Option<String>,
    },
    /// Issue or revoke scope automation keys
    #[command(subcommand)]
    Key(KeyOp),
    /// Boot an existing VM or create one from a VM or image
    Run {
        name: String,
        /// Fail if the VM does not exist
        #[arg(long)]
        #[serde(default)]
        no_create: bool,
        /// Copy a VM or image, resuming saved execution when available
        #[arg(short, long)]
        from: Option<String>,
        /// Boot from disk without resuming execution
        #[arg(long, conflicts_with = "blank")]
        #[serde(default)]
        fresh: bool,
        /// Start with a sparse zero-filled disk (bytes or KiB, MiB, GiB, TiB)
        #[arg(long, requires = "initrd", conflicts_with = "from", value_parser = disk_size)]
        blank: Option<u64>,
        /// Boot a raw disk with Cloud Hypervisor firmware, detached without a guest agent
        #[arg(long)]
        #[serde(default)]
        uefi: bool,
        /// Boot with x86-64 UEFI, Hyper-V enlightenments and a private TPM 2.0
        #[arg(long)]
        #[serde(default)]
        windows: bool,
        /// Run a BusyBox shell or command in the initrd with the image disk unmounted
        #[arg(long, conflicts_with_all = ["uefi", "windows", "systemd"])]
        #[serde(default)]
        initrd: bool,
        /// Boot the installed Linux workload without systemd, initrd tools or firmware
        #[arg(long, conflicts_with_all = ["uefi", "windows", "systemd", "initrd"])]
        #[serde(default)]
        linux: bool,
        /// Defaults to Firecracker, or Cloud Hypervisor with UEFI
        #[arg(long, value_enum)]
        backend: Option<Backend>,
        /// Defaults to one CPU, or two with --windows
        #[arg(long)]
        cpus: Option<u16>,
        /// Boot RAM (MiB, KiB, GiB, TiB). Defaults to 512MiB, 2GiB with --initrd or 4GiB with --windows
        #[arg(long, value_parser = memory_mib)]
        memory: Option<u64>,
        /// Maximum RAM in the same units as --memory (defaults to host RAM rounded down)
        #[arg(long, value_parser = memory_mib)]
        max_memory: Option<u64>,
        /// Enable memory ballooning. Use --balloon=false to disable it
        #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        balloon: Option<bool>,
        /// Use direct firewalled networking instead of Relai
        #[arg(long)]
        #[serde(default)]
        online: bool,
        /// Use Relai with the saved policy (default for new VMs)
        #[arg(long, conflicts_with = "online")]
        #[serde(default)]
        relai: bool,
        /// Replace the Relai policy with TOML from FILE
        #[arg(long, value_name = "FILE", value_parser = read_toml, conflicts_with = "online")]
        relai_config: Option<String>,
        /// Replace this VM's Relai limits, logging and capture settings
        #[arg(long, value_name = "FILE", value_parser = read_toml)]
        relai_settings: Option<String>,
        #[arg(long)]
        #[serde(default)]
        systemd: bool,
        /// Run in the background. Use attach to connect later
        #[arg(short, long)]
        #[serde(default)]
        detach: bool,
        /// Allocate a terminal (Ctrl-P Ctrl-Q to detach). Use --tty=false to disable it
        #[arg(short, long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
        tty: Option<bool>,
        #[arg(last = true)]
        #[serde(default)]
        command: Vec<String>,
    },
    /// List VMs, images and scopes, or look inside a scope
    #[command(name = "ls")]
    List {
        #[arg(value_name = "vm|image|scope|SCOPE")]
        #[serde(skip)]
        filter: Option<String>,
        #[arg(long)]
        #[serde(skip)]
        json: bool,
    },
    /// Show a VM or image by name or ID
    Inspect {
        #[arg(value_name = "NAME")]
        vm: String,
    },
    /// Request a graceful shutdown and wait for the VM to exit
    Stop {
        vm: String,
        /// Seconds to wait before returning an error without forcing power off
        #[arg(long, default_value = "60")]
        timeout: std::num::NonZeroU16,
    },
    /// Immediately power off a VM without flushing guest writes
    Kill { vm: String },
    /// Delete a stopped VM or an owned image
    #[command(name = "rm")]
    Delete {
        #[arg(value_name = "NAME")]
        vm: String,
    },
    /// Forward a local socket or standard I/O to a VM port
    #[command(group(clap::ArgGroup::new("mode").required(true).args(["stdio", "listen"])))]
    Tunnel {
        vm: String,
        port: std::num::NonZeroU16,
        /// Use UDP instead of TCP
        #[arg(long)]
        #[serde(default)]
        udp: bool,
        /// Use stdin and stdout (UDP uses a two-byte big-endian length per packet)
        #[arg(long)]
        #[serde(default)]
        stdio: bool,
        /// Bind a local PORT (loopback) or IP:PORT
        #[arg(short, long, value_parser = tunnel::listen_addr)]
        #[serde(skip)]
        listen: Option<std::net::SocketAddr>,
    },
    /// Connect to the main workload (Ctrl-P Ctrl-Q to detach)
    Attach {
        vm: String,
        #[arg(skip)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume: Option<TerminalSession>,
    },
    /// Execute a command over vsock
    Exec {
        vm: String,
        #[arg(short, long)]
        #[serde(default)]
        tty: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Set networking for a VM, scope/NAME or the selected scope (scope)
    Network {
        #[arg(value_name = "TARGET")]
        vm: String,
        mode: Mode,
        /// Replace the Relai policy with TOML from FILE
        #[arg(long, value_name = "FILE", value_parser = read_toml)]
        config: Option<String>,
    },
    /// Attach, detach or trim VM disks
    #[command(subcommand)]
    Disk(DiskOp),
    /// Manage VM Relai settings and read network activity
    #[command(subcommand)]
    Relai(RelaiOp),
    /// Read host or VM memory and pressure counters
    Metrics { vm: Option<String> },
    /// Set total RAM or balloon inflation in MiB
    Resize {
        vm: String,
        mib: u64,
        #[arg(long)]
        #[serde(default)]
        balloon: bool,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
#[serde(tag = "action")]
pub enum RelaiOp {
    /// Show saved overrides and effective defaults
    Get {
        vm: String,
        /// Write the saved TOML overrides exactly as supplied
        #[arg(long)]
        #[serde(skip)]
        raw: bool,
    },
    /// Replace settings from TOML (use - for stdin, empty input restores defaults)
    Set {
        vm: String,
        #[arg(value_name = "FILE", value_parser = read_settings)]
        settings: String,
    },
    /// Show active settings, resource use and storage budgets
    Usage { vm: String },
    /// Write retained JSON Lines to stdout
    Logs {
        vm: String,
        #[arg(short, long)]
        #[serde(default)]
        follow: bool,
    },
    /// Write retained pcapng to stdout, including captured TLS secrets
    Pcap {
        vm: String,
        #[arg(short, long)]
        #[serde(default)]
        follow: bool,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
#[serde(tag = "action")]
pub enum DiskOp {
    /// Attach the donor VM's disk to the receiver while both VMs are stopped
    Attach {
        #[arg(value_name = "RECEIVER")]
        vm: String,
        donor: String,
    },
    /// Remove the secondary disk from a stopped VM
    Detach { vm: String },
    /// Reclaim unused primary disk blocks live or via an offline initrd boot
    Trim { vm: String },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
#[serde(tag = "action")]
pub enum KeyOp {
    Create,
    #[command(name = "ls")]
    List,
    Revoke {
        id: String,
    },
}
#[derive(Clone, Copy, Serialize, Deserialize, ValueEnum, PartialEq)]
pub enum Mode {
    Online,
    Relai,
}

fn read_settings(path: &str) -> std::io::Result<String> {
    if path == "-" {
        std::io::read_to_string(std::io::stdin().lock())
    } else {
        read_toml(path)
    }
}

fn read_toml(path: &str) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum RootFs {
    #[default]
    Ext4,
    Xfs,
}

pub fn sockets() -> PathBuf {
    env::var_os("PASIV_RUN")
        .map(PathBuf::from)
        .unwrap_or("/run/pasiv".into())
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
pub fn hash(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}
fn size_bytes(value: &str, default_shift: u32) -> Option<u64> {
    let (number, shift) = [("KiB", 10), ("MiB", 20), ("GiB", 30), ("TiB", 40)]
        .into_iter()
        .find_map(|(suffix, shift)| value.strip_suffix(suffix).map(|s| (s, shift)))
        .unwrap_or((value, default_shift));
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1 << shift))
}
fn memory_mib(value: &str) -> Result<u64, String> {
    size_bytes(value, 20)
        .filter(|&bytes| bytes > 0 && bytes.is_multiple_of(1 << 20))
        .map(|bytes| bytes >> 20)
        .ok_or_else(|| "expected a positive whole number of MiB, e.g. 512 or 2GiB".into())
}
fn disk_size(value: &str) -> Result<u64, String> {
    size_bytes(value, 0)
        .filter(|&n| valid_size(n))
        .ok_or_else(|| "expected a positive multiple of 512 bytes".into())
}
pub fn valid_size(n: u64) -> bool {
    n > 0 && n <= i64::MAX as u64 && n.is_multiple_of(512)
}

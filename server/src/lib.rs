//! Broker API and transfer helpers shared with the CLI.
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand, ValueEnum};
pub use pasiv_guest::*;
pub mod tunnel;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::File,
    io::{Read, Write},
    path::PathBuf,
    process::Command,
};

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

#[derive(Clone, Parser, Serialize, Deserialize)]
#[command(version, about = "Run isolated virtual machines")]
pub struct Request {
    #[arg(long, env = "PASIV_SCOPE")]
    pub scope: Option<String>,
    #[arg(skip)]
    pub token: Option<String>,
    #[command(subcommand)]
    pub op: Op,
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum Op {
    /// Sign in using a browser on any device
    Login,
    /// Forget saved OAuth credentials for this broker
    Logout,
    /// Manage OCI and raw disk images
    #[command(subcommand)]
    Image(ImageOp),
    /// Manage memberships, defaults and scope connectivity
    #[command(subcommand)]
    Scope(ScopeOp),
    /// Issue or revoke scope automation keys
    #[command(subcommand)]
    Key(KeyOp),
    /// Boot a new VM from an image or the scope default
    Run {
        name: String,
        #[arg(short, long)]
        image: Option<String>,
        /// Boot a raw disk with Cloud Hypervisor firmware, detached without a guest agent
        #[arg(long)]
        #[serde(default)]
        uefi: bool,
        /// Run a BusyBox shell or command in the initrd with the image disk unmounted
        #[arg(long, conflicts_with_all = ["uefi", "systemd"])]
        #[serde(default)]
        initrd: bool,
        #[arg(
            long,
            value_enum,
            default_value = "firecracker",
            default_value_if("uefi", "true", "cloud-hypervisor")
        )]
        backend: Backend,
        #[arg(long, default_value_t = 1)]
        cpus: u16,
        #[arg(long, default_value_t = 512)]
        memory: u64,
        /// Maximum RAM in MiB (default: host RAM, rounded down to a supported increment).
        #[arg(long)]
        max_memory: Option<u64>,
        #[arg(long)]
        balloon: bool,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        systemd: bool,
        #[arg(short, long)]
        detach: bool,
        #[arg(short, long)]
        tty: bool,
        #[arg(last = true)]
        command: Vec<String>,
    },
    List,
    /// Reclaim unused disk blocks while the VM runs
    Trim {
        vm: String,
    },
    Inspect {
        vm: String,
    },
    Start {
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
    Kill {
        vm: String,
    },
    Delete {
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
    /// Execute a command over vsock
    Exec {
        vm: String,
        #[arg(short, long)]
        tty: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Set the VM network preference
    Network {
        vm: String,
        mode: Mode,
    },
    /// Attach a stopped VM’s disk to another stopped VM
    Attach {
        vm: String,
        disk: String,
    },
    Detach {
        vm: String,
    },
    /// Save memory and disk or create a disk-only checkpoint
    #[command(subcommand)]
    Snapshot(SnapOp),
    /// Create a new VM from a snapshot
    Restore {
        snapshot: String,
        name: String,
    },
    /// Clone a running VM, preserving its backend
    Fork {
        vm: String,
        name: String,
        #[arg(long)]
        disk: bool,
    },
    /// Read host or VM memory and pressure counters
    Metrics {
        vm: Option<String>,
    },
    /// Set total RAM or balloon inflation in MiB
    Resize {
        vm: String,
        mib: u64,
        #[arg(long)]
        balloon: bool,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum ImageOp {
    /// Import a local file or have the server fetch docker:// or https:// (--raw)
    Import {
        name: String,
        source: String,
        /// Root filesystem for OCI imports (default: ext4)
        #[arg(long, visible_alias = "filesystem", value_enum, conflicts_with = "raw")]
        fs: Option<RootFs>,
        /// Import a local or HTTPS raw disk, including partitioned disks, at its original size
        #[arg(long, conflicts_with = "client_pull")]
        #[serde(default)]
        raw: bool,
        /// Pull with local Skopeo credentials and upload the resulting archive
        #[arg(long)]
        #[serde(default)]
        client_pull: bool,
        #[arg(long)]
        public: bool,
        #[arg(long)]
        digest: Option<String>,
    },
    /// Delete an image owned by this scope by name, ID or digest
    Delete {
        image: String,
    },
    Export {
        image: String,
        path: PathBuf,
    },
    List,
    Share {
        image: String,
        scope: String,
    },
    Default {
        image: String,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum ScopeOp {
    List,
    Create {
        name: String,
    },
    Join {
        #[arg(env = "PASIV_INVITE", hide_env_values = true)]
        invite: String,
    },
    Default {
        image: String,
    },
    Network {
        mode: Mode,
    },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum KeyOp {
    Create,
    List,
    Revoke { id: String },
}
#[derive(Clone, Subcommand, Serialize, Deserialize)]
pub enum SnapOp {
    Create {
        vm: String,
        name: String,
        #[arg(long)]
        disk: bool,
    },
    List,
    Delete {
        snapshot: String,
    },
}
#[derive(Clone, Copy, Serialize, Deserialize, ValueEnum, PartialEq)]
pub enum Mode {
    Online,
    Offline,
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
    let o = c.output()?;
    ensure!(
        o.status.success(),
        "{:?}: {}",
        c.get_program(),
        String::from_utf8_lossy(&o.stderr)
    );
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}
pub fn random(n: usize) -> Result<String> {
    let mut b = vec![0; n];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(hex::encode(b))
}
pub fn hash(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}
// Both ends must agree on whether a size and upload follow the request.
pub fn server_fetch(source: &str, raw: bool, client_pull: bool) -> Result<bool> {
    let registry = source.starts_with("docker://");
    ensure!(
        !client_pull || registry,
        "--client-pull requires a docker:// reference"
    );
    ensure!(
        !raw || !registry,
        "--raw requires a local disk file or HTTPS URL"
    );
    if source.starts_with("https://") {
        ensure!(raw, "HTTPS disk imports require --raw");
        return Ok(true);
    }
    ensure!(!source.starts_with("http://"), "disk URLs require HTTPS");
    Ok(registry && !client_pull)
}

pub fn check_raw_size(size: u64) -> Result<()> {
    ensure!(
        size > 0 && size.is_multiple_of(512),
        "raw disk size must be a positive multiple of 512 bytes"
    );
    Ok(())
}

// Keep zero-filled regions sparse, including a trailing hole. Only write new files.
pub fn copy_raw(
    mut input: impl Read,
    output: &mut File,
    size: u64,
    mut hash: Option<&mut Sha256>,
) -> Result<()> {
    use std::io::{Seek, SeekFrom};
    check_raw_size(size)?;
    let mut buf = [0u8; 65536];
    let mut left = size;
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        let chunk = &mut buf[..n];
        input.read_exact(chunk).context("short raw disk")?;
        if let Some(h) = &mut hash {
            h.update(&*chunk);
        }
        if chunk.iter().all(|&b| b == 0) {
            output.seek(SeekFrom::Current(n as i64))?;
        } else {
            output.write_all(chunk)?;
        }
        left -= n as u64;
    }
    output.set_len(size)?;
    Ok(())
}

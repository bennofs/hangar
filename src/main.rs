use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use pasiv::*;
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
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

mod auth;
mod catalog;
mod client;
mod images;
mod login;
mod metrics;
mod network;
mod runtime;
mod service;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, ValueEnum, PartialEq, Default)]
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

#[derive(Parser, Serialize, Deserialize)]
#[command(version, about = "Run isolated virtual machines")]
struct Request {
    #[arg(long, env = "PASIV_SCOPE")]
    scope: Option<String>,
    #[arg(skip)]
    token: Option<String>,
    #[command(subcommand)]
    op: Op,
}
#[derive(Subcommand, Serialize, Deserialize)]
enum Op {
    #[command(hide = true)]
    Serve,
    #[command(hide = true)]
    Unpack {
        fs: RootFs,
    },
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
    Stop {
        vm: String,
    },
    Delete {
        vm: String,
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
#[derive(Subcommand, Serialize, Deserialize)]
enum ImageOp {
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
#[derive(Subcommand, Serialize, Deserialize)]
enum ScopeOp {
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
#[derive(Subcommand, Serialize, Deserialize)]
enum KeyOp {
    Create,
    List,
    Revoke { id: String },
}
#[derive(Subcommand, Serialize, Deserialize)]
enum SnapOp {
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
enum Mode {
    Online,
    Offline,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
enum RootFs {
    #[default]
    Ext4,
    Xfs,
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct Image {
    id: String,
    name: String,
    scope: String,
    digest: String,
    public: bool,
    #[serde(default)]
    raw: bool,
    #[serde(default)]
    fs: RootFs,
    shares: Vec<String>,
    job: Job,
}
#[derive(Clone, Serialize, Deserialize, Default)]
struct Vm {
    id: String,
    name: String,
    scope: String,
    digest: String,
    job: Job,
    #[serde(default)]
    uefi: bool,
    backend: Backend,
    cpus: u16,
    memory: u64,
    max: u64,
    target: u64,
    balloon: Option<u64>,
    online: bool,
    slot: u32,
    uid: u32,
    #[serde(default)]
    pending: bool,
    #[serde(default)]
    detached: bool,
    running: bool,
    attached: Option<String>,
    resume: bool,
}
impl Vm {
    fn dir(&self) -> PathBuf {
        root().join(&self.id)
    }
    fn unit(&self) -> String {
        format!("pasiv-{}.service", self.id)
    }
    fn iface(&self) -> String {
        format!("pv{}", &self.id[..12])
    }
}
fn root() -> PathBuf {
    env::var_os("PASIV_ROOT")
        .map(PathBuf::from)
        .unwrap_or("/var/lib/pasiv".into())
}
fn sockets() -> PathBuf {
    env::var_os("PASIV_RUN")
        .map(PathBuf::from)
        .unwrap_or("/run/pasiv".into())
}
fn run(c: &mut Command) -> Result<String> {
    let o = c.output()?;
    ensure!(
        o.status.success(),
        "{:?}: {}",
        c.get_program(),
        String::from_utf8_lossy(&o.stderr)
    );
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}
fn random(n: usize) -> Result<String> {
    let mut b = vec![0; n];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(hex::encode(b))
}
fn main() -> Result<()> {
    let q = Request::parse();
    match q.op {
        Op::Login => login::login(),
        Op::Logout => login::logout(),
        Op::Serve => service::serve(),
        Op::Unpack { fs } => images::unpack(fs),
        _ => client::request(q),
    }
}

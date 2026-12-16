use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use pasiv_server::*;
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

#[cfg(feature = "fault-injection")]
mod faults;

// The production broker has no fault control path.
macro_rules! checkpoint {
    ($name:literal) => {
        #[cfg(feature = "fault-injection")]
        crate::faults::hit($name)?;
    };
}

mod auth;
mod catalog;
mod metrics;
mod network;
mod runtime;
mod service;

#[derive(Clone, Serialize, Deserialize, Default)]
struct Vm {
    // Catalog columns are separate from the saved machine settings.
    #[serde(skip)]
    frozen: bool,
    #[serde(skip)]
    fs: Option<String>,
    id: String,
    name: String,
    scope: String,
    digest: String,
    job: Job,
    uefi: bool,
    windows: bool,
    initrd: bool,
    backend: Backend,
    cpus: u16,
    memory: u64,
    max: u64,
    target: u64,
    balloon: Option<u64>,
    online: bool,
    #[serde(default)]
    relai_config: String,
    #[serde(default)]
    relai_settings: String,
    slot: u32,
    uid: u32,
    pending: bool,
    detached: bool,
    #[serde(default)]
    trash: bool,
    running: bool,
    #[serde(skip)]
    watch: Option<std::sync::Arc<runtime::Watch>>,
    attached: Option<String>,
    resume: bool,
}
impl Vm {
    fn mark_stopped(&mut self) {
        self.running = false;
        self.watch = None;
        self.uid = 0;
    }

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
#[derive(Parser)]
#[command(version, about = "Pasiv VM broker")]
struct Daemon {
    /// Additional HTTP listen address (repeatable)
    #[arg(long)]
    listen: Vec<std::net::SocketAddr>,
    #[command(subcommand)]
    worker: Option<Worker>,
}
#[derive(clap::Subcommand)]
enum Worker {
    #[command(hide = true)]
    Router { slot: u32 },
    #[command(hide = true)]
    Relai {
        slot: u32,
        ip: PathBuf,
        relai: PathBuf,
    },
}
fn main() -> Result<()> {
    let daemon = Daemon::parse();
    match daemon.worker {
        None => service::serve(daemon.listen),
        Some(Worker::Router { slot }) => network::advertisements::serve(slot),
        Some(Worker::Relai { slot, ip, relai }) => network::relai::serve(slot, ip, relai),
    }
}

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, ValueEnum};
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
mod images;
mod metrics;
mod network;
mod runtime;
mod service;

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
    #[serde(default)]
    initrd: bool,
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
    #[command(subcommand)]
    worker: Option<Worker>,
}
#[derive(clap::Subcommand)]
enum Worker {
    #[command(hide = true)]
    Unpack { fs: RootFs },
    #[command(hide = true)]
    Router {
        slot: u32,
        #[arg(long)]
        online: bool,
    },
}
fn main() -> Result<()> {
    match Daemon::parse().worker {
        None => service::serve(),
        Some(Worker::Unpack { fs }) => images::unpack(fs),
        Some(Worker::Router { slot, online }) => network::advertisements::serve(slot, online),
    }
}

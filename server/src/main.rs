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

// Only log static context and typed system diagnostics. Arbitrary error
// messages can contain policy source, guest data or request parameters.
fn diagnostic(error: &anyhow::Error) -> String {
    let stage = error
        .downcast_ref::<&'static str>()
        .copied()
        .unwrap_or("operation failed");
    if let Some(status) = error.downcast_ref::<std::process::ExitStatus>() {
        format!("{stage} ({status})")
    } else if let Some(code) = error
        .downcast_ref::<std::io::Error>()
        .and_then(|e| e.raw_os_error())
    {
        format!("{stage} ({})", std::io::Error::from_raw_os_error(code))
    } else if let Some(code) = error.downcast_ref::<hyper::StatusCode>() {
        format!("{stage} (HTTP {code})")
    } else if let Some(errno) = error.downcast_ref::<rustix::io::Errno>() {
        format!("{stage} ({errno})")
    } else if let Some(e) = error.downcast_ref::<rusqlite::Error>() {
        format!("{stage} (SQLite {:?})", e.sqlite_error_code())
    } else if let Some(e) = error.downcast_ref::<serde_json::Error>() {
        format!("{stage} (JSON line {} column {})", e.line(), e.column())
    } else {
        stage.to_owned()
    }
}

#[derive(Debug)]
struct UnitFailure(String);

impl std::fmt::Display for UnitFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unit {0} (see journalctl -b -u {0})", self.0)
    }
}

// Units are derived exclusively from broker-generated instance IDs.
fn start_unit(cmd: &mut Command, unit: &str, role: &'static str) -> Result<()> {
    checkpoint!("unit.start");
    #[cfg(feature = "fault-injection")]
    let result = faults::start_unit(cmd);
    #[cfg(not(feature = "fault-injection"))]
    let result = run(cmd);
    result.context(role).map_err(|e| {
        eprintln!("pasivd: unit={unit} {}", diagnostic(&e));
        e.context(UnitFailure(unit.to_owned()))
    })?;
    checkpoint!("unit.started");
    Ok(())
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
    #[serde(flatten)]
    machine: Machine,
    #[serde(flatten)]
    live: Runtime,
    slot: u32,
    pending: bool,
    detached: bool,
    #[serde(default)]
    boot_id: String,
    #[serde(default)]
    trash: bool,
    attached: Option<String>,
    resume: bool,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Runtime {
    uid: u32,
    running: bool,
    #[serde(skip)]
    watch: Option<std::sync::Arc<runtime::Watch>>,
    // Recomputed during recovery. Reserve the disk until teardown succeeds.
    #[serde(skip)]
    cleanup_required: bool,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Machine {
    #[serde(flatten)]
    boot: Boot,
    backend: Backend,
    cpus: u16,
    memory: u64,
    max: u64,
    target: u64,
    balloon: Option<u64>,
    #[serde(flatten)]
    network: Network,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Network {
    online: bool,
    #[serde(default)]
    relai_config: String,
    #[serde(default)]
    relai_settings: String,
}

impl Network {
    fn direct(&self, scope_relai: bool) -> bool {
        self.online && !scope_relai
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
enum BootMode {
    #[default]
    Linux,
    Systemd,
    Initrd,
    Uefi,
    Windows,
}
impl BootMode {
    fn requested(
        linux: bool,
        systemd: bool,
        initrd: bool,
        uefi: bool,
        windows: bool,
    ) -> Result<Option<Self>> {
        let mut selected = [
            linux.then_some(Self::Linux),
            systemd.then_some(Self::Systemd),
            initrd.then_some(Self::Initrd),
            (uefi && !windows).then_some(Self::Uefi),
            windows.then_some(Self::Windows),
        ]
        .into_iter()
        .flatten();
        let mode = selected.next();
        ensure!(selected.next().is_none(), "conflicting boot modes");
        Ok(mode)
    }
    // Linux and systemd use the same hardware defaults.
    fn machine_defaults(self) -> Self {
        match self {
            Self::Systemd => Self::Linux,
            other => other,
        }
    }
    fn firmware(self) -> bool {
        matches!(self, Self::Uefi | Self::Windows)
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(try_from = "SavedBoot", into = "SavedBoot")]
struct Boot {
    mode: BootMode,
    tty: bool,
    args: Vec<String>,
}
impl Boot {
    fn job(&self) -> Job {
        Job {
            init: self.mode == BootMode::Systemd,
            tty: self.tty,
            args: self.args.clone(),
        }
    }
}

// Catalog and inspect retain the original flat flags and guest job shape.
#[derive(Serialize, Deserialize)]
struct SavedBoot {
    job: Job,
    uefi: bool,
    windows: bool,
    initrd: bool,
}
impl TryFrom<SavedBoot> for Boot {
    type Error = anyhow::Error;
    fn try_from(b: SavedBoot) -> Result<Self> {
        Ok(Self {
            mode: BootMode::requested(false, b.job.init, b.initrd, b.uefi, b.windows)?
                .unwrap_or_default(),
            args: b.job.args,
            tty: b.job.tty,
        })
    }
}
impl From<Boot> for SavedBoot {
    fn from(b: Boot) -> Self {
        Self {
            job: b.job(),
            uefi: b.mode.firmware(),
            windows: b.mode == BootMode::Windows,
            initrd: b.mode == BootMode::Initrd,
        }
    }
}
enum Start {
    Cold { detach: bool },
    Restore(PathBuf),
}

impl Vm {
    fn state(&self) -> &'static str {
        if self.live.cleanup_required {
            "cleanup-required"
        } else if self.live.running {
            "running"
        } else {
            "stopped"
        }
    }

    fn check_cleanup(&self) -> Result<()> {
        ensure!(
            !self.live.cleanup_required,
            "VM cleanup incomplete. Retry pasiv kill {}",
            self.id
        );
        Ok(())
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
    /// Atomically reload incoming rules for all VMs
    ReloadFirewall,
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
        Some(Worker::ReloadFirewall) => network::reload_firewall(),
        Some(Worker::Router { slot }) => network::advertisements::serve(slot),
        Some(Worker::Relai { slot, ip, relai }) => network::relai::serve(slot, ip, relai),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_unit_failure_identifies_the_unit_and_its_journal() {
        let e = start_unit(
            &mut Command::new("false"),
            "pasiv-test.service",
            "starting Relai",
        )
        .unwrap_err();
        assert!(e.is::<UnitFailure>());
        let message = format!("{e:#}");
        assert!(message.contains("journalctl -b -u pasiv-test.service"));
        assert!(message.contains("starting Relai: false failed: exit status: 1"));
    }

    #[test]
    fn command_failure_keeps_status_and_separates_private_details() {
        for script in ["exit 42", "echo private-policy >&2; exit 42"] {
            let error = run(Command::new("sh").args(["-c", script, "private-argument"]))
                .context("checking policy")
                .unwrap_err();
            let reply = format!("{error:#}");
            assert!(reply.contains("sh failed") && reply.contains("exit status: 42"));
            assert!(!reply.contains("private-argument"));
            assert_eq!(reply.contains("private-policy"), script.contains("echo"));
            assert_eq!(diagnostic(&error), "checking policy (exit status: 42)");
        }
        let error = run(&mut Command::new("/nonexistent/pasiv-helper")).unwrap_err();
        assert!(format!("{error:#}").contains("/nonexistent/pasiv-helper"));
        assert!(diagnostic(&error).contains("os error 2"));
    }
}

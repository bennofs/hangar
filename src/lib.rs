use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
pub mod catalog;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    #[default]
    Gvisor,
    Firecracker,
    CloudHypervisor,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Container,
    System,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotMode {
    #[default]
    Disk,
    MemoryDisk,
}
fn parse_memory(value: &str) -> Result<u32, String> {
    let value = value.to_ascii_uppercase();
    let (number, scale) = match value.strip_suffix('G') {
        Some(n) => (n, 1024),
        None => (value.strip_suffix('M').unwrap_or(&value), 1),
    };
    number
        .parse::<u32>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .ok_or_else(|| "expected whole MiB or GiB, e.g. 512M or 2G".into())
}

#[derive(Clone, Debug, Default, clap::Args, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Start {
    pub name: Option<String>,
    #[arg(long)]
    pub image: Option<String>,
    #[arg(long)]
    pub backend: Option<Backend>,
    #[arg(long)]
    pub mode: Option<Mode>,
    #[arg(long)]
    pub disk: Option<String>,
    /// RAM in MiB, or use M/G suffixes (e.g. 512M, 2G).
    #[arg(long = "memory", value_parser = parse_memory)]
    pub memory_mib: Option<u32>,
    /// Whole CPUs.
    #[arg(long)]
    pub cpus: Option<u32>,
    /// Start with network access disabled.
    #[arg(long)]
    pub offline: bool,
    #[arg(last = true)]
    pub command: Vec<String>,
}
#[derive(Subcommand, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Whoami,
    List,
    /// Report host filesystem usage. Sync first for accurate measurements.
    Usage {
        #[arg(long)]
        #[serde(default)]
        sync: bool,
    },
    #[command(skip)]
    CreateScope {
        name: String,
    },
    #[command(skip)]
    OfflineScope {
        name: Option<String>,
    },
    #[command(skip)]
    Join {
        key: String,
    },
    #[command(skip)]
    Key {
        name: Option<String>,
    },
    #[command(skip)]
    Default {
        image: String,
    },
    #[command(skip)]
    Images,
    #[command(skip)]
    Share {
        image: String,
        scope: String,
    },
    #[command(skip)]
    Import {
        source: String,
        name: Option<String>,
        public: Option<bool>,
    },
    Start(Start),
    Inspect {
        name: String,
    },
    Stop {
        name: String,
        #[arg(skip)]
        expected_id: Option<String>,
    },
    Delete {
        #[arg(required = true)]
        names: Vec<String>,
    },
    Snapshot {
        name: String,
        snapshot: String,
        #[arg(long, default_value = "disk")]
        mode: SnapshotMode,
    },
    Restore {
        snapshot: String,
        #[arg(long)]
        name: String,
        /// RAM in MiB, or use M/G suffixes (e.g. 512M, 2G).
        #[arg(long = "memory", value_parser = parse_memory)]
        memory_mib: Option<u32>,
        /// Whole CPUs.
        #[arg(long)]
        cpus: Option<u32>,
        /// Restore with network access disabled.
        #[arg(long)]
        #[serde(default)]
        offline: bool,
    },
    #[command(skip)]
    Open {
        name: String,
        launch_id: Option<String>,
        command: Vec<String>,
    },
    #[command(skip)]
    Exchange {
        session: String,
        input: Vec<u8>,
        rows: u16,
        cols: u16,
    },
    #[command(skip)]
    Close {
        session: String,
    },
}
#[derive(Serialize, Deserialize, Default)]
pub struct Frame {
    pub input: Vec<u8>,
    pub rows: u16,
    pub cols: u16,
}
#[derive(Serialize, Deserialize, Default)]
pub struct Output {
    pub output: Vec<u8>,
    pub exit: Option<i32>,
}
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Workload {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub user: String,
}
/// Linux memory PSI averages over the last ten seconds, in percent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryPsi {
    pub some: f64,
    pub full: f64,
}

impl MemoryPsi {
    pub fn parse(text: &str) -> Option<Self> {
        let avg = |prefix| {
            text.lines()
                .find_map(|line| line.strip_prefix(prefix))?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        };
        Self {
            some: avg("some avg10=")?,
            full: avg("full avg10=")?,
        }
        .validated()
    }

    pub fn validated(self) -> Option<Self> {
        (self.full >= 0.0 && self.full <= self.some && self.some <= 100.0).then_some(self)
    }
}

#[derive(Serialize, Deserialize)]
pub enum Guest {
    MemoryPressure,
    Quiesce,
    Boot(Workload, bool),
    Ping,
    Shell(Vec<String>),
    Network(Vec<String>),
    Sync,
}

pub fn send<T: Serialize>(s: &mut impl std::io::Write, v: &T) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(v)?;
    s.write_all(&(bytes.len() as u32).to_be_bytes())?;
    s.write_all(&bytes)
}
pub fn receive<T: serde::de::DeserializeOwned>(s: &mut impl std::io::Read) -> std::io::Result<T> {
    let mut n = [0; 4];
    s.read_exact(&mut n)?;
    let n = u32::from_be_bytes(n) as usize;
    if n > 1024 * 1024 {
        return Err(std::io::Error::other("frame too large"));
    }
    let mut bytes = vec![0; n];
    s.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(feature = "http")]
pub const LOCAL_SESSION: &str = "/run/pasiv/session";

#[cfg(feature = "http")]
#[derive(Serialize, Deserialize, Default)]
pub struct Login {
    pub url: String,
    pub token: String,
    pub scope: Option<String>,
}

#[cfg(feature = "http")]
pub fn check_endpoint(endpoint: &str) -> anyhow::Result<()> {
    let url = url::Url::parse(endpoint)?;
    anyhow::ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.host().is_some()
            && (url.scheme() == "https"
                || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1"))),
        "use HTTPS or loopback"
    );
    Ok(())
}

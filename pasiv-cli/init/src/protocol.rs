use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Job {
    pub args: Vec<String>,
    pub tty: bool,
}
#[derive(Serialize, Deserialize)]
pub enum Guest {
    Run(Job),
    Main(Job),
    Attach,
}
#[derive(Serialize, Deserialize)]
pub enum Frame {
    Data(#[serde(with = "serde_bytes")] Vec<u8>),
    Error(#[serde(with = "serde_bytes")] Vec<u8>),
    Eof,
    Attached(bool),
    Detach,
    Detached,
    Interrupt,
    Size(u16, u16),
    Exit(i32),
    ShellExit(i32),
}
pub const PORT: u32 = 1025;

/// Workload settings live on the guest disk, outside the broker protocol.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Defaults {
    /// Optional wrapper for both default and explicit guest commands.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entrypoint: Vec<String>,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub dir: String,
    pub user: String,
}
pub const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

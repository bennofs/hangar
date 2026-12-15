//! Only shared contract between the client, broker and guest.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Read, Write};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Job {
    pub args: Vec<String>,
    pub tty: bool,
    pub init: bool,
}
/// Workload settings live on the guest disk, outside the broker protocol.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Defaults {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub dir: String,
    pub user: String,
}
pub const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Serialize, Deserialize)]
pub enum Guest {
    Run(Job),
    Launch(Job),
    Trim,
    Identity(String, [String; 4], bool),
    Routes(Option<[String; 2]>),
    Sync,
    Poweroff,
    Metrics,
    Systemd,
}
#[derive(Serialize, Deserialize)]
pub enum Frame {
    /// Exactly this many binary stdin bytes follow the frame header.
    Input(u32),
    Data(Vec<u8>),
    Error(Vec<u8>),
    Eof,
    Interrupt,
    Size(u16, u16),
    Exit(i32),
}
pub fn send(mut w: impl Write, msg: &impl Serialize) -> Result<()> {
    let mut b = serde_json::to_vec(msg)?;
    b.push(10);
    w.write_all(&b)?;
    Ok(())
}
pub fn recv<T: serde::de::DeserializeOwned>(r: &mut impl BufRead) -> Result<T> {
    let mut buf = vec![];
    r.take(4 << 20).read_until(10, &mut buf)?;
    ensure!(buf.last() == Some(&10), "incomplete or oversized message");
    Ok(serde_json::from_slice(&buf)?)
}
pub fn cvt(n: i32) -> std::io::Result<i32> {
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n)
    }
}

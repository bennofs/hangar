//! Only shared contract between the client, broker and guest.
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Read, Write};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Job {
    pub args: Vec<String>,
    pub tty: bool,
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
    Attach,
    Identity(String, [String; 4], u8),
    Sync,
    OfflineMemory(u64),
    Poweroff,
    Metrics,
    Status,
    Systemd,
}
#[derive(Serialize, Deserialize)]
pub enum Frame {
    Data(Vec<u8>),
    Error(Vec<u8>),
    Eof,
    Attached(bool),
    Detach,
    Detached,
    Interrupt,
    Size(u16, u16),
    Exit(i32),
    ShellExit(i32),
}
pub fn send(mut w: impl Write, msg: &impl Serialize) -> Result<()> {
    w.write_all(&serde_cbor::to_vec(msg)?)?;
    Ok(())
}

pub fn recv<T: serde::de::DeserializeOwned>(r: &mut impl BufRead) -> Result<T> {
    recv_limited(r, 4 << 20)
}

// Deserialize exactly one item. Keep the buffered reader across calls so
// bytes from the next item survive read-ahead. Limit each item independently.
pub fn recv_limited<T: serde::de::DeserializeOwned>(r: &mut impl BufRead, limit: u64) -> Result<T> {
    let mut decoder = serde_cbor::Deserializer::from_reader(r.take(limit));
    Ok(T::deserialize(&mut decoder)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn sequence_items_have_independent_limits() -> Result<()> {
        let mut bytes = vec![];
        send(&mut bytes, &"abc")?;
        send(&mut bytes, &42)?;
        assert_eq!(bytes, b"\x63abc\x18\x2a");
        for capacity in [1, 64] {
            let mut r = BufReader::with_capacity(capacity, bytes.as_slice());
            assert_eq!(recv_limited::<String>(&mut r, 4)?, "abc");
            assert_eq!(recv_limited::<u8>(&mut r, 2)?, 42);
        }
        assert!(recv_limited::<String>(&mut bytes.as_slice(), 3).is_err());
        Ok(())
    }
}

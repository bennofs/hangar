//! Only shared contract between the broker and guest.
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const EXIT_PORT: u16 = 1028;
pub const SESSION_PORT: u32 = 1025;
// A separate pre-disk listener accepts only this message, never workload RPCs.
pub const BOOT_PORT: u32 = 1026;
pub const BOOT_READY: &str = "pasiv: waiting for boot identity";
pub const RESTORE_PIPE: &str = "/run/pasiv-restore";
// Linux guarantees atomic single-call FIFO writes up to PIPE_BUF (4096 bytes).
pub const RESTORE_DATA_LIMIT: usize = 4096;
#[derive(Serialize, Deserialize)]
pub struct BootIdentity {
    pub seed: String,
    pub realtime: std::time::Duration,
    pub init: Option<ImageInit>,
}

#[derive(Serialize, Deserialize)]
pub struct ImageInit {
    pub args: Vec<String>,
    pub exec: bool,
    pub tty: bool,
}

#[derive(Serialize, Deserialize)]
pub enum Uplink {
    Offline,
    Host {
        guest_v4: Ipv4Addr,
        gateway_v4: Ipv4Addr,
        bits: u8,
        guest_v6: Ipv6Addr,
    },
    Peer,
    Trunk,
}

#[derive(Serialize, Deserialize)]
pub enum Guest {
    Identity(
        String,
        Vec<String>,
        Option<(String, std::time::Duration)>,
        Option<serde_bytes::ByteBuf>,
    ),
    Uplink(Uplink),
    Sync,
    PmemScan(bool),
    PmemRemove(String),
    OfflineMemory(u64),
    Poweroff,
    Metrics,
    Ready,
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

// Host and guest markers live in different filesystems. Only the caller
// that removes a matching marker can trigger its one-shot fault.
#[cfg(feature = "fault-injection")]
pub fn inject_fault(path: &std::path::Path, point: &str) -> Result<()> {
    let Ok(value) = std::fs::read_to_string(path) else {
        return Ok(());
    };
    let value = value.trim();
    let crash = value.strip_prefix("crash:") == Some(point);
    let cold = value.strip_prefix("cold:") == Some(point);
    if value != point && !crash && !cold {
        return Ok(());
    }
    if let Err(e) = std::fs::remove_file(path) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(e.into());
    }
    // PID 1 may exit before it can reply. Leave an observable receipt on
    // the serial console, outside the lifetime of the guest.
    if path == std::path::Path::new("/run/pasiv-fault") {
        println!("pasiv-fault: {value}");
    }
    if cold {
        // Skip cleanup like a crash, but leave the supervisor down under
        // Restart=on-failure so broker startup must discover its work.
        std::process::exit(0);
    }
    if crash {
        std::process::exit(86);
    }
    anyhow::bail!("injected {point}")
}

// Return the guard only after checking the guest fault marker.
#[macro_export]
macro_rules! guest_lock {
    ($lock:expr, $point:literal) => {{
        let guard = $lock;
        #[cfg(feature = "fault-injection")]
        $crate::inject_fault(std::path::Path::new("/run/pasiv-fault"), $point)?;
        guard
    }};
    ($lock:expr, $point:literal, $on_error:expr) => {{
        let guard = $lock;
        #[cfg(feature = "fault-injection")]
        if $crate::inject_fault(std::path::Path::new("/run/pasiv-fault"), $point).is_err() {
            $on_error
        }
        guard
    }};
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

    #[test]
    fn data_and_error_frames_encode_as_cbor_byte_strings() -> Result<()> {
        for (frame, key) in [
            (Frame::Data(vec![0, 10, 255]), "Data"),
            (Frame::Error(vec![1, 2, 3]), "Error"),
        ] {
            let mut bytes = vec![];
            send(&mut bytes, &frame)?;
            // 1-entry map (0xa1), text key, then value byte string (major type 2).
            let key_bytes = serde_cbor::to_vec(&key)?;
            assert_eq!(bytes[0], 0xa1);
            assert_eq!(&bytes[1..1 + key_bytes.len()], key_bytes.as_slice());
            let value_tag = bytes[1 + key_bytes.len()];
            assert_eq!(value_tag >> 5, 2, "{key} value must be CBOR major type 2");
        }
        Ok(())
    }

    #[test]
    fn identity_restore_data_encodes_as_cbor_bytes() -> Result<()> {
        let mut bytes = vec![];
        send(
            &mut bytes,
            &Guest::Identity(
                "p-1".into(),
                vec![],
                None,
                Some(serde_bytes::ByteBuf::from(vec![0, 1, 255])),
            ),
        )?;
        let decoded: Guest = recv(&mut BufReader::new(bytes.as_slice()))?;
        match decoded {
            Guest::Identity(_, _, None, Some(data)) => assert_eq!(data.as_ref(), &[0, 1, 255]),
            _ => anyhow::bail!("unexpected decoded variant"),
        }
        Ok(())
    }
}

//! Private integration socket. Readers never hold the journal lock during
//! decompression or socket writes, including when a client stops reading.
use super::{Audit, export_batch};
use anyhow::{Result, ensure};
use nix::sys::socket::{MsgFlags, recv};
use std::{
    collections::HashMap,
    fs,
    io::Read,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::Duration,
};

type UsageRequest = mpsc::Sender<serde_json::Value>;

pub fn listen(path: &Path, audit: Audit, pcap_dir: String) -> Result<mpsc::Receiver<UsageRequest>> {
    let (tx, rx) = mpsc::sync_channel(16);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    thread::Builder::new().spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                thread::sleep(Duration::from_millis(200));
                continue;
            };
            let audit = audit.clone();
            let tx = tx.clone();
            let dir = PathBuf::from(&pcap_dir);
            let _ = thread::Builder::new().spawn(move || {
                let _ = serve(stream, &audit, dir, tx);
            });
        }
    })?;
    Ok(rx)
}

// Scan outside both the packet loop and the journal lock. Compressed files
// can occupy substantially more blocks than their budgeted lengths.
fn storage(dir: &Path, ext: &str, stats: &mut serde_json::Value) -> Result<()> {
    let mut disk = 0;
    let mut used = 0;
    if dir.try_exists()? {
        super::visit_files(dir, ext, |_, meta| {
            disk += meta.blocks() * 512;
            used += meta.len();
            Ok(())
        })?;
    }
    stats["disk_bytes"] = disk.into();
    if stats["used_bytes"].is_null() {
        // Disabled capture has no live store, but may have retained segments.
        stats["used_bytes"] = used.into();
    }
    Ok(())
}

fn serve(
    mut stream: UnixStream,
    audit: &Audit,
    pcap_dir: PathBuf,
    usage: mpsc::SyncSender<UsageRequest>,
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut request = [0; 2];
    stream.read_exact(&mut request)?;
    // Two bytes: logs (0), pcapng (1) or usage (2), then a follow flag.
    let [kind, mode] = request;
    let log_dir = audit.lock().unwrap().logs.directory.clone();
    if kind == 2 {
        let (reply, result) = mpsc::channel();
        usage.try_send(reply)?;
        let mut stats = result.recv_timeout(Duration::from_secs(3))?;
        storage(&log_dir, "logz", &mut stats["log"])?;
        storage(&pcap_dir, "pcapz", &mut stats["pcap"])?;
        serde_json::to_writer(stream, &stats)?;
        return Ok(());
    }
    ensure!(kind <= 1 && mode <= 1, "invalid audit request");
    let pcap = kind == 1;
    let dir = if pcap { pcap_dir } else { log_dir };
    let mut offsets = HashMap::new();
    loop {
        {
            let mut journal = audit.lock().unwrap();
            if pcap {
                if let Some(c) = &mut journal.capture {
                    c.tick()?;
                }
            } else {
                journal.flush_logs(true)?;
            }
        }
        if !pcap || dir.exists() {
            export_batch(&dir, pcap, "", &mut offsets, &mut stream)?;
        }
        if mode == 0 {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
        // Notice a disconnected follower even when no events arrive.
        if !matches!(
            recv(stream.as_raw_fd(), &mut [0], MsgFlags::MSG_DONTWAIT),
            Err(nix::errno::Errno::EAGAIN)
        ) {
            return Ok(());
        }
    }
}

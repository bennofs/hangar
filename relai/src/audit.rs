//! Metadata and packet capture reserve space independently before accepting
//! events. Both must have capacity for forwarding to continue.
mod capture;
pub mod live;
use crate::policy::{Config, Log, Pcap};
use anyhow::{Result, ensure};
use capture::Capture;
use ruzstd::{
    decoding::StreamingDecoder,
    encoding::{CompressionLevel, compress_to_vec},
};
use serde::Serialize;
use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

pub type Audit = Arc<Mutex<Journal>>;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}
#[derive(Hash, Eq, PartialEq, Clone, Serialize, Debug)]
pub struct Event {
    pub direction: &'static str,
    pub protocol: String,
    pub peer: String,
    pub port: u16,
    pub route: String,
    pub decision: &'static str,
    pub outcome: &'static str,
    pub reason: String,
    pub method: String,
    pub path: String,
}
impl Event {
    pub fn new(k: crate::wire::Key, inbound: bool) -> Self {
        Self {
            direction: if inbound { "inbound" } else { "outbound" },
            protocol: match k.2 {
                6 => "TCP",
                17 => "UDP",
                _ => "ICMP",
            }
            .into(),
            peer: k.1.ip().to_string(),
            port: k.1.port(),
            route: "pass".into(),
            decision: "allow",
            outcome: "forwarded",
            reason: String::new(),
            method: String::new(),
            path: String::new(),
        }
    }
    pub fn deny(mut self, reason: &str) -> Self {
        self.decision = "deny";
        self.outcome = "dropped";
        self.reason = reason.into();
        self
    }
}
#[derive(Serialize)]
struct Record {
    #[serde(flatten)]
    event: Event,
    first: u64,
    last: u64,
    attempts: u64,
    packets: [u64; 2],
    bytes: [u64; 2],
}
struct Slot {
    file: File,
    path: PathBuf,
    size: u64,
}
struct Pending {
    slot: Slot,
    rec: Record,
}
pub struct Journal {
    cfg: Log,
    logs: Store,
    capture: Option<Capture>,
    pending: HashMap<Event, Pending>,
    stopped: bool,
}
struct Store {
    directory: PathBuf,
    budget: u64,
    retention_secs: u64,
    used: u64,
    serial: u64,
    closed: VecDeque<(u64, PathBuf, u64)>,
    blocked: Option<u64>,
}
fn visit_files(
    dir: &Path,
    ext: &str,
    mut visit: impl FnMut(PathBuf, fs::Metadata) -> Result<()>,
) -> Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        if p.extension().and_then(|v| v.to_str()) != Some(ext) {
            continue;
        }
        if p.file_stem()
            .and_then(|v| v.to_str())
            .and_then(|s| s.parse::<u64>().ok())
            .is_none()
        {
            continue;
        }
        let m = match e.metadata() {
            // Rotation may reclaim a file during a live directory scan.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        if !m.is_file() {
            continue;
        }
        visit(p, m)?;
    }
    Ok(())
}
fn files(dir: &Path, ext: &str) -> Result<Vec<(u64, PathBuf, u64)>> {
    let mut entries = vec![];
    visit_files(dir, ext, |path, m| {
        entries.push((
            m.modified()?.duration_since(UNIX_EPOCH)?.as_micros() as u64,
            path,
            m.len(),
        ));
        Ok(())
    })?;
    Ok(entries)
}
impl Store {
    fn open(directory: &str, budget: u64, retention_secs: u64, ext: &str) -> Result<Self> {
        let dir = Path::new(directory);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        ensure!(
            meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
            "log directory must be private (0700)"
        );
        let mut closed = files(dir, ext)?;
        closed.sort();
        let used = closed.iter().map(|t| t.2).sum();
        Ok(Self {
            directory: dir.to_owned(),
            budget,
            retention_secs,
            used,
            serial: now(),
            closed: closed.into(),
            blocked: None,
        })
    }
    fn configure(&mut self, budget: u64, retention_secs: u64) {
        self.budget = budget;
        self.retention_secs = retention_secs;
        // A pending reservation is retried on the next journal tick.
    }
    fn reclaim(&mut self) -> Result<()> {
        let Some((t, p, size)) = self.closed.front() else {
            anyhow::bail!("no reclaimable log space")
        };
        ensure!(
            now().saturating_sub(*t) / 1_000_000 >= self.retention_secs,
            "retention protects oldest log"
        );
        fs::remove_file(p)?;
        self.used -= size;
        self.closed.pop_front();
        Ok(())
    }
    fn retry(&mut self) -> Result<()> {
        if let Some(size) = self.blocked
            && let Ok(probe) = self.allocate(size, "probe")
        {
            fs::remove_file(probe.path)?;
            self.used -= probe.size;
            self.blocked = None;
        }
        Ok(())
    }
    fn reserve(&mut self, size: u64, ext: &str) -> Result<Slot> {
        let r = self.allocate(size, ext);
        if r.is_err() {
            self.blocked = Some(size.min(self.budget).max(1))
        }
        r
    }
    fn make_room(&mut self, size: u64) -> Result<()> {
        ensure!(size <= self.budget, "record exceeds log budget");
        while self.used > self.budget - size {
            self.reclaim()?
        }
        Ok(())
    }
    fn allocate(&mut self, size: u64, ext: &str) -> Result<Slot> {
        self.make_room(size)?;
        self.serial = now().max(self.serial + 1);
        let path = self.directory.join(format!("{:020}.{ext}", self.serial));
        loop {
            let result = (|| -> io::Result<File> {
                let f = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)?;
                if let Err(e) =
                    rustix::fs::fallocate(&f, rustix::fs::FallocateFlags::empty(), 0, size)
                {
                    fs::remove_file(&path)?;
                    return Err(e.into());
                }
                Ok(f)
            })();
            match result {
                Ok(file) => {
                    self.used += size;
                    return Ok(Slot { file, path, size });
                }
                Err(e) if e.raw_os_error() == Some(nix::libc::ENOSPC) => self.reclaim()?,
                Err(e) => return Err(e.into()),
            }
        }
    }
    fn append(&mut self, s: &mut Slot, offset: u64, b: &[u8]) -> Result<()> {
        let z = compress_to_vec(b, CompressionLevel::Fastest);
        let len = offset + z.len() as u64;
        ensure!(len <= s.size, "reservation exhausted");
        s.file.write_all(&z)?;
        s.file.set_len(len)?;
        self.used -= s.size - len;
        s.size = len;
        Ok(())
    }
    fn seal(&mut self, s: Slot) {
        self.closed.push_back((now(), s.path, s.size));
    }
    fn finish(&mut self, mut s: Slot, b: &[u8]) -> Result<()> {
        self.append(&mut s, 0, b)?;
        self.seal(s);
        Ok(())
    }
}
impl Journal {
    pub fn open(cfg: Log, pcap: &Pcap) -> Result<Audit> {
        let logs = Store::open(&cfg.directory, cfg.budget, cfg.retention_secs, "logz")?;
        let capture = pcap.enabled.then(|| Capture::open(pcap)).transpose()?;
        Ok(Arc::new(Mutex::new(Self {
            cfg,
            logs,
            capture,
            pending: HashMap::new(),
            stopped: false,
        })))
    }
    pub fn reload(&mut self, old: &Config, next: &Config) -> Result<()> {
        let changed = old.pcap != next.pcap;
        // Open a newly enabled store before committing any changes. Seal
        // under the old settings so a segment never straddles two budgets.
        let opened = (changed && next.pcap.enabled && self.capture.is_none())
            .then(|| Capture::open(&next.pcap))
            .transpose()?;
        if changed && let Some(c) = &mut self.capture {
            c.seal()?;
        }
        if old.log != next.log {
            self.cfg = next.log.clone();
            self.logs
                .configure(next.log.budget, next.log.retention_secs);
        }
        if changed {
            if !next.pcap.enabled {
                self.capture = None;
            } else if let Some(c) = opened {
                self.capture = Some(c);
            } else if let Some(c) = &mut self.capture {
                c.configure(&next.pcap);
            }
        }
        Ok(())
    }
    pub fn log_usage(&self) -> serde_json::Value {
        serde_json::json!({"used_bytes": self.logs.used, "budget":self.logs.budget,
            "records":self.pending.len(), "blocked":self.logs.blocked.is_some()})
    }
    pub fn capture_usage(&self, cfg: &Pcap) -> serde_json::Value {
        serde_json::json!({"used_bytes":self.capture.as_ref().map(|c| c.store.used),
            "budget":cfg.budget, "enabled": self.capture.is_some(),
            "blocked":self.capture.as_ref().is_some_and(|c| c.store.blocked.is_some())})
    }
    pub fn available(&self) -> bool {
        !self.stopped
            && self.logs.blocked.is_none()
            && self
                .capture
                .as_ref()
                .is_none_or(|c| c.store.blocked.is_none())
    }
    pub fn close(&mut self) -> Result<()> {
        self.stopped = true;
        self.flush_logs(true)?;
        if let Some(c) = &mut self.capture {
            c.seal()?;
        }
        Ok(())
    }
    pub fn tick(&mut self) -> Result<()> {
        if let Some(c) = &mut self.capture {
            c.tick()?;
            c.store.retry()?;
        }
        self.flush_logs(self.logs.blocked.is_some())?;
        self.logs.retry()
    }
    fn flush_logs(&mut self, all: bool) -> Result<()> {
        let t = now();
        let keys = self
            .pending
            .iter()
            .filter(|(_, p)| all || t.saturating_sub(p.rec.last) >= 300_000_000)
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>();
        for k in keys {
            let p = self.pending.remove(&k).unwrap();
            self.logs.finish(p.slot, &serde_json::to_vec(&p.rec)?)?
        }
        Ok(())
    }
    pub fn record(&mut self, e: &Event, start: bool, back: bool, bytes: usize) -> Result<()> {
        ensure!(self.available(), "journal paused");
        let t = now();
        if !self.pending.contains_key(e) {
            if self.pending.len() >= self.cfg.records {
                self.flush_logs(true)?
            }
            let size = 2048 + 2 * serde_json::to_vec(e)?.len() as u64;
            let slot = self.logs.reserve(size, "logz")?;
            self.pending.insert(
                e.clone(),
                Pending {
                    slot,
                    rec: Record {
                        event: e.clone(),
                        first: t,
                        last: t,
                        attempts: 0,
                        packets: [0; 2],
                        bytes: [0; 2],
                    },
                },
            );
        }
        let r = &mut self.pending.get_mut(e).unwrap().rec;
        r.last = t;
        r.attempts += u64::from(start || r.attempts == 0);
        r.packets[back as usize] += 1;
        r.bytes[back as usize] += bytes as u64;
        Ok(())
    }
    pub fn capture(&mut self, data: &[u8], secret: bool) -> Result<()> {
        ensure!(self.available(), "journal paused");
        if let Some(c) = &mut self.capture {
            c.push(data, secret)?;
        }
        Ok(())
    }
}
pub fn export(dir: &str, pcap: bool, filter: &str, follow: bool) -> Result<()> {
    let mut out = io::stdout().lock();
    let mut offsets = HashMap::new();
    loop {
        export_batch(Path::new(dir), pcap, filter, &mut offsets, &mut out)?;
        if !follow {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200))
    }
}

fn export_batch(
    dir: &Path,
    pcap: bool,
    filter: &str,
    offsets: &mut HashMap<PathBuf, u64>,
    out: &mut impl Write,
) -> Result<()> {
    let ext = if pcap { "pcapz" } else { "logz" };
    let mut all = files(dir, ext)?;
    all.sort_by(|a, b| a.1.cmp(&b.1));
    let mut previous = std::mem::take(offsets);
    for (_, path, len) in all {
        let start = previous.remove(&path).unwrap_or(0);
        let offset = offsets.entry(path.clone()).or_insert(start);
        if *offset >= len {
            continue;
        }
        let file = match File::open(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            f => f?,
        };
        let mut reader = BufReader::new(file);
        reader.seek(SeekFrom::Start(*offset))?;
        // Only publish complete frames. A live reservation may still contain zeros.
        while *offset < len {
            let Ok(mut decoder) = StreamingDecoder::new(&mut reader) else {
                break;
            };
            let mut b = Vec::new();
            if decoder.read_to_end(&mut b).is_err() {
                break;
            }
            if pcap {
                out.write_all(&b)?;
            } else if let Ok(s) = String::from_utf8(b)
                && s.contains(filter)
            {
                writeln!(out, "{s}")?;
            }
            *offset = reader.stream_position()?;
        }
    }
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn event(source_port: u16) -> Event {
        Event::new(
            crate::wire::Key(
                ([10, 0, 2, 15], source_port).into(),
                "192.0.2.1:443".parse().unwrap(),
                6,
            ),
            false,
        )
    }

    #[test]
    fn lower_budgets_preserve_reservations_and_closed_files() {
        let dir =
            std::env::temp_dir().join(format!("relai-reload-{}", crate::random_u64().unwrap()));
        let mut old = Config::default();
        old.log.directory = dir.display().to_string();
        old.pcap.directory = old.log.directory.clone();
        old.pcap.enabled = true;
        let audit = Journal::open(old.log.clone(), &old.pcap).unwrap();
        let mut j = audit.lock().unwrap();
        j.record(&event(1000), true, false, 48).unwrap();
        j.capture(&[1; 48], false).unwrap();
        let mut small = Config::default();
        small.log = old.log.clone();
        small.pcap = old.pcap.clone();
        small.log.budget = 1;
        small.pcap.budget = 1;
        j.reload(&old, &small).unwrap();
        assert_eq!(j.pending.len(), 1);
        assert!(j.logs.used > small.log.budget);
        j.flush_logs(true).unwrap();
        assert!(j.record(&event(1001), true, false, 48).is_err());
        assert!(!j.available());
        assert!(j.logs.closed[0].1.exists());
        assert!(j.capture.as_ref().unwrap().store.closed[0].1.exists());
        j.reload(&small, &old).unwrap();
        j.tick().unwrap();
        assert!(j.available());
        j.capture(&[2; 48], false).unwrap();
        j.close().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn separate_budgets_and_recovery() {
        let dir =
            std::env::temp_dir().join(format!("relai-budgets-{}", crate::random_u64().unwrap()));
        // Even when sharing a directory, each store owns only its own files.
        let log = Log {
            directory: dir.display().to_string(),
            budget: 2700,
            ..Default::default()
        };
        let pcap = Pcap {
            enabled: true,
            directory: log.directory.clone(),
            budget: 1280,
            segment_bytes: 128,
            ..Default::default()
        };
        let audit = Journal::open(log.clone(), &pcap).unwrap();
        let mut journal = audit.lock().unwrap();
        journal.record(&event(1000), true, false, 48).unwrap();
        journal.capture(&[1; 48], false).unwrap();
        assert!(journal.capture(&[2; 48], false).is_err());
        assert!(!journal.available());
        journal.flush_logs(true).unwrap();
        journal.tick().unwrap();
        assert!(!journal.available());
        let log_path = journal.logs.closed[0].1.clone();
        let capture = journal.capture.as_mut().unwrap();
        capture.store.retention_secs = 0;
        journal.tick().unwrap();
        assert!(journal.available());
        assert!(log_path.exists());
        journal.capture(&[3; 48], false).unwrap();
        journal.close().unwrap();
        let audit = Journal::open(log, &pcap).unwrap();
        let mut reopened = audit.lock().unwrap();
        assert_eq!(reopened.logs.used, log_path.metadata().unwrap().len());
        let capture = &reopened.capture.as_ref().unwrap().store;
        let path = capture.closed[0].1.clone();
        assert_eq!(capture.used, path.metadata().unwrap().len());
        reopened.logs.budget = reopened.logs.used;
        assert!(reopened.record(&event(1000), true, false, 10).is_err());
        assert!(!reopened.available());
        assert!(path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reserved_flush_and_retention() {
        let dir = std::env::temp_dir().join(format!("relai-log-{}", crate::random_u64().unwrap()));
        let log = Journal::open(
            Log {
                directory: dir.display().to_string(),
                budget: 2700,
                retention_secs: 300,
                ..Default::default()
            },
            &Pcap::default(),
        )
        .unwrap();
        let mut journal = log.lock().unwrap();
        let mut e = event(1000);
        journal.record(&e, true, false, 3).unwrap();
        journal.record(&event(1001), true, true, 4).unwrap();
        e.port = 80;
        assert!(journal.record(&e, true, false, 2).is_err());
        assert!(!journal.available());
        journal.flush_logs(true).unwrap();
        let p = &journal.logs.closed[0].1;
        let mut s = String::new();
        StreamingDecoder::new(File::open(p).unwrap())
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert!(s.contains("\"attempts\":2"));
        assert!(s.contains("\"bytes\":[3,4]"));
        assert!(journal.logs.reclaim().is_err());
        journal.logs.retention_secs = 0;
        journal.logs.reclaim().unwrap();
        journal.tick().unwrap();
        assert!(journal.available());
        assert_eq!(journal.logs.used, 0);
        fs::remove_dir_all(dir).unwrap()
    }
}

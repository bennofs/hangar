use super::*;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub root: PathBuf,
    pub listen: std::net::SocketAddr,
    pub oauth_url: String,
    pub audience: String,
    pub ipv4: String,
    pub ipv6: String,
    pub initrd: PathBuf,
    pub kernel: PathBuf,
    pub guest: PathBuf,
    pub runsc: PathBuf,
    pub firecracker: PathBuf,
    pub cloud_hypervisor: PathBuf,
    pub disk_gib: u32,
    #[serde(default = "default_memory")]
    pub memory_mib: u32,
    #[serde(default = "default_cpus")]
    pub cpus: u32,
    #[serde(default = "default_floor")]
    pub min_memory_mib: u32,
    #[serde(default = "default_reserve")]
    pub memory_reserve_mib: u32,
    pub max_memory_mib: Option<u32>,
    pub max_cpus: Option<u32>,
    pub registries: Vec<String>,
    pub registry_hosts: Vec<String>,
    pub import_mib: u32,
}
fn default_floor() -> u32 {
    512
}
fn default_reserve() -> u32 {
    2048
}
fn default_memory() -> u32 {
    8192
}
fn default_cpus() -> u32 {
    1
}

impl Config {
    pub fn check_resources(&self, memory_mib: u32, cpus: u32) -> Result<()> {
        let max_memory = self.max_memory_mib.unwrap_or(self.memory_mib);
        let max_cpus = self.max_cpus.unwrap_or(self.cpus);
        ensure!(
            (128..=max_memory).contains(&memory_mib),
            "memory must be 128..={max_memory} MiB"
        );
        ensure!(
            (1..=max_cpus).contains(&cpus),
            "CPU count must be 1..={max_cpus}"
        );
        Ok(())
    }
}
pub fn cmd(p: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(p)
        .args(args)
        .output()
        .with_context(|| format!("running {p}"))?;
    if !output.status.success() {
        bail!(
            "{p} failed: {}",
            String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(512)
                .collect::<String>()
        )
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}
pub fn path(p: &Path) -> &str {
    p.to_str().expect("configured path is utf8")
}
pub fn sync_dir(p: &Path) -> Result<()> {
    File::open(p)?.sync_all()?;
    Ok(())
}
pub fn save<T: Serialize>(dir: &Path, name: &str, v: &T) -> Result<()> {
    let mut t = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut t, v)?;
    t.as_file().sync_all()?;
    t.persist(dir.join(name))?;
    // Rename is the commit point. Never roll back referenced disks after it.
    if let Err(e) = sync_dir(dir) {
        eprintln!("directory sync after publication failed: {e}");
        std::process::abort()
    }
    Ok(())
}
pub fn load<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    Ok(serde_json::from_reader(File::open(p)?)?)
}
pub fn clone_file(from: &Path, to: &Path) -> Result<()> {
    cmd("cp", &["--reflink=always", "--", path(from), path(to)])?;
    File::open(to)?.sync_all()?;
    Ok(())
}
pub struct Store {
    pub config: Config,
    pub state: Mutex<Catalog>,
    pub locks: locks::Locks,
    _lock: File,
}
impl Store {
    pub fn open(config: Config) -> Result<Self> {
        let root = &config.root;
        ensure!(
            root.is_absolute()
                && path(root)
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/_-.".contains(&c))
                && root.parent().is_some(),
            "invalid storage directory"
        );
        ensure!(
            config.disk_gib > 0 && config.import_mib > 0 && config.min_memory_mib >= 128,
            "invalid resource settings"
        );
        config.check_resources(config.memory_mib, config.cpus)?;
        fs::create_dir_all(root)?;
        ensure!(
            root.canonicalize()? == *root
                && fs::metadata(root)?.uid() == unsafe { libc::geteuid() }
                && fs::metadata(root)?.permissions().mode() & 0o077 == 0,
            "use a private directory (0700)"
        );
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join("lock"))?;
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "store busy"
        );
        let tmp = tempfile::tempdir_in(root)?;
        fs::write(tmp.path().join("source"), b"reflink probe")?;
        clone_file(&tmp.path().join("source"), &tmp.path().join("probe"))
            .context("storage must support reflinks")?;
        for d in ["images", "objects", "imports", "run"] {
            fs::create_dir_all(root.join(d))?
        }
        let catalog = root.join("catalog");
        let mut db = if catalog.try_exists()? {
            load(&catalog)?
        } else {
            for dir in ["objects", "images", "run"] {
                ensure!(
                    fs::read_dir(root.join(dir))?.next().is_none(),
                    "missing catalog in nonempty store"
                );
            }
            Catalog::default()
        };
        // Old catalogs used a single daemon-wide RAM size and one vCPU.
        let mut migrated = false;
        for o in db.objects.values_mut() {
            if o.memory_mib == 0 && o.cpus == 0 {
                o.memory_mib = config.memory_mib;
                o.cpus = 1;
                migrated = true;
            }
        }
        if migrated {
            save(root, "catalog", &db)?;
        }
        Ok(Self {
            config,
            state: Mutex::new(db),
            locks: locks::Locks::default(),
            _lock: lock,
        })
    }
    pub fn image(&self, d: &str) -> PathBuf {
        self.config
            .root
            .join("images")
            .join(d.trim_start_matches("sha256:"))
    }
    pub fn obj(&self, id: &str) -> PathBuf {
        self.config.root.join("objects").join(id)
    }
    pub fn run(&self, id: &str) -> PathBuf {
        self.config.root.join("run").join(id)
    }
    // Merge only the reserved objects into the latest catalog. Other operations
    // may have committed between validation and completion of backend work.
    pub fn update(&self, edit: impl FnOnce(&mut Catalog)) -> Result<()> {
        let mut db = self.state.lock().unwrap();
        let mut next = db.clone();
        edit(&mut next);
        self.commit(&mut db, next)
    }
    pub fn commit(&self, db: &mut Catalog, new: Catalog) -> Result<()> {
        save(&self.config.root, "catalog", &new)?;
        *db = new;
        Ok(())
    }
    pub fn usage(&self) -> Result<Value> {
        let s = cmd(
            "df",
            &["-B1", "--output=used,avail", path(&self.config.root)],
        )?;
        let n: Vec<u64> = s
            .split_whitespace()
            .filter_map(|s| s.parse().ok())
            .collect();
        ensure!(n.len() == 2, "invalid usage");
        Ok(json!({"host_used_bytes":n[0],"host_free_bytes":n[1]}))
    }
}
pub fn require_raw(dir: &Path) -> Result<()> {
    ensure!(
        dir.join("raw").try_exists()? && !dir.join("trusted").try_exists()?,
        "VM requires raw disk"
    );
    Ok(())
}
pub fn require_trusted(dir: &Path) -> Result<()> {
    ensure!(
        dir.join("trusted").try_exists()? && !dir.join("raw").try_exists()?,
        "untrusted disk"
    );
    Ok(())
}
pub fn mount(dir: &Path, target: &Path) -> Result<()> {
    require_trusted(dir)?;
    fs::create_dir_all(target)?;
    cmd(
        "mount",
        &[
            "-t",
            "ext4",
            "-o",
            "loop,nosuid,nodev,noatime,discard",
            path(&dir.join("disk")),
            path(target),
        ],
    )?;
    Ok(())
}
// Give an unprivileged runsc a view of the ext4 image with the same IDs as
// its OCI user namespace. The on-disk IDs stay unchanged for VM launches.
pub fn mount_gvisor(dir: &Path, run: &Path) -> Result<()> {
    let physical = run.join("physical");
    let mapped = run.join("root");
    mount(dir, &physical)?;
    fs::create_dir_all(&mapped)?;
    if let Err(e) = cmd(
        "mount",
        &[
            "--bind",
            "--map-users",
            "0:199998:1",
            "--map-users",
            "1:1000000:65535",
            "--map-groups",
            "0:199998:1",
            "--map-groups",
            "1:1000000:65535",
            path(&physical),
            path(&mapped),
        ],
    ) {
        let _ = umount(&physical);
        return Err(e);
    }
    Ok(())
}
pub fn umount(target: &Path) -> Result<()> {
    if !target.try_exists()? {
        return Ok(());
    }
    ensure!(
        !target.symlink_metadata()?.is_symlink(),
        "unexpected mount target"
    );
    match Command::new("mountpoint")
        .arg("-q")
        .arg(target)
        .status()?
        .code()
    {
        Some(0) => {
            cmd("umount", &[path(target)])?;
        }
        Some(32) => {}
        _ => bail!("cannot determine mount status"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resource_defaults_and_bounds() -> Result<()> {
        let example = include_str!("../../../pasiv.example.toml");
        let cfg: Config = toml::from_str(example)?;
        assert_eq!((cfg.memory_mib, cfg.cpus), (8192, 1));
        cfg.check_resources(32768, 8)?;
        for (memory, cpus) in [(127, 1), (8192, 0), (32769, 1), (512, 9)] {
            assert!(cfg.check_resources(memory, cpus).is_err());
        }
        let minimal = example
            .lines()
            .filter(|l| !l.contains("memory_mib") && !l.contains("cpus"))
            .collect::<Vec<_>>()
            .join("\n");
        let cfg: Config = toml::from_str(&minimal)?;
        assert_eq!((cfg.memory_mib, cfg.cpus), (8192, 1));
        assert!(cfg.check_resources(8193, 1).is_err());
        assert!(cfg.check_resources(8192, 2).is_err());
        Ok(())
    }

    #[test]
    fn disk_tiers_are_mutually_exclusive() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let d = tmp.path();
        assert!(require_trusted(d).is_err());
        assert!(require_raw(d).is_err());
        File::create_new(d.join("raw"))?;
        require_raw(d)?;
        assert!(require_trusted(d).is_err());
        File::create_new(d.join("trusted"))?;
        assert!(require_raw(d).is_err());
        assert!(require_trusted(d).is_err());
        fs::remove_file(d.join("raw"))?;
        require_trusted(d)?;
        assert!(require_raw(d).is_err());
        Ok(())
    }

    #[test]
    fn a_stalled_snapshot_does_not_block_an_unrelated_delete() -> Result<()> {
        use std::{os::unix::net::UnixListener, sync::mpsc, thread, time::Duration};
        let tmp = tempfile::tempdir()?;
        let mut config: Config = toml::from_str(include_str!("../../../pasiv.example.toml"))?;
        config.root = tmp.path().into();
        let st = Store {
            config,
            state: Mutex::default(),
            locks: locks::Locks::default(),
            _lock: tempfile::tempfile()?,
        };
        let a = Access::personal("alice");
        let b = Access::personal("bob");
        for (access, id, slot) in [(&a, "source", Some(0)), (&b, "unrelated", None)] {
            fs::create_dir_all(st.obj(id))?;
            st.state.lock().unwrap().objects.insert(
                access.path("same-name")?,
                Object {
                    id: id.into(),
                    digest: "fixture".into(),
                    backend: Backend::Gvisor,
                    memory_mib: 512,
                    memory_target_mib: None,
                    memory_psi: None,
                    cpus: 1,
                    mode: Mode::Container,
                    command: vec![],
                    snapshot: None,
                    slot,
                    borrowed: None,
                    offline: false,
                },
            );
        }
        let io = st.run("source").join("io");
        fs::create_dir_all(&io)?;
        let listener = UnixListener::bind(io.join("guest"))?;
        let (tx, rx) = mpsc::channel();
        thread::scope(|s| -> Result<()> {
            let snapshot = s.spawn(|| {
                ops::execute(
                    &st,
                    &a,
                    Action::Snapshot {
                        name: "same-name".into(),
                        snapshot: "pending".into(),
                        mode: SnapshotMode::Disk,
                    },
                )
            });
            // Wait for the real snapshot path to request guest sync. Withhold
            // the reply until Bob has durably deleted his own instance.
            let mut poll = libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            ensure!(
                unsafe { libc::poll(&mut poll, 1, 2000) } > 0,
                "snapshot never reached guest"
            );
            let (mut guest, _) = listener.accept()?;
            guest.set_read_timeout(Some(Duration::from_secs(2)))?;
            assert!(matches!(receive::<Guest>(&mut guest)?, Guest::Sync));
            s.spawn(|| {
                tx.send(ops::execute(
                    &st,
                    &b,
                    Action::Delete {
                        names: vec!["same-name".into()],
                    },
                ))
                .unwrap()
            });
            rx.recv_timeout(Duration::from_secs(2))??;
            send(&mut guest, &false)?;
            assert!(snapshot.join().unwrap().is_err());
            Ok(())
        })?;
        let db: Catalog = load(&tmp.path().join("catalog"))?;
        assert_eq!(db.objects.len(), 1);
        assert_eq!(db.objects[&a.path("same-name")?].id, "source");
        assert_eq!(fs::read_dir(tmp.path().join("objects"))?.count(), 1);
        Ok(())
    }
}

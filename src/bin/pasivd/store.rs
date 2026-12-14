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
    pub memory_mib: u32,
    pub registries: Vec<String>,
    pub registry_hosts: Vec<String>,
    pub import_mib: u32,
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
            config.disk_gib > 0 && config.import_mib > 0 && config.memory_mib >= 128,
            "invalid resource settings"
        );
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
        let db = if catalog.try_exists()? {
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
        Ok(Self {
            config,
            state: Mutex::new(db),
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
pub fn require_trusted(dir: &Path) -> Result<()> {
    ensure!(
        dir.join("trusted").try_exists()?
            && !dir.join("raw").try_exists()?
            && !dir.join("exposed").try_exists()?,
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
            "loop,nosuid,nodev,noatime",
            path(&dir.join("disk")),
            path(target),
        ],
    )?;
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
    fn mount_requires_positive_trust_and_no_exposure() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let d = tmp.path();
        assert!(require_trusted(d).is_err());
        File::create_new(d.join("trusted"))?;
        require_trusted(d)?;
        File::create_new(d.join("raw"))?;
        assert!(require_trusted(d).is_err());
        File::create_new(d.join("exposed"))?;
        fs::remove_file(d.join("raw"))?;
        assert!(require_trusted(d).is_err());
        Ok(())
    }
}

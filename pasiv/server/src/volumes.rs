//! Owned files are private to the catalog. Only a pinned, authorized inode
//! enters a VMM jail. A pin survives supervisor loss and prevents truncation.
use super::*;
use std::os::unix::fs::FileExt;

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Grant {
    Ro,
    Rw,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub share: BTreeMap<String, Grant>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeRef {
    pub volume: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm: Option<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    pub reference: VolumeRef,
    pub ro: bool,
    pub size: u64,
    pub pci: Option<String>,
}

impl Attachment {
    pub fn path(&self, id: &str) -> String {
        format!("/{}/{id}", if self.ro { "ro" } else { "rw" })
    }
}

pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
}

pub fn filename(name: &str) -> String {
    if name == "root" {
        "disk".into()
    } else {
        format!("volume-{name}")
    }
}

pub fn files(dir: &Path) -> Result<BTreeMap<String, u64>> {
    let mut result = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file = entry.file_name();
        let name = match file.to_str() {
            Some("disk") => "root",
            Some(s) if s.starts_with("volume-") => &s[7..],
            _ => continue,
        };
        ensure!(
            name_ok(name) && entry.file_type()?.is_file(),
            "invalid volume file"
        );
        result.insert(name.to_string(), entry.metadata()?.len());
    }
    Ok(result)
}

pub fn validate(v: &Vm) -> Result<()> {
    for (name, spec) in &v.machine.volumes {
        ensure!(name_ok(name), "invalid volume name {name}");
        ensure!(
            spec.size_bytes
                .is_none_or(|n| n > 0 && n <= i64::MAX as u64),
            "invalid volume size"
        );
        ensure!(
            spec.share.keys().all(|id| !id.is_empty() && id != &v.id),
            "invalid volume share"
        );
    }
    for slot in v.machine.pmem_links.keys() {
        let index = slot.parse::<u8>().context("invalid pmem slot")?;
        ensure!(
            index < v.machine.pmems && index.to_string() == *slot,
            "unavailable pmem slot"
        );
    }
    for r in std::iter::once(&v.machine.disk).chain(v.machine.pmem_links.values()) {
        ensure!(
            name_ok(&r.volume) && r.vm.as_deref() != Some(""),
            "invalid volume reference"
        );
        if r.vm.as_ref().is_none_or(|id| id == &v.id) {
            ensure!(
                v.machine.volumes.contains_key(&r.volume),
                "unknown local volume {}",
                r.volume
            );
        }
    }
    Ok(())
}

// Order: supervisor command lock, volume lock, then catalog transaction.
// Never wait for another supervisor while holding the volume lock.
pub fn lock() -> Result<File> {
    let f = File::options()
        .create(true)
        .append(true)
        .open(root().join("volumes.lock"))?;
    f.lock()?;
    Ok(f)
}

fn size(spec: &Volume) -> Result<u64> {
    if let Some(n) = spec.size_bytes {
        return Ok(n);
    }
    let stat = rustix::fs::statvfs(root())?;
    Ok(stat.f_blocks * stat.f_frsize)
}

fn create(path: &Path, spec: &Volume) -> Result<()> {
    let f = File::create_new(path)?;
    f.set_len(size(spec)?)?;
    // The catalog directory is root-only. Inside the jail the mount flags
    // enforce each grant independently of the VMM's transient uid.
    f.set_permissions(fs::Permissions::from_mode(0o666))?;
    Ok(())
}

pub fn provision(v: &Vm) -> Result<()> {
    for (name, spec) in &v.machine.volumes {
        create(&v.dir().join(filename(name)), spec)?;
    }
    Ok(())
}

pub fn unused(v: &Vm) -> Result<()> {
    for name in v.machine.volumes.keys() {
        ensure!(
            v.dir().join(filename(name)).metadata()?.nlink() == 1,
            "volume {name} is attached"
        );
    }
    Ok(())
}

pub fn resolve(v: &Vm, r: &VolumeRef) -> Result<(PathBuf, bool)> {
    let imported;
    let owner = match &r.vm {
        Some(id) if *id != v.id => {
            imported = global_vm(&db()?, id)?.context("unknown volume owner")?;
            ensure!(
                imported.state != "restoring" && !imported.dir().join("changes").try_exists()?,
                "volume owner busy"
            );
            &imported
        }
        _ => v,
    };
    let spec = owner
        .machine
        .volumes
        .get(&r.volume)
        .context("unknown volume")?;
    let ro = owner.id != v.id
        && *spec
            .share
            .get(&v.id)
            .context("volume is not shared with this VM")?
            == Grant::Ro;
    Ok((owner.dir().join(filename(&r.volume)), ro))
}

pub fn pin(v: &Vm, r: &VolumeRef, id: &str, dir: &Path) -> Result<Attachment> {
    let (path, ro) = resolve(v, r)?;
    let size = path.metadata()?.len();
    if id != "disk" && v.machine.boot.backend == Backend::CloudHypervisor {
        ensure!(
            size.is_multiple_of(2 << 20),
            "Cloud Hypervisor pmem requires a multiple of 2 MiB"
        );
    }
    let mut reference = r.clone();
    if reference.vm.as_ref() == Some(&v.id) {
        reference.vm = None;
    }
    let a = Attachment {
        reference,
        ro,
        size,
        pci: None,
    };
    let target = if id == "disk" {
        dir.join("block")
    } else {
        dir.join(&a.path(id)[1..])
    };
    fs::hard_link(path, target)?;
    Ok(a)
}

pub fn capacity(v: &Vm) -> Result<u64> {
    let _guard = lock()?;
    let path = if v.live.running {
        v.dir().join("block")
    } else {
        resolve(v, &v.machine.disk)?.0
    };
    Ok(path.metadata()?.len())
}

pub fn clone_range(
    v: &Vm,
    source: &str,
    destination: &str,
    from: u64,
    to: u64,
    len: u64,
) -> Result<()> {
    let _guard = lock()?;
    let owned = |name: &str| -> Result<PathBuf> {
        ensure!(v.machine.volumes.contains_key(name), "unknown volume");
        Ok(v.dir().join(filename(name)))
    };
    let input = File::open(owned(source)?)?;
    let output = File::options().write(true).open(owned(destination)?)?;
    copy_range(&input, &output, from, to, len)
}

fn copy_range(input: &File, output: &File, from: u64, to: u64, len: u64) -> Result<()> {
    let src = input.metadata()?;
    let dst = output.metadata()?;
    ensure!(
        len > 0
            && from.checked_add(len).is_some_and(|end| end <= src.len())
            && to.checked_add(len).is_some_and(|end| end <= dst.len()),
        "invalid clone range"
    );
    ensure!(
        src.dev() != dst.dev() || src.ino() != dst.ino() || from.abs_diff(to) >= len,
        "overlapping clone ranges"
    );
    let block = rustix::fs::fstatvfs(input)?.f_frsize;
    let head = if from % block == to % block {
        (block - from % block).min(len) % block
    } else {
        len
    };
    let middle = (len - head) / block * block;
    if let Some(length) = std::num::NonZeroU64::new(middle) {
        reflink_copy::ReflinkBlockBuilder::new(input, output, length)
            .from_offset(from + head)
            .to_offset(to + head)
            .reflink_block()
            .context("FICLONERANGE")?;
    }
    let mut buf = [0; 65536];
    for (mut pos, end) in [(0, head), (head + middle, len)] {
        while pos < end {
            let n = (end - pos).min(buf.len() as u64) as usize;
            input.read_exact_at(&mut buf[..n], from + pos)?;
            output.write_all_at(&buf[..n], to + pos)?;
            pos += n as u64;
        }
    }
    Ok(())
}

// A spec commit is the publication point. Stage retired files and the
// original lengths here until the catalog records the new generation.
#[derive(Serialize, Deserialize)]
struct Undo {
    generation: u64,
    restoring: bool,
    hotplug: bool,
    lengths: BTreeMap<String, u64>,
}

pub fn begin(v: &Vm, restoring: bool, hotplug: bool) -> Result<()> {
    let dir = v.dir();
    let mut lengths = files(&dir)?
        .into_iter()
        .map(|(n, len)| (filename(&n), len))
        .collect::<BTreeMap<_, _>>();
    if restoring && dir.join("tpm-state").try_exists()? {
        lengths.insert("tpm-state".into(), dir.join("tpm-state").metadata()?.len());
    }
    let changes = dir.join("changes");
    fs::create_dir(&changes)?;
    let undo = Undo {
        generation: v.generation,
        restoring,
        hotplug,
        lengths,
    };
    fs::write(changes.join("tmp"), serde_cbor::to_vec(&undo)?)?;
    fs::rename(changes.join("tmp"), changes.join("undo"))?;
    Ok(())
}

pub fn finish(v: &Vm) -> Result<()> {
    let changes = v.dir().join("changes");
    if changes.try_exists()? {
        let retired = v.dir().join("retired");
        if retired.try_exists()? {
            fs::remove_dir_all(&retired)?;
        }
        fs::rename(changes, &retired)?;
        fs::remove_dir_all(retired)?;
    }
    Ok(())
}

pub fn recover(v: &mut Vm) -> Result<()> {
    undo(v, true)
}
pub fn rollback(v: &mut Vm) -> Result<()> {
    undo(v, false)
}
fn undo(v: &mut Vm, interrupted: bool) -> Result<()> {
    let dir = v.dir();
    let changes = dir.join("changes");
    if changes.join("undo").try_exists()? {
        let undo: Undo = serde_cbor::from_slice(&fs::read(changes.join("undo"))?)?;
        if undo.generation == v.generation && (!undo.restoring || v.state == "restoring") {
            if interrupted && undo.hotplug && v.live.running {
                // A lost API reply may leave either device topology active.
                v.shutdown()?;
            }
            let mut names = files(&dir)?
                .keys()
                .map(|n| filename(n))
                .collect::<BTreeSet<_>>();
            if undo.restoring {
                names.insert("tpm-state".into());
            }
            names.extend(undo.lengths.keys().cloned());
            for name in names {
                let path = dir.join(&name);
                let old = changes.join(&name);
                if old.try_exists()? {
                    fs::rename(old, path)?;
                } else if let Some(len) = undo.lengths.get(&name) {
                    if path.metadata()?.len() != *len {
                        let consumers = disks(v, &path)?;
                        let f = File::options().write(true).open(&path)?;
                        f.lock()?;
                        let before = changes.join(format!("resize-{name}"));
                        let current = f.metadata()?.len();
                        f.set_len(*len)?;
                        if current < *len && before.try_exists()? {
                            copy_range(&File::open(before)?, &f, current, current, *len - current)?;
                        }
                        f.unlock()?;
                        notify(&consumers, *len)?;
                    }
                } else if path.try_exists()? {
                    fs::remove_file(path)?;
                }
            }
        }
    }
    finish(v)
}

// Disk pins are distinguishable from DAX mappings even when the owner
// and several consumers all name the same inode. Unknown pins fail closed.
fn disks(owner: &Vm, path: &Path) -> Result<Vec<Vm>> {
    let mut disks = Vec::new();
    if path.metadata()?.nlink() > 1 {
        for vm in all_vms(&db()?)? {
            let pin = vm.dir().join("block");
            if pin.try_exists()? && runtime::same(&pin, path)? {
                ensure!(
                    matches!(vm.state.as_str(), "running" | "paused")
                        && (vm.id == owner.id || !vm.dir().join("changes").try_exists()?),
                    "disk consumer busy"
                );
                disks.push(vm);
            }
        }
    }
    Ok(disks)
}

fn notify(disks: &[Vm], len: u64) -> Result<()> {
    for vm in disks {
        runtime::pmem::disk(vm, &vm.dir().join("block"), vm.live.devices["disk"].ro)?;
        runtime::devices::resize_disk(vm, len)?;
    }
    Ok(())
}

pub fn edit(v: &Vm, next: &Vm) -> Result<()> {
    let dir = v.dir();
    for (name, old) in &v.machine.volumes {
        let file = filename(name);
        let path = dir.join(&file);
        let Some(new) = next.machine.volumes.get(name) else {
            ensure!(path.metadata()?.nlink() == 1, "volume {name} is attached");
            fs::rename(&path, dir.join("changes").join(file))?;
            continue;
        };
        if new.share != old.share && path.metadata()?.nlink() > 1 {
            for id in old
                .share
                .keys()
                .filter(|id| old.share.get(*id) != new.share.get(*id))
            {
                if let Some(peer) = global_vm(&db()?, id)? {
                    // Interrupted hotplug can leave a pin outside the peer's committed spec.
                    let uses = |r: &VolumeRef| r.vm.as_ref() == Some(&v.id) && r.volume == *name;
                    ensure!(
                        peer.state == "stopped"
                            || !(uses(&peer.machine.disk)
                                || peer.machine.pmem_links.values().any(uses)
                                || peer.dir().join("changes").try_exists()?),
                        "detach volume {name} before changing its active grant"
                    );
                }
            }
        }
        if new.size_bytes == old.size_bytes {
            continue;
        }
        let meta = path.metadata()?;
        let len = size(new)?;
        let consumers = disks(v, &path)?;
        if len < meta.len() {
            ensure!(
                meta.nlink() == 1 + consumers.len() as u64,
                "volume {name} is mapped as pmem"
            );
            // Retain original extents for rollback without replacing an inode
            // that an active block consumer has open.
            let changes = dir.join("changes");
            runtime::clone_file(&path, &changes.join("shrinking"), 0o600)?;
            fs::rename(
                changes.join("shrinking"),
                changes.join(format!("resize-{file}")),
            )?;
        }
        let f = File::options().write(true).open(&path)?;
        f.lock()?;
        f.set_len(len)?;
        f.unlock()?;
        notify(&consumers, len)?;
    }
    for (name, spec) in &next.machine.volumes {
        if !v.machine.volumes.contains_key(name) {
            create(&dir.join(filename(name)), spec)?;
        }
    }
    Ok(())
}

pub fn restore(v: &mut Vm, src: &Path) -> Result<()> {
    let _guard = lock()?;
    unused(v)?;
    let dir = v.dir();
    let saved = files(src)?;
    begin(v, true, false)?;
    for name in v
        .machine
        .volumes
        .keys()
        .map(|n| filename(n))
        .chain(["tpm-state".into()])
    {
        if dir.join(&name).try_exists()? {
            fs::rename(dir.join(&name), dir.join("changes").join(&name))?;
        }
    }
    runtime::clone_storage(src, &dir)?;
    v.machine.volumes.retain(|name, _| saved.contains_key(name));
    for (name, len) in saved {
        let spec = v.machine.volumes.entry(name).or_default();
        if size(spec)? != len {
            spec.size_bytes = Some(len);
        }
    }
    v.validate()
        .context("checkpoint volumes do not match disk or pmem references")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{MemfdFlags, memfd_create};

    #[test]
    fn defaults_and_slot_validation() -> Result<()> {
        let v = Vm::new("test", Machine::default())?;
        let spec = &v.resource()["spec"];
        assert_eq!(spec["volumes"], json!({"root":{}}));
        assert_eq!(spec["disk"], json!({"volume":"root"}));
        assert_eq!(spec["pmems"], 0);
        assert_eq!(spec["pmem_links"], json!({}));
        for bad in [
            json!({"volumes":{}}),
            json!({"volumes":{"root":{"size_bytes":0}}}),
            json!({"volumes":{"root":{},"../disk":{}}}),
            json!({"pmem_links":{"0":{"volume":"root"}}}),
            json!({"pmems":2,"pmem_links":{"01":{"volume":"root"}}}),
            json!({"pmems":1,"pmem_links":{"0":{"volume":"missing"}}}),
        ] {
            assert!(validate(&Vm::new("test", serde_json::from_value(bad)?)?).is_err());
        }
        let external =
            serde_json::from_value(json!({"volumes":{},"disk":{"vm":"peer","volume":"other"}}))?;
        validate(&Vm::new("test", external)?)?;
        Ok(())
    }

    #[test]
    fn clone_edges_bounds_and_overlap() -> Result<()> {
        let src = File::from(memfd_create("source", MemfdFlags::CLOEXEC)?);
        let dst = File::from(memfd_create("destination", MemfdFlags::CLOEXEC)?);
        src.write_all_at(b"abcdef", 0)?;
        dst.write_all_at(b"------", 0)?;
        copy_range(&src, &dst, 2, 1, 3)?;
        let mut bytes = [0; 6];
        dst.read_exact_at(&mut bytes, 0)?;
        assert_eq!(&bytes, b"-cde--");
        assert!(copy_range(&src, &dst, 0, 0, 0).is_err());
        assert!(copy_range(&src, &dst, 0, u64::MAX, 1).is_err());
        assert!(copy_range(&src, &dst, 4, 0, 3).is_err());
        assert!(copy_range(&src, &src, 0, 1, 3).is_err());
        copy_range(&src, &src, 0, 3, 3)?;
        src.read_exact_at(&mut bytes, 0)?;
        assert_eq!(&bytes, b"abcabc");
        Ok(())
    }
}

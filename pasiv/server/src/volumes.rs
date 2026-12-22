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
    #[serde(
        default,
        deserialize_with = "volume_id",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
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
pub struct Transition {
    pub operation: String,
    pub slot: String,
    pub detach: bool,
    pub device: Attachment,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    #[serde(default)]
    pub id: String,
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

fn volume_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let id = String::deserialize(d)?;
    if id.is_empty() {
        return Err(serde::de::Error::custom("empty volume ID"));
    }
    Ok(id)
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
    for r in refs(v) {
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

pub fn size(spec: &Volume) -> Result<u64> {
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

pub fn identify(v: &mut Vm, old: Option<&Vm>) -> Result<()> {
    for (name, volume) in &mut v.machine.volumes {
        let existing = old.and_then(|v| v.machine.volumes.get(name));
        ensure!(
            volume.id.is_empty() || existing.is_some_and(|o| o.id == volume.id),
            "volume ID is assigned by the broker and immutable"
        );
        volume.id = match existing {
            Some(old) => old.id.clone(),
            None => random(12)?,
        };
    }
    for r in std::iter::once(&mut v.machine.disk).chain(v.machine.pmem_links.values_mut()) {
        if r.vm.as_ref() == Some(&v.id) {
            r.vm = None;
        }
    }
    Ok(())
}

fn refs(v: &Vm) -> impl Iterator<Item = &VolumeRef> {
    std::iter::once(&v.machine.disk).chain(v.machine.pmem_links.values())
}
pub fn observed(v: &Vm) -> impl Iterator<Item = (&str, &Attachment)> {
    v.live
        .devices
        .iter()
        .map(|(slot, a)| (slot.as_str(), a))
        .chain(
            v.live
                .transition
                .iter()
                .map(|tr| (tr.slot.as_str(), &tr.device)),
        )
}

pub fn can_retire(c: &Connection, v: &Vm) -> Result<()> {
    for peer in all_vms(c)? {
        if v.id == peer.id {
            continue;
        }
        ensure!(
            !refs(&peer)
                .chain(observed(&peer).map(|(_, a)| &a.reference))
                .any(|r| r.vm.as_ref() == Some(&v.id)),
            "volume is desired or attached by another VM"
        );
    }
    Ok(())
}

enum Source<'a> {
    Catalog(&'a Connection),
    Backing,
}

fn lookup(source: Source<'_>, v: &Vm, r: &VolumeRef) -> Result<(Volume, bool, PathBuf)> {
    let remote;
    let owner = if let Some(id) = &r.vm {
        remote = match source {
            Source::Catalog(c) => global_vm(c, id)?,
            Source::Backing => global_vm(&db()?, id)?,
        }
        .context("unknown volume owner")?;
        ensure!(remote.state != "restoring", "volume owner restoring");
        &remote
    } else {
        v
    };
    let volumes = if owner.state == "restoring" {
        &owner.live.owned
    } else {
        &owner.machine.volumes
    };
    let spec = volumes.get(&r.volume).context("unknown volume")?;
    let ro = owner.id != v.id
        && *spec
            .share
            .get(&v.id)
            .context("volume is not shared with this VM")?
            == Grant::Ro;
    if matches!(source, Source::Backing) {
        ensure!(
            owner.id == v.id || !owner.dir().join("changes").try_exists()?,
            "volume owner busy"
        );
        ensure!(
            owner
                .live
                .owned
                .get(&r.volume)
                .is_some_and(|o| o.id == spec.id && o.size_bytes == spec.size_bytes),
            "volume changes pending"
        );
    }
    Ok((spec.clone(), ro, owner.dir().join(filename(&r.volume))))
}

fn check_size(v: &Vm, slot: &str, bytes: impl FnOnce() -> Result<u64>) -> Result<()> {
    if slot != "disk" && v.machine.boot.backend == Backend::CloudHypervisor {
        ensure!(
            bytes()?.is_multiple_of(2 << 20),
            "Cloud Hypervisor pmem requires a multiple of 2 MiB"
        );
    }
    Ok(())
}

pub fn validate_imports(c: &Connection, v: &Vm, old: Option<&Vm>) -> Result<()> {
    for (slot, r) in v.desired_devices() {
        if r.vm.is_some()
            && old.is_some_and(|o| {
                o.machine.boot.backend == v.machine.boot.backend
                    && o.desired_device(&slot) == Some(r)
            })
        {
            continue;
        }
        let (volume, _, _) = lookup(Source::Catalog(c), v, r)?;
        check_size(v, &slot, || size(&volume))?;
    }
    Ok(())
}

pub fn validate_change(c: &Connection, v: &Vm, next: &Vm) -> Result<()> {
    validate_imports(c, next, Some(v))?;
    for (slot, r) in &next.machine.pmem_links {
        let key = format!("slot{slot}");
        let before = v.machine.pmem_links.get(slot);
        ensure!(
            before.is_none_or(|old| old == r),
            "detach pmem before replacement"
        );
        if before.is_none() {
            ensure!(
                !observed(v).any(|(s, _)| s == key),
                "wait for confirmed pmem detachment"
            );
        }
    }
    if v.machine.volumes == next.machine.volumes {
        return Ok(());
    }
    ensure!(v.state != "restoring", "volume restore in progress");
    let peers = all_vms(c)?;
    for (name, old) in &v.machine.volumes {
        let new = next.machine.volumes.get(name);
        if new == Some(old) {
            continue;
        }
        for peer in &peers {
            let desired = peer.id != v.id
                && refs(peer).any(|r| r.vm.as_ref() == Some(&v.id) && r.volume == *name);
            let attached = observed(peer).any(|(_, a)| a.id == old.id);
            if desired || attached {
                let spec = new.context("volume desired or attached")?;
                ensure!(
                    spec.share.get(&peer.id) == old.share.get(&peer.id),
                    "detach volume {name} before changing its grant"
                );
            }
            if let Some(new) = new
                && new.size_bytes != old.size_bytes
                && observed(peer).any(|(s, a)| s != "disk" && a.id == old.id)
            {
                ensure!(size(new)? >= size(old)?, "volume {name} is mapped as pmem");
            }
        }
    }
    Ok(())
}

impl Vm {
    pub fn desired_devices(&self) -> impl Iterator<Item = (String, &VolumeRef)> {
        std::iter::once(("disk".into(), &self.machine.disk)).chain(
            self.machine
                .pmem_links
                .iter()
                .map(|(i, r)| (format!("slot{i}"), r)),
        )
    }
    fn desired_device(&self, slot: &str) -> Option<&VolumeRef> {
        if slot == "disk" {
            Some(&self.machine.disk)
        } else {
            self.machine.pmem_links.get(slot.strip_prefix("slot")?)
        }
    }

    pub fn devices_match(&self) -> bool {
        self.live.devices.len() == 1 + self.machine.pmem_links.len()
            && self
                .live
                .devices
                .iter()
                .all(|(slot, a)| self.desired_device(slot) == Some(&a.reference))
    }
}

fn verify_device(c: &Connection, v: &Vm, slot: &str, a: &Attachment) -> Result<()> {
    ensure!(
        v.desired_device(slot) == Some(&a.reference),
        "superseded device intent"
    );
    let (volume, ro, _) = lookup(Source::Catalog(c), v, &a.reference)?;
    ensure!(
        volume.id == a.id && ro == a.ro && size(&volume)? == a.size,
        "device authorization changed"
    );
    Ok(())
}
pub fn verify_begin(c: &Connection, v: &Vm, tr: &Transition) -> Result<()> {
    ensure!(!tr.operation.is_empty(), "missing operation ID");
    if tr.detach {
        ensure!(
            tr.slot != "disk"
                && v.live.devices.get(&tr.slot) == Some(&tr.device)
                && v.desired_device(&tr.slot).is_none(),
            "superseded detach"
        );
    } else {
        ensure!(
            tr.slot == "disk" || !v.live.devices.contains_key(&tr.slot),
            "pmem still attached"
        );
        verify_device(c, v, &tr.slot, &tr.device)?;
    }
    Ok(())
}
pub fn verify_boot(c: &Connection, v: &Vm) -> Result<()> {
    ensure!(
        v.live.devices.len() == 1 + v.machine.pmem_links.len(),
        "incomplete boot devices"
    );
    for (slot, a) in &v.live.devices {
        verify_device(c, v, slot, a)?;
    }
    Ok(())
}
pub fn unused(v: &Vm) -> Result<()> {
    for name in v.live.owned.keys() {
        ensure!(
            v.dir().join(filename(name)).metadata()?.nlink() == 1,
            "volume {name} is attached"
        );
    }
    Ok(())
}

fn resolve(v: &Vm, r: &VolumeRef) -> Result<(PathBuf, bool, String)> {
    let (volume, ro, path) = lookup(Source::Backing, v, r)?;
    Ok((path, ro, volume.id))
}

pub fn describe(v: &Vm, r: &VolumeRef, slot: &str) -> Result<Attachment> {
    let (path, ro, id) = resolve(v, r)?;
    let size = path.metadata()?.len();
    check_size(v, slot, || Ok(size))?;
    Ok(Attachment {
        id,
        reference: r.clone(),
        ro,
        size,
        pci: None,
    })
}

pub fn pin(v: &Vm, a: &Attachment, slot: &str, boot: bool) -> Result<()> {
    let (path, ro, id) = resolve(v, &a.reference)?;
    ensure!(
        a.id == id && a.ro == ro && a.size == path.metadata()?.len(),
        "volume changed before pin"
    );
    let target = if slot == "disk" {
        v.dir().join(if boot { "block" } else { "block.next" })
    } else {
        v.dir().join("pins").join(&a.path(slot)[1..])
    };
    fs::hard_link(path, target)?;
    Ok(())
}

pub fn capacity(v: &Vm) -> Result<u64> {
    let _guard = lock()?;
    let path = if v.live.observed.running {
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

// Intent may change during I/O. Only publication of the materialized storage
// revision retires this undo record.
#[derive(Serialize, Deserialize)]
struct Undo {
    generation: u64,
    restoring: bool,
    lengths: BTreeMap<String, u64>,
}

fn begin(v: &Vm, restoring: bool) -> Result<()> {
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
        generation: v.live.storage_revision,
        restoring,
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
    let dir = v.dir();
    let changes = dir.join("changes");
    if changes.join("undo").try_exists()? {
        let undo: Undo = serde_cbor::from_slice(&fs::read(changes.join("undo"))?)?;
        if undo.generation == v.live.storage_revision && (!undo.restoring || v.state == "restoring")
        {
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
                        let f = File::options().write(true).open(&path)?;
                        f.lock()?;
                        let before = changes.join(format!("resize-{name}"));
                        let current = f.metadata()?.len();
                        f.set_len(*len)?;
                        if current < *len && before.try_exists()? {
                            copy_range(&File::open(before)?, &f, current, current, *len - current)?;
                        }
                        f.unlock()?;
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

pub fn reconcile(v: &mut Vm) -> Result<()> {
    if v.live.owned == v.machine.volumes && !v.dir().join("changes").try_exists()? {
        return Ok(());
    }
    let _guard = lock()?;
    let current = load(&db()?, &v.namespace, &v.id)?;
    check_generation(v.generation, current.generation)?;
    if v.dir().join("changes").try_exists()? {
        recover(v)?;
    }
    if v.live.owned == v.machine.volumes {
        return Ok(());
    }
    begin(v, false)?;
    let result = edit(v).and_then(|_| {
        coordination::report(
            v,
            Report::Storage(v.live.storage_revision, v.machine.volumes.clone()),
        )
    });
    if let Err(e) = result {
        let current = load(&db()?, &v.namespace, &v.id)?;
        v.live.storage_revision = current.live.storage_revision;
        v.live.owned = current.live.owned;
        recover(v)?;
        return Err(e);
    }
    v.live.owned = v.machine.volumes.clone();
    finish(v)
}

fn edit(v: &Vm) -> Result<()> {
    let dir = v.dir();
    for (name, old) in &v.live.owned {
        let file = filename(name);
        let path = dir.join(&file);
        let Some(new) = v.machine.volumes.get(name).filter(|new| new.id == old.id) else {
            ensure!(path.metadata()?.nlink() == 1, "volume {name} is attached");
            fs::rename(&path, dir.join("changes").join(file))?;
            continue;
        };
        if new.size_bytes == old.size_bytes {
            continue;
        }
        let meta = path.metadata()?;
        let len = size(new)?;
        let consumers = disks(v, &path)?;
        ensure!(
            !consumers.iter().any(|peer| peer
                .live
                .transition
                .as_ref()
                .is_some_and(|tr| tr.slot == "disk")),
            "disk switch in progress"
        );
        let f = File::options().write(true).open(&path)?;
        f.lock()?;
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
        f.set_len(len)?;
        f.unlock()?;
    }
    for (name, spec) in &v.machine.volumes {
        if v.live.owned.get(name).is_none_or(|old| old.id != spec.id) {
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
    begin(v, true)?;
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
        if spec.id.is_empty() {
            spec.id = random(12)?;
        }
        if size(spec)? != len {
            spec.size_bytes = Some(len);
        }
    }
    v.live.owned = v.machine.volumes.clone();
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

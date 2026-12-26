//! Owned files are private to the catalog. Only a pinned, authorized inode
//! enters a VMM jail. Pins survive supervisor loss. The catalog protects mapped extents.
#[cfg(feature = "fault-injection")]
use crate::faults;
use crate::{
    Backend, CheckpointVolumeRef, Machine, Saved, SpecUpdate, State, Vm, catalog, ignore_not_found,
    lock_file, random, storage_root,
};
use anyhow::{Context, Result, ensure};
use pasiv_guest::send;
use rusqlite::Connection;
use rustix::fs::{
    Dir, FallocateFlags, Mode, OFlags, SeekFrom, fallocate, ioctl_ficlone, openat, seek,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub volume: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vm: Option<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    pub id: String,
    pub reference: VolumeRef,
    pub ro: bool,
    pub size: u64,
    pub pci: Option<String>,
}

impl Attachment {
    pub fn pin(&self, vm: &Vm, slot: &str) -> PathBuf {
        if slot == "disk" {
            vm.dir().join("block")
        } else {
            vm.dir().join("pins").join(&self.path(slot)[1..])
        }
    }

    pub fn path(&self, id: &str) -> String {
        format!("/{}/{id}", if self.ro { "ro" } else { "rw" })
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Transition {
    pub operation: String,
    pub slot: String,
    pub detach: bool,
    pub device: Attachment,
}

pub fn provision(vm: &Vm) -> Result<()> {
    for (name, spec) in &vm.machine.volumes {
        create(&vm.dir().join(filename(name)), spec)?;
    }
    Ok(())
}

pub fn identify(vm: &mut Vm, old: Option<&Vm>) -> Result<()> {
    for (name, volume) in &mut vm.machine.volumes {
        let existing = old.and_then(|previous| previous.machine.volumes.get(name));
        ensure!(
            volume.id.is_empty() || existing.is_some_and(|o| o.id == volume.id),
            "volume ID is assigned by the broker and immutable"
        );
        volume.id = match existing {
            Some(old) => old.id.clone(),
            None => random(12)?,
        };
    }
    for r in vm.machine.targets.volume_refs_mut() {
        if r.vm.as_ref() == Some(&vm.id) {
            r.vm = None;
        }
    }
    Ok(())
}

pub fn validate(vm: &Vm) -> Result<()> {
    for (name, spec) in &vm.machine.volumes {
        ensure!(name_ok(name), "invalid volume name {name}");
        ensure!(
            spec.size_bytes
                .is_none_or(|n| n > 0 && n <= i64::MAX as u64),
            "invalid volume size"
        );
        ensure!(
            spec.share.keys().all(|id| !id.is_empty() && id != &vm.id),
            "invalid volume share"
        );
    }
    for slot in vm.machine.targets.pmem_links.keys() {
        let index = slot.parse::<u8>().context("invalid pmem slot")?;
        ensure!(
            index < vm.machine.pmems && index.to_string() == *slot,
            "unavailable pmem slot"
        );
    }
    for (slot, refs) in vm.machine.targets.reset.iter().flatten() {
        ensure!(
            vm.machine.targets.pmem_links.contains_key(slot),
            "reset needs an assigned pmem slot"
        );
        // The owner's catalog entry protects the volume while it can be mapped.
        ensure!(
            refs.iter()
                .all(|r| r.vm.as_ref().is_some_and(|id| id != &vm.id)),
            "reset volumes must belong to another VM"
        );
    }
    for r in volume_refs(vm) {
        ensure!(
            name_ok(&r.volume)
                && r.vm.as_deref() != Some("")
                && r.size_bytes.is_none_or(|n| n > 0 && n <= i64::MAX as u64),
            "invalid volume reference"
        );
        if r.vm.as_ref().is_none_or(|id| id == &vm.id) {
            ensure!(
                vm.machine.volumes.contains_key(&r.volume),
                "unknown local volume {}",
                r.volume
            );
        }
    }
    Ok(())
}

pub fn validate_change(conn: &Connection, vm: &Vm, next: &Vm) -> Result<()> {
    let disk = &next.machine.targets.disk;
    if vm.state != State::Stopped && disk != &vm.machine.targets.disk {
        ensure!(
            disk.volume == vm.machine.targets.disk.volume && disk.vm == vm.machine.targets.disk.vm,
            "stop before switching disks"
        );
        ensure!(!vm.booting(), "disk boot in progress");
    }
    validate_imports(conn, next, Some(vm))?;
    for (slot, r) in &next.machine.targets.pmem_links {
        let key = format!("slot{slot}");
        let before = vm.machine.targets.pmem_links.get(slot);
        ensure!(
            vm.state == State::Stopped || before.is_none_or(|old| old == r),
            "detach pmem before replacement"
        );
        if before.is_none() {
            ensure!(
                !observed(vm).any(|(s, _)| s == key),
                "wait for confirmed pmem detachment"
            );
        }
    }
    if vm.machine.volumes == next.machine.volumes {
        return Ok(());
    }
    ensure!(vm.state != State::Restoring, "volume restore in progress");
    let peers = catalog::all_vms(conn)?;
    for (name, old) in &vm.machine.volumes {
        let new = next.machine.volumes.get(name);
        if new != Some(old) {
            validate_consumers(&peers, vm, name, old, new)?;
        }
    }
    Ok(())
}

pub fn validate_imports(conn: &Connection, vm: &Vm, old: Option<&Vm>) -> Result<()> {
    for id in vm.machine.volumes.values().flat_map(|vol| vol.share.keys()) {
        ensure!(
            catalog::global_vm(conn, id)?.is_some(),
            "unknown volume recipient"
        );
    }
    for (slot, r) in vm.desired_devices() {
        if old.is_some_and(|o| {
            o.machine.boot.backend == vm.machine.boot.backend && o.desired_device(&slot) == Some(r)
        }) {
            continue;
        }
        let (volume, _, _) = lookup(conn, vm, r)?;
        mapping(vm, &slot, r, size(&volume)?)?;
    }
    reset_volumes(conn, vm)?;
    Ok(())
}

/// Files that a reset may map into each PMEM slot, the slot's own first. Every
/// one stays referenced by the spec, so its owner cannot delete, replace,
/// shrink or revoke it. A reset can therefore switch between them on its own.
pub fn reset_volumes(
    conn: &Connection,
    vm: &Vm,
) -> Result<BTreeMap<String, Vec<(VolumeRef, PathBuf)>>> {
    let mut slots = BTreeMap::new();
    for (slot, refs) in vm.machine.targets.reset.iter().flatten() {
        let own = &vm.machine.targets.pmem_links[slot];
        let (volume, access, path) = lookup(conn, vm, own)?;
        let len = size(&volume)?;
        let mut files = vec![(own.clone(), path)];
        for r in refs {
            let (volume, ro, path) = lookup(conn, vm, r)?;
            ensure!(
                ro == access && size(&volume)? == len && r.size_bytes.is_none_or(|n| n == len),
                "reset volume {} differs in size or access from pmem slot {slot}",
                r.volume
            );
            files.push((r.clone(), path));
        }
        slots.insert(slot.clone(), files);
    }
    Ok(slots)
}

/// Map another file into a slot. The jail binds the directory of pins, so the
/// next VMM sees the new file under the same path.
pub fn repin(vm: &Vm, slot: &str, source: &Path) -> Result<()> {
    let slot = format!("slot{slot}");
    let device = vm.live.devices.get(&slot).context("missing device")?;
    ensure!(
        source.metadata()?.len() == device.size,
        "volume size changed"
    );
    let pin = device.pin(vm, &slot);
    ignore_not_found(fs::remove_file(&pin))?;
    Ok(fs::hard_link(source, pin)?)
}

/// Discard all changes since the checkpoint. The jail binds the disk's inode,
/// so replace its contents. Nothing may have the files open.
pub fn rewind(vm: &Vm, checkpoint: &Saved) -> Result<()> {
    let src = checkpoint.dir(vm);
    for name in files(&src)?.into_keys() {
        let name = filename(&name);
        let input = File::open(src.join(&name))?;
        let output = File::options()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(vm.dir().join(&name))?;
        // Cloning over a longer file would keep its tail.
        output.set_len(0)?;
        ioctl_ficlone(&output, &input).context("rewinding volume")?;
    }
    Ok(())
}

pub fn clone_range(
    vm: &Vm,
    source: &str,
    destination: &str,
    from: u64,
    to: u64,
    len: u64,
) -> Result<()> {
    let _guard = lock()?;
    let owned = |name: &str| -> Result<PathBuf> {
        ensure!(vm.machine.volumes.contains_key(name), "unknown volume");
        Ok(vm.dir().join(filename(name)))
    };
    let input = File::open(owned(source)?)?;
    let output = File::options().write(true).open(owned(destination)?)?;
    copy_range(&input, &output, from, to, len)
}

impl Saved {
    pub fn resolve_volumes(
        &mut self,
        vm: &Vm,
        selection: Option<Vec<CheckpointVolumeRef>>,
    ) -> Result<()> {
        let Some(selection) = selection else {
            return Ok(());
        };
        let mut names = BTreeSet::new();
        for CheckpointVolumeRef { vm: owner, volume } in selection {
            if let Some(owner) = owner {
                let owner = crate::internal_id(&owner);
                let device = vm
                    .live
                    .devices
                    .values()
                    .find(|a| {
                        a.reference.vm.as_ref() == Some(&owner) && a.reference.volume == volume
                    })
                    .with_context(|| format!("unknown attached import {owner}/{volume}"))?;
                if !self
                    .imports
                    .values()
                    .any(|r| r.vm == device.reference.vm && r.volume == volume)
                {
                    let local = format!("import-{}-{}", self.id, self.imports.len());
                    ensure!(
                        !vm.machine.volumes.contains_key(&local),
                        "private volume name in use"
                    );
                    self.imports.insert(local, device.reference.clone());
                }
            } else {
                ensure!(
                    vm.machine.volumes.contains_key(&volume),
                    "unknown volume {volume}"
                );
                names.insert(volume);
            }
        }
        self.volumes = Some(names);
        Ok(())
    }

    pub fn selection(&self, vm: &Vm) -> Option<Vec<CheckpointVolumeRef>> {
        let owned = self
            .volumes
            .as_ref()?
            .iter()
            .map(|name| CheckpointVolumeRef {
                vm: None,
                volume: name.clone(),
            });
        let imports = self.imports.values().map(|r| CheckpointVolumeRef {
            vm: r.vm.as_ref().map(|owner| vm.public_id(owner)),
            volume: r.volume.clone(),
        });
        Some(owned.chain(imports).collect())
    }

    pub fn preserved(&self, vm: &Vm) -> BTreeSet<String> {
        vm.machine
            .volumes
            .keys()
            .filter(|name| {
                self.volumes
                    .as_ref()
                    .is_some_and(|selected| !selected.contains(*name))
                    && !self.imports.contains_key(*name)
            })
            .cloned()
            .collect()
    }

    pub fn captures(&self, reference: &VolumeRef) -> bool {
        if reference.vm.is_none() {
            self.volumes
                .as_ref()
                .is_none_or(|selected| selected.contains(&reference.volume))
                || self.imports.contains_key(&reference.volume)
        } else {
            self.imports
                .values()
                .any(|source| source.vm == reference.vm && source.volume == reference.volume)
        }
    }

    pub fn localize(&self, r: &mut VolumeRef) {
        if let Some((name, _)) = self
            .imports
            .iter()
            .find(|(_, source)| source.vm == r.vm && source.volume == r.volume)
        {
            r.vm = None;
            r.volume.clone_from(name);
        }
    }

    pub fn localize_devices(&self, machine: &mut Machine) {
        self.localize(&mut machine.targets.disk);
        for r in machine.targets.pmem_links.values_mut() {
            self.localize(r);
        }
    }

    pub fn capture_storage(&self, vm: &Vm, dest: &Path) -> Result<()> {
        clone_storage(&vm.dir(), dest, self.volumes.as_ref(), true, true)?;
        // Use the authorized live pin, never a caller-supplied path into another VM.
        for (local, source) in &self.imports {
            let (slot, device) = vm
                .live
                .devices
                .iter()
                .find(|(_, a)| a.reference == *source)
                .context("import no longer attached")?;
            clone_file(&device.pin(vm, slot), &dest.join(filename(local)), 0o444)?;
        }
        Ok(())
    }
}

pub fn restore(vm: &mut Vm, checkpoint: &Saved) -> Result<()> {
    let src = checkpoint.dir(vm);
    let skip = checkpoint.preserved(vm);
    let _guard = lock()?;
    unused_except(vm, &skip)?;
    let dir = vm.dir();
    let saved = files(&src)?;
    if let Some(names) = &checkpoint.volumes {
        let expected = names
            .iter()
            .chain(checkpoint.imports.keys())
            .collect::<BTreeSet<_>>();
        ensure!(saved.keys().eq(expected), "checkpoint volume set changed");
    }
    for name in checkpoint.imports.keys() {
        if let Some(existing) = vm.machine.volumes.get(name) {
            // Repeated restores may replace a previous private backing, but
            // never overwrite an unrelated volume or expose it through grants.
            ensure!(
                existing.share.is_empty()
                    && volume_refs(vm).any(|r| r.vm.is_none() && r.volume == *name),
                "private checkpoint volume {name} is already in use"
            );
        }
    }
    checkpoint.localize_devices(&mut vm.machine);
    begin_edit(vm, None)?;
    for name in vm
        .machine
        .volumes
        .keys()
        .filter(|name| !skip.contains(*name))
        .map(|n| filename(n))
        .chain(["tpm-state".into()])
    {
        if dir.join(&name).try_exists()? {
            fs::rename(dir.join(&name), dir.join("changes").join(&name))?;
        }
    }
    clone_storage(&src, &dir, None, false, false)?;
    vm.machine
        .volumes
        .retain(|name, _| skip.contains(name) || saved.contains_key(name));
    for (name, len) in saved {
        let spec = vm.machine.volumes.entry(name).or_default();
        if spec.id.is_empty() {
            spec.id = random(12)?;
        }
        if size(spec)? != len {
            spec.size_bytes = Some(len);
        }
    }
    vm.validate()
        .context("checkpoint volumes do not match disk or pmem references")?;
    Ok(())
}

// The directory lock excludes replacement. The volume lock excludes new mappings
// until the broker commits the file sizes or rolls them back.
pub fn with_edit(
    db: &catalog::Catalog,
    before: &Vm,
    change: &SpecUpdate,
    publish: impl FnOnce(&mut Connection) -> Result<Vm>,
) -> Result<Vm> {
    let dir = File::open(before.dir())?;
    dir.try_lock().context("VM storage busy")?;
    let _guard = lock()?;
    ensure!(!pending(before)?, "storage recovery pending");
    // File I/O stays outside the SQLite writer. Revalidate at publication
    // because intent, grants and device completions can change meanwhile.
    let next = catalog::validate_update(&db.lock(), before, change)?;
    match edit(before, &next).and_then(|_| publish(&mut db.lock())) {
        Ok(committed) => {
            if let Err(e) = finish_edit(&committed) {
                eprintln!("retiring storage journal: {e:#}");
            }
            Ok(committed)
        }
        Err(e) => {
            let current = catalog::load(&db.lock(), &before.namespace, &before.id);
            current
                .and_then(|current| recover_edit(&current))
                .with_context(|| format!("volume edit failed: {e:#}; rollback failed"))?;
            Err(e)
        }
    }
}

pub fn recover_pending(conn: &Connection, vm: &Vm) -> Result<()> {
    if vm.state != State::Restoring && pending(vm)? {
        let _guard = lock()?;
        let current = catalog::load(conn, &vm.namespace, &vm.id)?;
        if current.state != State::Restoring {
            recover_edit(&current)?;
        }
    }
    Ok(())
}

pub fn rollback_restore(vm: &Vm) -> Result<()> {
    let _guard = lock()?;
    recover_edit(vm)
}

pub fn finish_edit(vm: &Vm) -> Result<()> {
    let changes = vm.dir().join("changes");
    if changes.try_exists()? {
        let retired = vm.dir().join("retired");
        ignore_not_found(fs::remove_dir_all(&retired))?;
        fs::rename(changes, &retired)?;
        fs::remove_dir_all(retired)?;
    }
    Ok(())
}

pub fn pending(vm: &Vm) -> Result<bool> {
    Ok(vm.dir().join("changes").try_exists()?)
}

// Intent may change during I/O. Only publication of the materialized storage
// revision retires this undo record.
#[derive(Serialize, Deserialize)]
struct Undo {
    storage_revision: u64,
    shrink_offsets: BTreeMap<String, u64>,
    restoring: bool,
    lengths: BTreeMap<String, u64>,
}

fn begin_edit(vm: &Vm, next: Option<&Machine>) -> Result<()> {
    let restoring = next.is_none();
    let dir = vm.dir();
    let mut lengths = files(&dir)?
        .into_iter()
        .map(|(n, len)| (filename(&n), len))
        .collect::<BTreeMap<_, _>>();
    if restoring && dir.join("tpm-state").try_exists()? {
        lengths.insert("tpm-state".into(), dir.join("tpm-state").metadata()?.len());
    }
    // A replay can find the original length already restored but the tail
    // only partially copied. Record where to restart before touching the disk.
    let mut shrink_offsets = BTreeMap::new();
    if let Some(machine) = next {
        for (name, volume) in &machine.volumes {
            let file = filename(name);
            let offset = size(volume)?;
            if lengths.get(&file).is_some_and(|len| offset < *len) {
                shrink_offsets.insert(file, offset);
            }
        }
    }
    let changes = dir.join("changes");
    fs::create_dir(&changes)?;
    let undo = Undo {
        storage_revision: vm.live.storage_revision,
        shrink_offsets,
        restoring,
        lengths,
    };
    fs::write(changes.join("tmp"), serde_cbor::to_vec(&undo)?)?;
    fs::rename(changes.join("tmp"), changes.join("undo"))?;
    Ok(())
}

fn edit(before: &Vm, vm: &Vm) -> Result<()> {
    begin_edit(before, Some(&vm.machine))?;
    let dir = vm.dir();
    for (name, old) in &before.machine.volumes {
        let disk_name = filename(name);
        let path = dir.join(&disk_name);
        let Some(new) = vm.machine.volumes.get(name).filter(|new| new.id == old.id) else {
            ensure!(path.metadata()?.nlink() == 1, "volume {name} is attached");
            fs::rename(&path, dir.join("changes").join(disk_name))?;
            continue;
        };
        if new.size_bytes == old.size_bytes {
            continue;
        }
        let meta = path.metadata()?;
        let len = size(new)?;
        let file = File::options().write(true).open(&path)?;
        file.try_lock().context("volume busy")?;
        if len < meta.len() {
            // Retain original extents for rollback without replacing an inode
            // that an active block consumer has open.
            let changes = dir.join("changes");
            clone_file(&path, &changes.join("shrinking"), 0o600)?;
            fs::rename(
                changes.join("shrinking"),
                changes.join(format!("resize-{disk_name}")),
            )?;
        }
        file.set_len(len)?;
        file.unlock()?;
    }
    for (name, spec) in &vm.machine.volumes {
        if !before.machine.volumes.contains_key(name) {
            create(&dir.join(filename(name)), spec)?;
        }
    }
    #[cfg(feature = "fault-injection")]
    faults::hold(dir.join("hold-edit"))?;
    Ok(())
}

fn recover_edit(vm: &Vm) -> Result<()> {
    let dir = vm.dir();
    let changes = dir.join("changes");
    let journal = changes.join("undo");
    if !journal.try_exists()? {
        return finish_edit(vm);
    }
    let undo: Undo = serde_cbor::from_slice(&fs::read(journal)?)?;
    let committed = undo.storage_revision != vm.live.storage_revision
        || (undo.restoring && vm.state != State::Restoring);
    if committed {
        return finish_edit(vm);
    }

    let mut names = files(&dir)?
        .keys()
        .map(|name| filename(name))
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
        } else if let Some(&len) = undo.lengths.get(&name) {
            let backup = changes.join(format!("resize-{name}"));
            undo_resize(&path, len, &backup, undo.shrink_offsets.get(&name).copied())?;
        } else {
            ignore_not_found(fs::remove_file(path))?;
        }
    }
    finish_edit(vm)
}

fn undo_resize(path: &Path, len: u64, backup: &Path, offset: Option<u64>) -> Result<()> {
    let tail = if backup.try_exists()? {
        let offset = offset.context("missing shrink offset")?;
        ensure!(offset < len, "invalid shrink offset");
        Some((File::open(backup)?, offset))
    } else {
        None
    };
    if tail.is_none() && path.metadata()?.len() == len {
        return Ok(());
    }

    let file = File::options().write(true).open(path)?;
    file.lock()?;
    file.set_len(len)?;
    if let Some((original, offset)) = tail {
        fault_point!("rollback.extended");
        copy_range(&original, &file, offset, offset, len - offset)?;
    }
    Ok(())
}

pub fn files_changed(old: &Machine, new: &Machine) -> bool {
    old.volumes.len() != new.volumes.len()
        || old.volumes.iter().any(|(name, spec)| {
            new.volumes
                .get(name)
                .is_none_or(|n| n.size_bytes != spec.size_bytes)
        })
}

impl Vm {
    pub fn desired_devices(&self) -> impl Iterator<Item = (String, &VolumeRef)> {
        std::iter::once(("disk".into(), &self.machine.targets.disk)).chain(
            self.machine
                .targets
                .pmem_links
                .iter()
                .map(|(i, r)| (format!("slot{i}"), r)),
        )
    }

    fn desired_device(&self, slot: &str) -> Option<&VolumeRef> {
        if slot == "disk" {
            Some(&self.machine.targets.disk)
        } else {
            self.machine
                .targets
                .pmem_links
                .get(slot.strip_prefix("slot")?)
        }
    }

    pub fn devices_match(&self) -> bool {
        self.live.devices.len() == 1 + self.machine.targets.pmem_links.len()
            && self
                .live
                .devices
                .iter()
                .all(|(slot, a)| self.desired_device(slot) == Some(&a.reference))
    }
}

pub fn reserve(
    conn: &Connection,
    vm: &Vm,
    slot: &str,
    r: &VolumeRef,
    pins: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<Attachment> {
    let (volume, mut ro, path) = lookup(conn, vm, r)?;
    // A resumed read-only device must use the same VMM path and access mode,
    // even when its backing is now a private copy.
    if r.vm.is_none()
        && let Some(id) = &vm.live.restoring_checkpoint
    {
        let checkpoint = vm.saved(Some(id))?;
        if let Some(saved) = checkpoint.devices.get(slot) {
            let mut saved_ref = saved.reference.clone();
            checkpoint.localize(&mut saved_ref);
            if saved_ref.vm.is_none() && saved_ref.volume == r.volume {
                ro = saved.ro;
            }
        }
    }
    let len = path.metadata()?.len();
    ensure!(len == size(&volume)?, "volume size changed");
    let device = Attachment {
        size: mapping(vm, slot, r, len)?,
        id: volume.id,
        reference: r.clone(),
        ro,
        pci: None,
    };
    if let Some(current) = vm.live.devices.get(slot) {
        ensure!(
            slot == "disk" && current.id == device.id && current.ro == ro,
            "device still attached"
        );
    } else {
        pins.push((path, device.pin(vm, slot)));
    }
    Ok(device)
}

pub fn begin_transition(
    conn: &Connection,
    vm: &Vm,
    slot: String,
    pins: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<Transition> {
    let desired = vm.desired_device(&slot);
    let device = match desired {
        Some(r) => reserve(conn, vm, &slot, r, pins)?,
        None => vm
            .live
            .devices
            .get(&slot)
            .context("missing device")?
            .clone(),
    };
    Ok(Transition {
        operation: random(12)?,
        slot,
        detach: desired.is_none(),
        device,
    })
}

pub fn prepare_pins(vm: &Vm) -> Result<()> {
    clear_pins(vm)?;
    let dir = vm.dir().join("pins");
    for mode in ["ro", "rw"] {
        fs::create_dir_all(dir.join(mode))?;
    }
    Ok(())
}

pub fn unpin_all(vm: &Vm) -> Result<()> {
    let _guard = lock()?;
    clear_pins(vm)
}

fn clear_pins(vm: &Vm) -> Result<()> {
    ignore_not_found(fs::remove_file(vm.dir().join("block")))?;
    ignore_not_found(fs::remove_dir_all(vm.dir().join("pins")))
}

pub fn unused(vm: &Vm) -> Result<()> {
    unused_except(vm, &BTreeSet::new())
}

fn unused_except(vm: &Vm, skip: &BTreeSet<String>) -> Result<()> {
    for name in vm
        .machine
        .volumes
        .keys()
        .filter(|name| !skip.contains(*name))
    {
        ensure!(
            vm.dir().join(filename(name)).metadata()?.nlink() == 1,
            "volume {name} is attached"
        );
    }
    Ok(())
}

pub fn capacity(vm: &Vm) -> Result<u64> {
    let _guard = lock()?;
    if let Some(disk) = vm.live.devices.get("disk") {
        return Ok(disk.size);
    }
    Ok(lookup(&catalog::db()?, vm, &vm.machine.targets.disk)?
        .2
        .metadata()?
        .len())
}

pub fn observed(vm: &Vm) -> impl Iterator<Item = (&str, &Attachment)> {
    vm.live
        .devices
        .iter()
        .map(|(slot, a)| (slot.as_str(), a))
        .chain(
            vm.live
                .transition
                .iter()
                .map(|tr| (tr.slot.as_str(), &tr.device)),
        )
}

pub fn can_retire(conn: &Connection, vm: &Vm) -> Result<()> {
    can_retire_except(conn, vm, &BTreeSet::new())
}

pub fn can_retire_except(conn: &Connection, vm: &Vm, skip: &BTreeSet<String>) -> Result<()> {
    ensure!(
        catalog::all_vms(conn)?
            .iter()
            .all(|peer| imports(peer, vm).all(|name| skip.contains(name))),
        "volume is desired or attached by another VM"
    );
    Ok(())
}

fn validate_consumers(
    peers: &[Vm],
    owner: &Vm,
    name: &str,
    old: &Volume,
    new: Option<&Volume>,
) -> Result<()> {
    for peer in peers {
        let mapped = observed(peer)
            .filter(|(_, a)| a.id == old.id)
            .map(|(_, a)| a.size)
            .max();
        // A running sandbox can map any of its reset volumes at any time.
        let mapped = match mapped {
            None if peer.state != State::Stopped
                && peer
                    .machine
                    .targets
                    .reset
                    .iter()
                    .flat_map(BTreeMap::values)
                    .flatten()
                    .any(|r| r.vm.as_ref() == Some(&owner.id) && r.volume == name) =>
            {
                Some(size(old)?)
            }
            mapped => mapped,
        };
        if mapped.is_none() && !imports(peer, owner).any(|n| n == name) {
            continue;
        }
        let spec = new.context("volume desired or attached")?;
        ensure!(
            spec.share.get(&peer.id) == old.share.get(&peer.id),
            "detach volume {name} before changing its grant"
        );
        if let Some(len) = mapped
            && spec.size_bytes != old.size_bytes
        {
            ensure!(
                len <= size(spec)?,
                "volume {name} has a larger active mapping"
            );
            let attaching = peer
                .live
                .transition
                .as_ref()
                .is_some_and(|tr| tr.device.id == old.id && !tr.detach);
            ensure!(!peer.booting() && !attaching, "attachment in progress");
        }
    }
    Ok(())
}

fn lookup(conn: &Connection, vm: &Vm, r: &VolumeRef) -> Result<(Volume, bool, PathBuf)> {
    let remote;
    let owner = if let Some(id) = &r.vm {
        remote = catalog::global_vm(conn, id)?.context("unknown volume owner")?;
        ensure!(remote.state != State::Restoring, "volume owner restoring");
        ensure!(!pending(&remote)?, "volume owner busy");
        &remote
    } else {
        vm
    };
    let volumes = owner
        .live
        .restored_volumes
        .as_ref()
        .unwrap_or(&owner.machine.volumes);
    let spec = volumes.get(&r.volume).context("unknown volume")?;
    let ro = owner.id != vm.id
        && *spec
            .share
            .get(&vm.id)
            .context("volume is not shared with this VM")?
            == Grant::Ro;
    Ok((spec.clone(), ro, owner.dir().join(filename(&r.volume))))
}

// Only an existing block device can expose a shorter prefix. A new VMM
// or PMEM device takes its geometry from the entire backing file.
fn mapping(vm: &Vm, slot: &str, r: &VolumeRef, len: u64) -> Result<u64> {
    let n = r.size_bytes.unwrap_or(len);
    let resize = slot == "disk" && !vm.booting() && vm.live.devices.contains_key("disk");
    ensure!(
        n == len || (resize && n < len),
        "attachment size does not match volume"
    );
    if slot == "disk" {
        ensure!(n.is_multiple_of(512), "disk size must be sector aligned");
    }
    if slot != "disk" && vm.machine.boot.backend == Backend::CloudHypervisor {
        ensure!(
            n.is_multiple_of(2 << 20),
            "Cloud Hypervisor pmem requires a multiple of 2 MiB"
        );
    }
    Ok(n)
}

// A foreign reference reserves its grant even while stopped. Both ends of
// an in-flight transition reserve their mapped extents until confirmation.
fn imports<'a>(peer: &'a Vm, owner: &'a Vm) -> impl Iterator<Item = &'a str> {
    volume_refs(peer)
        .chain(observed(peer).map(|(_, a)| &a.reference))
        .filter(move |r| r.vm.as_ref() == Some(&owner.id))
        .map(|r| r.volume.as_str())
}

fn volume_refs(vm: &Vm) -> impl Iterator<Item = &VolumeRef> {
    vm.machine.targets.volume_refs()
}

pub(super) struct Snapshot {
    vm: Value,
    files: BTreeMap<String, File>,
}

impl Snapshot {
    pub fn capture(vm: &Vm) -> Result<Self> {
        ensure!(!vm.state.running(), "stop first");
        if !vm.machine.exportable {
            return Ok(Self {
                vm: vm.resource(),
                files: BTreeMap::new(),
            });
        }
        let dir = directory(&File::open(storage_root())?, vm.storage())?;
        let files = pin(&dir, vm)?;
        Ok(Self {
            vm: vm.resource(),
            files,
        })
    }

    pub fn stream(self, mut output: impl Write) -> Result<()> {
        send(&mut output, &Item::Begin { vm: &self.vm })?;
        let mut buf = vec![0; CHUNK];
        for (path, file) in self.files {
            let (prefix, name) = path
                .rsplit_once('/')
                .map_or((String::new(), path.as_str()), |(p, n)| {
                    (format!("{p}/"), n)
                });
            let path = if !prefix.ends_with("state/")
                && let Some(volume) = name.strip_prefix("volume-")
            {
                format!("{prefix}volumes/{volume}")
            } else {
                path
            };
            let size = file.metadata()?.len();
            send(&mut output, &Item::File { path: &path, size })?;
            for_data(&file, size, 1, &mut buf, |offset, data| {
                send(&mut output, &Item::Data { offset, data })
            })?;
            send(&mut output, &Item::EndFile)?;
        }
        send(output, &Item::Done)
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Item<'a> {
    Begin {
        vm: &'a Value,
    },
    File {
        path: &'a str,
        size: u64,
    },
    Data {
        offset: u64,
        #[serde(with = "serde_bytes")]
        data: &'a [u8],
    },
    EndFile,
    Done,
}

// Capture under the VM lock. Anonymous reflinks survive rename and unlink,
// and dropping the last descriptor cleans up even on disconnect or crash.

const CHUNK: usize = 256 * 1024;

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);

pub fn sources(dir: &File, checkpoints: &[Saved]) -> Result<BTreeMap<String, File>> {
    fn add(
        files: &mut BTreeMap<String, File>,
        parent: &File,
        prefix: &str,
        name: &str,
        optional: bool,
    ) -> Result<()> {
        let file = match openat(parent, name, READ, Mode::empty()) {
            Err(rustix::io::Errno::NOENT) if optional => return Ok(()),
            result => File::from(result?),
        };
        ensure!(file.metadata()?.is_file(), "expected regular file");
        files.insert(format!("{prefix}{name}"), file);
        Ok(())
    }

    fn add_storage(files: &mut BTreeMap<String, File>, parent: &File, prefix: &str) -> Result<()> {
        add(files, parent, prefix, "disk", true)?;
        for entry in Dir::read_from(parent)? {
            let entry = entry?;
            let file = entry.file_name().to_str()?;
            if let Some(name) = file.strip_prefix("volume-") {
                ensure!(name_ok(name) && name != "root", "invalid volume name");
                add(files, parent, prefix, file, false)?;
            }
        }
        add(files, parent, prefix, "tpm-state", true)
    }
    let mut files = BTreeMap::new();
    add_storage(&mut files, dir, "")?;
    for saved in checkpoints {
        let checkpoint = directory(dir, &saved.name())?;
        let prefix = format!("{}/", saved.name());
        add_storage(&mut files, &checkpoint, &prefix)?;
        if saved.mode.is_none() {
            continue;
        }
        let prefix = format!("{prefix}state/");
        let state = directory(&checkpoint, "state")?;
        for entry in Dir::read_from(&state)? {
            let entry = entry?;
            let name = entry.file_name().to_str()?;
            if matches!(name, "." | "..") {
                continue;
            }
            ensure!(
                !name.contains(['\\', ':']) && !name.chars().any(char::is_control),
                "invalid state filename"
            );
            add(&mut files, &state, &prefix, name, false)?;
        }
    }
    Ok(files)
}

fn directory(parent: &File, name: &str) -> Result<File> {
    Ok(openat(parent, name, READ | OFlags::DIRECTORY, Mode::empty())?.into())
}

// Open descriptors pin immutable checkpoints even after unlink. A stopped
// disk also needs a stable view if its owner starts after we drop the lock.
pub fn pin(dir: &File, vm: &Vm) -> Result<BTreeMap<String, File>> {
    let mut files = sources(dir, &vm.checkpoints)?;
    if vm.state != State::Stopped {
        return Ok(files);
    }
    for (path, file) in &mut files {
        if path.contains('/') {
            continue;
        }
        let clone = File::from(openat(
            dir,
            ".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        ioctl_ficlone(&clone, &*file).context("pinning storage")?;
        *file = clone;
    }
    Ok(files)
}

// Order: supervisor command lock, volume lock, then catalog transaction.
// Never wait for another supervisor while holding the volume lock.
pub fn lock() -> Result<File> {
    lock_file("volumes.lock")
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

pub fn size(spec: &Volume) -> Result<u64> {
    if let Some(n) = spec.size_bytes {
        return Ok(n);
    }
    let stat = rustix::fs::statvfs(storage_root())?;
    Ok(stat.f_blocks * stat.f_frsize)
}

fn create(path: &Path, spec: &Volume) -> Result<()> {
    let f = File::create_new(path)?;
    f.set_len(size(spec)?)?;
    // The storage directory is under a root-only parent. Inside the jail the mount flags
    // enforce each grant independently of the VMM's transient uid.
    f.set_permissions(fs::Permissions::from_mode(0o666))?;
    Ok(())
}

fn clone_storage(
    src: &Path,
    dst: &Path,
    selected: Option<&BTreeSet<String>>,
    readonly: bool,
    sync: bool,
) -> Result<()> {
    let names = match selected {
        Some(names) => names.clone(),
        None => files(src)?.into_keys().collect(),
    };
    for file in names.into_iter().map(|name| filename(&name)).chain(
        src.join("tpm-state")
            .try_exists()?
            .then(|| "tpm-state".into()),
    ) {
        let mode = if readonly {
            if file == "tpm-state" { 0o400 } else { 0o444 }
        } else {
            storage_mode(&file)
        };
        let input = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(src.join(&file))?;
        ensure!(input.metadata()?.is_file(), "expected regular file");
        clone_open_inner(&input, &dst.join(&file), mode, sync)?;
    }
    Ok(())
}

pub fn clone_file(src: &Path, dst: &Path, mode: u32) -> Result<()> {
    let input = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src)?;
    ensure!(input.metadata()?.is_file(), "expected regular file");
    clone_open(&input, dst, mode)
}

pub(super) fn link_or_clone_open(input: &File, dst: &Path, mode: u32) -> Result<()> {
    // Share immutable read-only checkpoint inodes across copies so clones skip
    // redundant reflinks/fsyncs and hit the warm Linux page cache.
    if mode & 0o222 == 0 && input.metadata()?.permissions().mode() & 0o222 == 0 {
        let fd_path = format!("/proc/self/fd/{}", input.as_raw_fd());
        match rustix::fs::linkat(
            rustix::fs::CWD,
            &fd_path,
            rustix::fs::CWD,
            dst,
            rustix::fs::AtFlags::SYMLINK_FOLLOW,
        ) {
            Ok(()) => return Ok(()),
            Err(
                rustix::io::Errno::PERM
                | rustix::io::Errno::ACCESS
                | rustix::io::Errno::XDEV
                | rustix::io::Errno::MLINK,
            ) => {}
            Err(e) => return Err(e.into()),
        }
    }
    clone_open(input, dst, mode)
}

pub(super) fn clone_open(input: &File, dst: &Path, mode: u32) -> Result<()> {
    clone_open_inner(input, dst, mode, true)
}

fn clone_open_inner(input: &File, dst: &Path, mode: u32, sync: bool) -> Result<()> {
    let output = File::create_new(dst)?;
    fault_point!("clone.created");
    ioctl_ficlone(&output, input)
        .context("cloning disk or snapshot (store requires reflink support)")?;
    output.set_permissions(fs::Permissions::from_mode(mode))?;
    if sync {
        output.sync_all()?;
    }
    fault_point!("disk.cloned");
    Ok(())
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

pub fn storage_mode(path: &str) -> u32 {
    if path.contains("/state/") {
        0o444
    } else if Path::new(path).ends_with("tpm-state") {
        if path.starts_with("checkpoint-") {
            0o400
        } else {
            0o600
        }
    } else if path.starts_with("checkpoint-") {
        0o444
    } else {
        0o666
    }
}

pub fn filename(name: &str) -> String {
    if name == "root" {
        "disk".into()
    } else {
        format!("volume-{name}")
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

fn volume_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let id = String::deserialize(d)?;
    if id.is_empty() {
        return Err(serde::de::Error::custom("empty volume ID"));
    }
    Ok(id)
}

pub fn vm_hash(vm: &Vm) -> Result<String> {
    ensure!(vm.state == State::Stopped, "stop first");
    let mut hash = blake3::Hasher::new_derive_key("pasiv VM contents v1");
    let mut buf = vec![0; CHUNK];
    let dir = directory(&File::open(storage_root())?, vm.storage())?;
    let files = sources(&dir, &vm.checkpoints)?;
    // Frozen is local lifecycle policy, retained by replace.
    let mut contents = vm.machine.clone();
    contents.frozen = false;
    for volume in contents.volumes.values_mut() {
        volume.id.clear();
    }
    let mut checkpoints = vm.checkpoints.clone();
    for c in &mut checkpoints {
        for a in c.devices.values_mut().filter(|a| a.reference.vm.is_none()) {
            a.id.clear();
        }
    }
    hash.update(&serde_cbor::to_vec(&(
        &contents,
        &checkpoints,
        files.len(),
    ))?);
    for (path, file) in files {
        hash.update(&serde_cbor::to_vec(&path)?);
        hash.update(file_hash(&file, &mut buf)?.as_bytes());
    }
    Ok(hash.finalize().to_hex().to_string())
}

fn file_hash(file: &File, buf: &mut [u8]) -> Result<blake3::Hash> {
    const BLOCK: usize = 4096;
    let size = file.metadata()?.len();
    let mut hash = blake3::Hasher::new();
    hash.update(&size.to_le_bytes());
    for_data(file, size, BLOCK as u64, buf, |offset, data| {
        for (i, block) in data.chunks(BLOCK).enumerate() {
            if block.iter().any(|&b| b != 0) {
                hash.update(&(offset + (i * BLOCK) as u64).to_le_bytes());
                hash.update(block);
            }
        }
        Ok(())
    })?;
    Ok(hash.finalize())
}

// Skip holes in exported files and unplugged RAM. Round extents outwards
// for hashing so each aligned block is visited at most once.
fn for_extents(
    file: &File,
    size: u64,
    align: u64,
    mut visit: impl FnMut(u64, u64) -> Result<()>,
) -> Result<()> {
    let mut offset = 0;
    while offset < size {
        let start = match seek(file, SeekFrom::Data(offset)) {
            Ok(pos) => pos,
            Err(rustix::io::Errno::NXIO) => break,
            Err(e) => return Err(e.into()),
        };
        let end = seek(file, SeekFrom::Hole(start))?;
        ensure!(start < end && end <= size, "invalid file extent");
        let end = end.next_multiple_of(align).min(size);
        visit(start / align * align, end)?;
        offset = end;
    }
    Ok(())
}

fn for_data(
    file: &File,
    size: u64,
    align: u64,
    buf: &mut [u8],
    mut visit: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<()> {
    for_extents(file, size, align, |mut offset, end| {
        while offset < end {
            let len = (end - offset).min(buf.len() as u64) as usize;
            file.read_exact_at(&mut buf[..len], offset)?;
            visit(offset, &buf[..len])?;
            offset += len as u64;
        }
        Ok(())
    })
}

// Reclaim zero-filled pages without copying the RAM image or changing offsets.
const PAGE: usize = 4096;

const BUFFER: usize = 1024 * 1024;

pub(super) fn punch_zeros(file: &File, size: u64) -> Result<()> {
    let mut buffer = vec![0; BUFFER];
    for_extents(file, size, 1, |mut pos, end| {
        // Keep runs open across read boundaries, batching adjacent pages.
        let mut start = pos;
        while pos < end {
            let len = (end - pos).min(BUFFER as u64) as usize;
            file.read_exact_at(&mut buffer[..len], pos)?;
            for page in buffer[..len].chunks(PAGE) {
                if page != [0; PAGE] {
                    punch(file, start, pos)?;
                    start = pos + page.len() as u64;
                }
                pos += page.len() as u64;
            }
        }
        punch(file, start, end)
    })
}

fn punch(file: &File, start: u64, end: u64) -> Result<()> {
    if start < end {
        fallocate(
            file,
            FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
            start,
            end - start,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BootMode;
    use pasiv_guest::recv;
    use serde_json::json;
    use std::env;
    use std::os::unix::net::UnixStream;

    use rustix::fs::{MemfdFlags, memfd_create};

    use serde_cbor::Value as Cbor;

    use std::os::unix::fs::symlink;

    #[test]
    fn empty_selection_keeps_pinned_and_new_volumes_through_restore_and_rollback() -> Result<()> {
        let mut vm = Vm::new("test", Machine::default())?;
        vm.machine.volumes.get_mut("root").unwrap().size_bytes = Some(4096);
        identify(&mut vm, None)?;
        fs::create_dir_all(vm.dir())?;
        provision(&vm)?;
        let disk = vm.dir().join("disk");
        let mut checkpoint = saved("empty");
        checkpoint.volumes = Some(BTreeSet::new());
        fs::create_dir(checkpoint.dir(&vm))?;
        checkpoint.capture_storage(&vm, &checkpoint.dir(&vm))?;
        assert!(!checkpoint.dir(&vm).join("disk").exists());
        fs::hard_link(&disk, vm.dir().join("pin"))?;
        let inode = disk.metadata()?.ino();
        let added = vm.dir().join("volume-added");
        fs::write(&added, b"later")?;
        vm.machine.volumes.insert("added".into(), Volume::default());
        vm.state = State::Restoring;
        assert!(unused(&vm).is_err());
        let mut next = vm.clone();
        restore(&mut next, &checkpoint)?;
        assert_eq!(next.machine.volumes.len(), 2);
        assert!(next.machine.volumes["root"] == vm.machine.volumes["root"]);
        assert_eq!(disk.metadata()?.ino(), inode);
        assert!(added.exists());
        rollback_restore(&vm)?;
        assert_eq!(fs::read(added)?, b"later");
        assert_eq!(disk.metadata()?.ino(), inode);
        Ok(())
    }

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

    #[test]
    fn sparse_hash_is_independent_of_allocation() -> Result<()> {
        let disk = File::from(memfd_create("disk", MemfdFlags::CLOEXEC)?);
        let size = (1u64 << 40) + 7;
        disk.set_len(size)?;
        let mut buf = vec![0; CHUNK];
        let empty = file_hash(&disk, &mut buf)?;
        disk.write_all_at(&[0; 8192], 0)?;
        assert_eq!(empty, file_hash(&disk, &mut buf)?);
        disk.write_all_at(&[1], size - 1)?;
        let last = file_hash(&disk, &mut buf)?;
        assert_ne!(empty, last);
        disk.write_all_at(&[0], size - 1)?;
        disk.write_all_at(&[1], 6)?;
        assert_ne!(last, file_hash(&disk, &mut buf)?);
        disk.write_all_at(&[0], 6)?;
        assert_eq!(empty, file_hash(&disk, &mut buf)?);
        disk.set_len(size - 1)?;
        assert_ne!(empty, file_hash(&disk, &mut buf)?);
        Ok(())
    }

    #[test]
    fn metadata_only_export() -> Result<()> {
        let mut v = Vm::new("test", serde_json::from_value(json!({"exportable":false}))?)?;
        let vm = &mut v;
        vm.checkpoints.push(saved("a"));
        vm.state = State::Running;
        assert!(matches!(Snapshot::capture(vm), Err(e) if e.to_string() == "stop first"));
        vm.state = State::Stopped;

        let mut bytes = vec![];
        Snapshot::capture(vm)?.stream(&mut bytes)?;
        let mut input = &bytes[..];
        let begin = recv::<Value>(&mut input)?;
        assert_eq!(begin, json!({"type":"begin","vm":vm.resource()}));
        assert_eq!(begin["vm"]["spec"]["exportable"], false);
        assert_eq!(begin["vm"]["status"]["checkpoints"][0]["kind"], "full");
        assert_eq!(recv::<Value>(&mut input)?, json!({"type":"done"}));
        assert!(input.is_empty());
        Ok(())
    }

    #[test]
    fn sparse_sequence() -> Result<()> {
        let disk = File::from(memfd_create("disk", MemfdFlags::CLOEXEC)?);
        let start = 1u64 << 33;
        disk.write_all_at(&vec![7; CHUNK + 4096], start)?;
        disk.set_len(start * 2)?;
        let snapshot = Snapshot {
            vm: json!({"vm":"test"}),
            files: BTreeMap::from([("disk".into(), disk)]),
        };
        let mut bytes = vec![];
        snapshot.stream(&mut bytes)?;
        let mut input = &bytes[..];
        assert_eq!(
            recv::<Value>(&mut input)?,
            json!({"type":"begin","vm":{"vm":"test"}})
        );
        assert_eq!(
            recv::<Value>(&mut input)?,
            json!({"type":"file","path":"disk","size":start*2})
        );
        for (offset, len) in [(start, CHUNK), (start + CHUNK as u64, 4096)] {
            let item: BTreeMap<String, Cbor> = recv(&mut input)?;
            assert_eq!(item["type"], Cbor::Text("data".into()));
            assert_eq!(item["offset"], Cbor::Integer(offset.into()));
            assert!(item["data"] == Cbor::Bytes(vec![7; len]));
        }
        assert_eq!(recv::<Value>(&mut input)?, json!({"type":"end_file"}));
        assert_eq!(recv::<Value>(&mut input)?, json!({"type":"done"}));
        assert!(input.is_empty());
        Ok(())
    }

    fn saved(id: &str) -> Saved {
        Saved {
            id: id.into(),
            volumes: None,
            imports: Default::default(),
            mode: Some(BootMode::Initrd),
            devices: Default::default(),
        }
    }

    #[test]
    fn pinned_checkpoints_survive_concurrent_unlink() -> Result<()> {
        let base = env::temp_dir().join(random(12)?);
        let mut vm = Vm::new("test", Machine::default())?;
        vm.state = State::Running;
        vm.checkpoints = vec![saved("one"), saved("two")];
        for c in &vm.checkpoints {
            let path = base.join(c.name());
            fs::create_dir_all(path.join("state"))?;
            fs::write(path.join("disk"), c.id.as_bytes())?;
            fs::write(path.join("state/ram"), b"ram")?;
        }
        let files = pin(&File::open(&base)?, &vm)?;
        fs::remove_dir_all(&base)?;
        assert_eq!(files.len(), 4);
        for c in &vm.checkpoints {
            let mut buf = [0; 3];
            files[&format!("{}/disk", c.name())].read_exact_at(&mut buf, 0)?;
            assert_eq!(buf, c.id.as_bytes());
        }
        Ok(())
    }

    #[test]
    fn only_active_regular_files() -> Result<()> {
        let base = env::temp_dir().join(random(12)?);
        fs::create_dir(&base)?;
        let dir = File::open(&base)?;
        let active = base.join("checkpoint-b");
        let state = active.join("state");
        fs::create_dir_all(&state)?;
        symlink("checkpoint-b", base.join("checkpoint-a"))?;
        for name in [
            "disk",
            "tpm-state",
            "checkpoint-b/disk",
            "checkpoint-b/tpm-state",
            "checkpoint-b/state/ram",
            "checkpoint-b/state/vm",
            "checkpoint-b/state/memory-ranges",
            "checkpoint-b/state/config.json",
            "serial",
        ] {
            File::create(base.join(name))?;
        }
        assert_eq!(sources(&dir, &[])?.len(), 2);
        assert_eq!(
            sources(&dir, &[saved("b")])?
                .into_keys()
                .collect::<Vec<_>>(),
            [
                "checkpoint-b/disk",
                "checkpoint-b/state/config.json",
                "checkpoint-b/state/memory-ranges",
                "checkpoint-b/state/ram",
                "checkpoint-b/state/vm",
                "checkpoint-b/tpm-state",
                "disk",
                "tpm-state"
            ]
        );
        assert!(sources(&dir, &[saved("a")]).is_err());
        symlink("ram", state.join("link"))?;
        assert!(sources(&dir, &[saved("b")]).is_err());
        fs::remove_file(base.join("tpm-state"))?;
        assert_eq!(sources(&dir, &[])?.len(), 1);
        symlink("missing", base.join("tpm-state"))?;
        assert!(sources(&dir, &[]).is_err());
        fs::remove_file(base.join("tpm-state"))?;
        fs::remove_file(base.join("disk"))?;
        fs::remove_file(state.join("link"))?;
        File::create(base.join("volume-data"))?;
        File::create(active.join("volume-old"))?;
        File::create(base.join("block"))?;
        let files = sources(&dir, &[saved("b")])?;
        assert!(files.contains_key("volume-data"));
        assert!(files.contains_key("checkpoint-b/volume-old"));
        assert!(!files.contains_key("disk") && !files.contains_key("block"));
        fs::remove_dir_all(base)?;
        Ok(())
    }

    #[test]
    fn disconnected_reader_aborts_stream() -> Result<()> {
        let (writer, reader) = UnixStream::pair()?;
        drop(reader);
        let snapshot = Snapshot {
            vm: json!({}),
            files: BTreeMap::new(),
        };
        assert!(snapshot.stream(writer).is_err());
        Ok(())
    }

    #[test]
    fn only_zero_runs_are_deallocated() -> Result<()> {
        let file = File::from(memfd_create("snapshot", MemfdFlags::CLOEXEC)?);
        let mut bytes = vec![0u8; 5 * BUFFER + 19];
        // Nonzero boundary bytes, a run crossing read buffers, an existing
        // gap and an unaligned final extent.
        bytes[PAGE - 1] = 1;
        bytes[2 * BUFFER] = 2;
        bytes[4 * BUFFER + PAGE] = 3;
        *bytes.last_mut().unwrap() = 4;
        file.write_all_at(&bytes[..3 * BUFFER], 0)?;
        file.write_all_at(&bytes[4 * BUFFER..], (4 * BUFFER) as u64)?;
        let before = file.metadata()?.blocks();
        for _ in 0..2 {
            punch_zeros(&file, bytes.len() as u64)?;
            let meta = file.metadata()?;
            assert_eq!(meta.len(), bytes.len() as u64);
            assert!(meta.blocks() < before);
            let mut actual = vec![0; bytes.len()];
            file.read_exact_at(&mut actual, 0)?;
            assert!(actual == bytes);
        }
        Ok(())
    }

    #[test]
    fn zero_image_keeps_its_logical_length() -> Result<()> {
        let file = File::from(memfd_create("snapshot", MemfdFlags::CLOEXEC)?);
        file.write_all_at(&vec![0; BUFFER], 0)?;
        punch_zeros(&file, BUFFER as u64)?;
        assert_eq!(file.metadata()?.len(), BUFFER as u64);
        assert_eq!(file.metadata()?.blocks(), 0);
        Ok(())
    }
}

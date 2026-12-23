//! The directory lock excludes replacement. The volume lock excludes new mappings
//! until the broker commits the file sizes or rolls them back.
use super::*;

pub fn with_edit(
    c: &mut Connection,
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
    let next = {
        let snapshot = c.transaction()?;
        catalog::validate_update(&snapshot, before, change)?
    };
    match edit(before, &next).and_then(|_| publish(c)) {
        Ok(committed) => {
            if let Err(e) = finish(&committed) {
                eprintln!("retiring storage journal: {e:#}");
            }
            Ok(committed)
        }
        Err(e) => {
            recover(&load(c, &before.namespace, &before.id)?)?;
            Err(e)
        }
    }
}

pub fn pending(v: &Vm) -> Result<bool> {
    Ok(v.dir().join("changes").try_exists()?)
}

pub fn recover_pending(c: &Connection, v: &Vm) -> Result<()> {
    if v.state != State::Restoring && pending(v)? {
        let _guard = lock()?;
        let current = load(c, &v.namespace, &v.id)?;
        if current.state != State::Restoring {
            recover(&current)?;
        }
    }
    Ok(())
}

pub fn rollback_restore(v: &Vm) -> Result<()> {
    let _guard = lock()?;
    recover(v)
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

fn recover(v: &Vm) -> Result<()> {
    let dir = v.dir();
    let changes = dir.join("changes");
    if changes.join("undo").try_exists()? {
        let undo: Undo = serde_cbor::from_slice(&fs::read(changes.join("undo"))?)?;
        if undo.generation == v.live.storage_revision
            && (!undo.restoring || v.state == State::Restoring)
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

pub fn files_changed(old: &Machine, new: &Machine) -> bool {
    old.volumes.len() != new.volumes.len()
        || old.volumes.iter().any(|(name, spec)| {
            new.volumes
                .get(name)
                .is_none_or(|n| n.size_bytes != spec.size_bytes)
        })
}

fn edit(before: &Vm, v: &Vm) -> Result<()> {
    begin(before, false)?;
    let dir = v.dir();
    for (name, old) in &before.machine.volumes {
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
        let f = File::options().write(true).open(&path)?;
        f.try_lock().context("volume busy")?;
        if len < meta.len() {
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
        if !before.machine.volumes.contains_key(name) {
            create(&dir.join(filename(name)), spec)?;
        }
    }
    #[cfg(feature = "fault-injection")]
    if let Ok(gate) = File::open(dir.join("hold-edit")) {
        gate.lock_shared()?;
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
    v.validate()
        .context("checkpoint volumes do not match disk or pmem references")?;
    Ok(())
}

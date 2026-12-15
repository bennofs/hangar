use super::*;
use net::Address;

fn idle(db: &Catalog, o: &Object) -> Result<()> {
    ensure!(
        o.slot.is_none()
            && !db
                .objects
                .values()
                .any(|b| b.borrowed.as_ref() == Some(&o.id)),
        "disk in use"
    );
    Ok(())
}
fn describe(st: &Store, name: &str, o: &Object) -> Result<Value> {
    let addr = (!o.offline)
        .then_some(o.slot)
        .flatten()
        .map(|n| Address::new(&st.config, n))
        .transpose()?;
    Ok(json!({
        "name":name, "id":o.id, "digest":o.digest, "backend":o.backend,
        "memory_psi":pressure::recent(o.memory_psi),
        "cpus":o.cpus, "memory_mib":o.memory_mib, "memory_target_mib":o.memory_target_mib,
        "mode":o.mode, "snapshot":o.snapshot, "running":o.slot.is_some(), "offline":o.offline,
        "ipv4":addr.as_ref().map(|a|&a.guest), "ipv6":addr.as_ref().map(|a|&a.ipv6),
        "raw":o.backend!=Backend::Gvisor, "exposed":o.backend!=Backend::Gvisor
    }))
}
fn new_id() -> String {
    random()[..20].into()
}
// Only fresh private copies receive a tier. No transition back from raw exists.
fn mark_tier(d: &Path, backend: Backend) -> Result<()> {
    File::create_new(d.join(if backend == Backend::Gvisor {
        "trusted"
    } else {
        "raw"
    }))?
    .sync_all()?;
    sync_dir(d)
}
fn copy_disk(st: &Store, from: &Path, o: &Object, memory: bool) -> Result<()> {
    let d = st.obj(&o.id);
    fs::create_dir(&d)?;
    mark_tier(&d, o.backend)?;
    if o.backend == Backend::Gvisor {
        require_trusted(from)?;
    }
    clone_file(&from.join("disk"), &d.join("disk"))?;
    if memory && o.backend == Backend::Gvisor {
        cmd(
            "cp",
            &[
                "--reflink=always",
                "-r",
                path(&from.join("memory")),
                path(&d.join("memory")),
            ],
        )?;
    }
    sync_dir(&d)?;
    sync_dir(d.parent().unwrap())
}
fn launch(st: &Store, a: &Access, start: Start, restore: Option<&str>) -> Result<Value> {
    let name = start.name.unwrap_or_else(|| new_id()[..10].into());
    let key = a.path(&name)?;
    let source = restore.map(|n| a.path(n)).transpose()?;
    let disk = start
        .disk
        .as_deref()
        .map(|d| a.path(d.strip_suffix(":root").context("expected name:root")?))
        .transpose()?;
    let mut writes = vec![format!("{}/.scope", a.scope), key.clone()];
    writes.extend(disk.iter().cloned());
    st.locks.with(&writes, source.as_deref(), || {
        let db = st.state.lock().unwrap();
        let mut live = false;
        let mut from = None;
        let mut o = if let Some(source) = &source {
            ensure!(!db.objects.contains_key(&key), "name taken");
            let mut o = db.objects.get(source).context("unknown snapshot")?.clone();
            live = o.snapshot.take().context("not a snapshot")? == SnapshotMode::MemoryDisk;
            from = Some(st.obj(&o.id));
            o.id = new_id();
            o
        } else if let Some(old) = db.objects.get(&key) {
            ensure!(
                old.snapshot.is_none()
                    && start.backend.is_none()
                    && start.mode.is_none()
                    && start.image.is_none()
                    && start.command.is_empty(),
                "name taken"
            );
            idle(&db, old)?;
            old.clone()
        } else {
            let digest = db.resolve(a, start.image.as_deref())?;
            from = Some(st.image(&digest));
            Object {
                id: new_id(),
                digest,
                backend: start.backend.unwrap_or_default(),
                memory_mib: st.config.memory_mib,
                memory_target_mib: None,
                memory_psi: None,
                cpus: st.config.cpus,
                mode: start.mode.unwrap_or_default(),
                command: start.command,
                snapshot: None,
                slot: None,
                borrowed: None,
                offline: start.offline || db.offline_scopes.contains(&a.scope),
            }
        };
        ensure!(
            !db.offline_scopes.contains(&a.scope) || o.offline,
            "scope is restricted to offline instances"
        );
        if start.offline {
            o.offline = true;
        }
        let memory = start.memory_mib.unwrap_or(o.memory_mib);
        let cpus = start.cpus.unwrap_or(o.cpus);
        ensure!(
            !live || (memory == o.memory_mib && cpus == o.cpus),
            "memory snapshots require the original RAM and CPU count"
        );
        st.config.check_resources(memory, cpus)?;
        o.memory_mib = memory;
        o.cpus = cpus;
        ensure!(
            o.backend != Backend::Gvisor || o.mode == Mode::Container,
            "system mode requires a VM"
        );
        if let Some(disk) = &disk {
            let other = db.objects.get(disk).context("unknown disk")?;
            ensure!(
                o.backend != Backend::Gvisor
                    && other.backend != Backend::Gvisor
                    && other.snapshot.is_none()
                    && other.id != o.id,
                "requires a different VM"
            );
            idle(&db, other)?;
            o.borrowed = Some(other.id.clone());
        }
        let slot = st
            .locks
            .reserve_slot(&db, memory.min(st.config.min_memory_mib));
        o.memory_target_mib = (!live || o.backend == Backend::Gvisor).then_some(memory);
        o.slot = Some(slot.number);
        drop(db);
        pressure::admit(st.config.memory_reserve_mib, slot.pending_mib)?;
        Address::new(&st.config, o.slot.unwrap())?.available()?;
        let desc = describe(st, &name, &o)?;

        // Keep an undo copy until the new running state is durable.
        let mut undo = Vec::new();
        if from.is_none() {
            undo.push(st.obj(&o.id));
        }
        if let Some(disk) = &o.borrowed {
            undo.push(st.obj(disk));
        }
        let result = (|| -> Result<()> {
            for dir in &undo {
                clone_file(&dir.join("disk"), &dir.join("copying"))?;
                fs::rename(dir.join("copying"), dir.join("undo"))?;
                sync_dir(dir)?;
            }
            if let Some(d) = &from {
                copy_disk(st, d, &o, live)?;
            }
            runtime::start(st, &o, from.as_deref().filter(|_| live))?;
            st.update(|next| {
                next.objects.insert(key, o.clone());
            })
        })();
        if let Err(e) = result {
            runtime::stop(st, &o)?;
            for dir in &undo {
                finish_copy(dir, false)?;
            }
            if from.is_some() && st.obj(&o.id).exists() {
                fs::remove_dir_all(st.obj(&o.id))?;
            }
            return Err(e);
        }
        for dir in &undo {
            finish_copy(dir, true)?;
        }
        Ok(desc)
    })
}

fn restrict_scope_offline(st: &Store, a: &Access, name: Option<&str>) -> Result<Value> {
    let scope = st.state.lock().unwrap().offline_scope(a, name)?;
    let scope_lock = format!("{scope}/.scope");
    st.locks.with(&[scope_lock], None, || {
        let keys = st
            .state
            .lock()
            .unwrap()
            .objects
            .keys()
            .filter(|key| key.starts_with(&format!("{scope}/")))
            .cloned()
            .collect::<Vec<_>>();
        st.locks.with(&keys, None, || {
            let running = {
                let db = st.state.lock().unwrap();
                db.offline_scope(a, name)?;
                db.objects
                    .iter()
                    .filter(|(key, o)| {
                        key.starts_with(&format!("{scope}/")) && o.slot.is_some() && !o.offline
                    })
                    .map(|(_, o)| o.clone())
                    .collect::<Vec<_>>()
            };
            let mut changed: Vec<Address> = Vec::new();
            for o in &running {
                let address = Address::new(&st.config, o.slot.unwrap())?;
                if let Err(error) = address.set_online(false) {
                    for previous in changed.iter().rev() {
                        let _ = previous.set_online(true);
                    }
                    return Err(error);
                }
                changed.push(address);
            }
            if let Err(error) = st.update(|next| {
                next.restrict_offline(a, name).unwrap();
            }) {
                for address in changed.iter().rev() {
                    let _ = address.set_online(true);
                }
                return Err(error);
            }
            Ok(json!({"scope":scope,"offline":true}))
        })
    })
}
fn finish_copy(dir: &Path, committed: bool) -> Result<()> {
    let undo = dir.join("undo");
    if undo.try_exists()? {
        if committed {
            fs::remove_file(undo)?;
        } else {
            fs::rename(undo, dir.join("disk"))?;
        }
        sync_dir(dir)?;
    }
    if dir.join("copying").try_exists()? {
        fs::remove_file(dir.join("copying"))?;
    }
    Ok(())
}
fn take_snapshot(
    st: &Store,
    a: &Access,
    name: &str,
    snap: &str,
    mode: SnapshotMode,
) -> Result<Value> {
    let key = a.path(snap)?;
    let source = a.path(name)?;
    st.locks.with(
        &[format!("{}/.scope", a.scope), key.clone(), source.clone()],
        None,
        || {
            let db = st.state.lock().unwrap();
            ensure!(!db.objects.contains_key(&key), "name taken");
            let src = db.objects.get(&source).context("unknown instance")?.clone();
            ensure!(
                src.snapshot.is_none() && src.borrowed.is_none(),
                "cannot snapshot this object"
            );
            if src.slot.is_none() {
                idle(&db, &src)?;
            }
            drop(db);
            let mut o = src.clone();
            o.id = new_id();
            o.snapshot = Some(mode);
            o.slot = None;
            o.memory_target_mib = None;
            o.memory_psi = None;
            let d = st.obj(&o.id);
            fs::create_dir(&d)?;

            let result = (|| -> Result<()> {
                mark_tier(&d, o.backend)?;
                if o.backend != Backend::Gvisor {
                    File::create_new(d.join("exposed"))?.sync_all()?;
                }
                runtime::snapshot(st, &src, &d, mode == SnapshotMode::MemoryDisk)?;
                sync_dir(&d)?;
                sync_dir(d.parent().unwrap())?;
                st.update(|next| {
                    next.objects.insert(key, o.clone());
                })
            })();
            if let Err(e) = result {
                fs::remove_dir_all(d)?;
                return Err(e);
            }
            describe(st, snap, &o)
        },
    )
}

fn stop(st: &Store, a: &Access, name: &str, expected_id: Option<String>) -> Result<Value> {
    let key = a.path(name)?;
    st.locks.with(std::slice::from_ref(&key), None, || {
        let mut o = st
            .state
            .lock()
            .unwrap()
            .objects
            .get(&key)
            .cloned()
            .context("unknown instance")?;
        ensure!(o.snapshot.is_none(), "is a snapshot");
        ensure!(expected_id.is_none_or(|id| id == o.id), "instance replaced");
        runtime::stop(st, &o)?;
        o.slot = None;
        o.memory_target_mib = None;
        o.memory_psi = None;
        o.borrowed = None;
        st.update(|next| {
            next.objects.insert(key.clone(), o.clone());
        })?;
        describe(st, name, &o)
    })
}

fn delete(st: &Store, a: &Access, names: Vec<String>) -> Result<Value> {
    let keys = names
        .iter()
        .map(|name| a.path(name))
        .collect::<Result<Vec<_>>>()?;
    st.locks.with(&keys, None, || {
        let db = st.state.lock().unwrap();
        let mut removed = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for key in &keys {
            ensure!(seen.insert(key), "duplicate name");
            let o = db.objects.get(key).context("unknown instance")?;
            ensure!(
                !db.objects
                    .values()
                    .any(|other| other.borrowed.as_ref() == Some(&o.id)),
                "disk borrowed"
            );
            removed.push(o.clone());
        }
        drop(db);
        for o in &removed {
            runtime::stop(st, o)?;
        }
        st.update(|next| {
            for key in &keys {
                next.objects.remove(key);
            }
        })?;
        for o in removed {
            fs::remove_dir_all(st.obj(&o.id))?;
        }
        Ok(json!({"deleted":true}))
    })
}
pub fn recover(st: &Store) -> Result<()> {
    import::clean(st)?;
    let mut db = st.state.lock().unwrap();
    let mut new = db.clone();
    for o in db.objects.values() {
        let d = st.obj(&o.id);
        ensure!(d.join("disk").is_file(), "missing disk for {}", o.id);
        if o.backend == Backend::Gvisor {
            require_trusted(&d)?;
        } else {
            ensure!(
                d.join("raw").try_exists()?
                    && d.join("exposed").try_exists()?
                    && !d.join("trusted").try_exists()?,
                "missing raw history for {}",
                o.id
            );
        }
    }
    for e in fs::read_dir(st.config.root.join("run"))? {
        let d = e?.path();
        if !d.join("record").try_exists()? {
            fs::remove_dir_all(d)?;
            continue;
        }
        let o: Object = load(&d.join("record"))?;
        if new
            .objects
            .values()
            .any(|v| v.id == o.id && v.slot == o.slot)
            && runtime::healthy(st, &o)
        {
            continue;
        }
        runtime::stop(st, &o)?;
    }
    for o in db.objects.values() {
        let committed = o.slot.is_some()
            || db
                .objects
                .values()
                .any(|b| b.borrowed.as_ref() == Some(&o.id));
        finish_copy(&st.obj(&o.id), committed)?;
        runtime::discard_snapshot_work(st, o)?;
        if o.backend != Backend::Gvisor && o.snapshot == Some(SnapshotMode::MemoryDisk) {
            runtime::upgrade_snapshot(&st.obj(&o.id))?;
        }
    }
    for o in new.objects.values_mut() {
        if !st.run(&o.id).exists() {
            o.slot = None;
            o.memory_target_mib = None;
            o.memory_psi = None;
            o.borrowed = None;
        }
    }
    for e in fs::read_dir(st.config.root.join("objects"))? {
        let d = e?.path();
        if !new.objects.values().any(|o| st.obj(&o.id) == d) {
            fs::remove_dir_all(d)?;
        }
    }
    st.commit(&mut db, new)
}
pub fn execute(st: &Store, a: &Access, action: Action) -> Result<Value> {
    let action = match action {
        Action::Start(s) => return launch(st, a, s, None),
        Action::Restore {
            snapshot,
            name,
            memory_mib,
            cpus,
            offline,
        } => {
            return launch(
                st,
                a,
                Start {
                    name: Some(name),
                    memory_mib,
                    cpus,
                    offline,
                    ..Default::default()
                },
                Some(&snapshot),
            );
        }
        Action::Snapshot {
            name,
            snapshot,
            mode,
        } => return take_snapshot(st, a, &name, &snapshot, mode),

        Action::Stop { name, expected_id } => return stop(st, a, &name, expected_id),
        Action::Delete { names } => return delete(st, a, names),
        Action::OfflineScope { name } => return restrict_scope_offline(st, a, name.as_deref()),
        other => other,
    };
    let mut db = st.state.lock().unwrap();
    let mut new = db.clone();
    let out = match action {
        Action::Whoami => {
            return Ok(json!({
                "scope":a.scope,
                "user":a.user,
                "offline":db.offline_scopes.contains(&a.scope)
            }));
        }
        Action::CreateScope { name } => {
            new.create(a, &name)?;
            json!({"scope":name})
        }
        Action::Key { name } => json!({"key":new.issue(a,name.as_deref())?}),
        Action::Join { key } => json!({"scope":new.join(a.user.as_deref(),&key)?}),
        Action::Default { image } => {
            let d = db.resolve(a, Some(&image))?;
            new.defaults.insert(a.scope.clone(), d.clone());
            json!({"digest":d})
        }
        Action::Share { image, scope } => {
            let target = db.auth(Some(a.user()?), None, Some(&scope))?;
            let digest = db
                .images
                .get(&a.path(&image)?)
                .context("unknown local image")?
                .clone();
            new.publish(&target, &image, digest.clone(), false)?;
            json!({"digest":digest,"scope":scope})
        }
        Action::Images => {
            return Ok(json!({"images":db.visible(a),"default":db.resolve(a,None).ok()}));
        }
        Action::Usage { sync } => {
            drop(db);
            if sync {
                cmd("sync", &["-f", path(&st.config.root)])?;
            }
            return st.usage();
        }
        Action::Inspect { name } => {
            let o = db
                .objects
                .get(&a.path(&name)?)
                .context("unknown instance")?
                .clone();
            drop(db);
            let mut out = describe(st, &name, &o)?;
            if let Some(stats) = runtime::snapshot_memory(st, &o) {
                out["snapshot_memory"] = stats;
            }
            return Ok(out);
        }
        Action::List => {
            return Ok(Value::Array(
                db.objects
                    .iter()
                    .filter_map(|(k, o)| {
                        k.strip_prefix(&format!("{}/", a.scope))
                            .map(|n| describe(st, n, o))
                    })
                    .collect::<Result<_>>()?,
            ));
        }
        _ => bail!("unsupported request"),
    };
    st.commit(&mut db, new)?;
    Ok(out)
}

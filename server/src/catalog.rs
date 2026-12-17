//! Commit each materialized object and its watch notification together.
use super::*;
use rusqlite::TransactionBehavior::Immediate;
pub fn db() -> Result<Connection> {
    let c = Connection::open(root().join("catalog.db"))?;
    c.busy_timeout(Duration::from_secs(30))?;
    Ok(c)
}
fn pack(v: &impl Serialize) -> Result<Vec<u8>> {
    let data = serde_cbor::to_vec(v)?;
    ensure!(data.len() <= 64 << 20, "catalog object too large");
    Ok(zstd::bulk::compress(&data, 1)?)
}
fn unpack<T: serde::de::DeserializeOwned>(b: Vec<u8>) -> Result<T> {
    Ok(serde_cbor::from_slice(&zstd::bulk::decompress(
        &b,
        64 << 20,
    )?)?)
}
pub fn init(pool: network::Pool) -> Result<()> {
    let c = db()?;
    schema(&c)?;
    c.execute("INSERT OR REPLACE INTO pool VALUES(1,?)", [pack(&pool)?])?;
    Ok(())
}
fn schema(c: &Connection) -> Result<()> {
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS namespaces(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
    CREATE TABLE IF NOT EXISTS namespace_pods(id TEXT PRIMARY KEY, namespace TEXT NOT NULL, data BLOB NOT NULL);
    CREATE INDEX IF NOT EXISTS by_namespace ON namespace_pods(namespace,id);
    CREATE TABLE IF NOT EXISTS vm_ids(id TEXT PRIMARY KEY, pod TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS by_pod ON vm_ids(pod);
    CREATE TABLE IF NOT EXISTS metadata_objects(
        id TEXT PRIMARY KEY, namespace TEXT NOT NULL, extension TEXT NOT NULL, name TEXT, owner TEXT, vm TEXT,
        generation INTEGER NOT NULL, data BLOB NOT NULL, UNIQUE(namespace,extension,name)
    );
    CREATE INDEX IF NOT EXISTS metadata_owner ON metadata_objects(namespace,owner);
    CREATE TABLE IF NOT EXISTS pool(id INTEGER PRIMARY KEY, config BLOB);
    CREATE TABLE IF NOT EXISTS pending_vms(pod TEXT PRIMARY KEY, data BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS leases(pod TEXT PRIMARY KEY, guest TEXT UNIQUE, subnet TEXT UNIQUE);
    CREATE TABLE IF NOT EXISTS namespace_events(namespace TEXT, seq INTEGER, data BLOB NOT NULL, PRIMARY KEY(namespace,seq)) WITHOUT ROWID;",
    )?;
    Ok(())
}
pub fn list(c: &Connection, ns: &str) -> Result<Vec<Pod>> {
    c.prepare("SELECT data FROM namespace_pods WHERE namespace=? ORDER BY id")?
        .query_map([ns], |r| r.get(0))?
        .map(|b| unpack(b?))
        .collect()
}
pub fn load(c: &Connection, ns: &str, id: &str) -> Result<Pod> {
    unpack(
        c.query_row(
            "SELECT data FROM namespace_pods WHERE namespace=? AND id=?",
            [ns, id],
            |r| r.get(0),
        )
        .context("unknown pod")?,
    )
}

fn vm_parent(c: &Connection, ns: &str, vm: &str) -> Result<String> {
    c.query_row("SELECT p.id FROM namespace_pods p JOIN vm_ids v ON p.id=v.pod WHERE p.namespace=? AND v.id=?",
        [ns,vm], |row| row.get(0)).context("unknown VM")
}

pub fn target_pod(c: &Connection, r: &Request) -> Result<Pod> {
    if let Some(vm) = &r.vm {
        load(c, &r.namespace, &vm_parent(c, &r.namespace, vm)?)
    } else {
        load(
            c,
            &r.namespace,
            r.pod.as_deref().context("missing pod or VM")?,
        )
    }
}

// Only daemon recovery and supervisor startup may look up pods across namespaces.
pub fn all_pods(c: &Connection) -> Result<Vec<Pod>> {
    c.prepare("SELECT data FROM namespace_pods")?
        .query_map([], |r| r.get(0))?
        .map(|b| unpack(b?))
        .collect()
}
pub fn supervisor_pod(c: &Connection, id: &str) -> Result<Pod> {
    unpack(
        c.query_row("SELECT data FROM namespace_pods WHERE id=?", [id], |r| {
            r.get(0)
        })?,
    )
}
fn sequence(c: &Connection, ns: &str) -> Result<i64> {
    Ok(c.query_row(
        "SELECT coalesce(max(seq),0) FROM namespace_events WHERE namespace=?",
        [ns],
        |r| r.get(0),
    )?)
}
fn event(c: &Connection, ns: &str, v: &Value) -> Result<()> {
    let seq = sequence(c, ns)? + 1;
    c.execute(
        "INSERT INTO namespace_events VALUES(?,?,?)",
        params![ns, seq, pack(v)?],
    )?;
    c.execute(
        "DELETE FROM namespace_events WHERE namespace=? AND seq<=?",
        params![ns, seq - 4096],
    )?;
    Ok(())
}
fn store(c: &Connection, p: &Pod, vm: Option<usize>) -> Result<()> {
    let written = c.execute(
        "INSERT INTO namespace_pods VALUES(?,?,?)
         ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE namespace=excluded.namespace",
        params![p.id, p.namespace, pack(p)?],
    )?;
    ensure!(written == 1, "pod ID collision");
    event(
        c,
        &p.namespace,
        &vm.map_or_else(|| p.resource(), |i| p.vms[i].resource()),
    )
}
pub fn save(p: &Pod, vm: Option<usize>) -> Result<()> {
    let mut c = db()?;
    let t = c.transaction_with_behavior(Immediate)?;
    store(&t, p, vm)?;
    t.commit()?;
    Ok(())
}
pub fn delete(p: &Pod) -> Result<()> {
    let mut c = db()?;
    let t = c.transaction_with_behavior(Immediate)?;
    let owned = t
        .prepare("SELECT id FROM metadata_objects WHERE namespace=? AND owner=?")?
        .query_map([&p.namespace, &p.id], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in owned {
        delete_metadata(&t, &p.namespace, &id)?;
    }
    ensure!(
        t.execute(
            "DELETE FROM namespace_pods WHERE namespace=? AND id=?",
            [&p.namespace, &p.id]
        )? == 1,
        "unknown pod"
    );
    t.execute("DELETE FROM leases WHERE pod=?", [&p.id])?;
    t.execute("DELETE FROM vm_ids WHERE pod=?", [&p.id])?;
    event(&t, &p.namespace, &json!({"deleted":true,"pod":p.id}))?;
    t.commit()?;
    for v in &p.vms {
        fs::remove_dir_all(v.dir())?;
    }
    Ok(())
}
fn metadata_resource(row: &rusqlite::Row) -> Result<Value> {
    let id: String = row.get(0)?;
    let extension: String = row.get(1)?;
    let name: Option<String> = row.get(2)?;
    let pod: Option<String> = row.get(3)?;
    let vm: Option<String> = row.get(4)?;
    let owner = match (pod, vm) {
        (_, Some(id)) => Owner::Vm(id),
        (Some(id), None) => Owner::Pod(id),
        (None, None) => Owner::Global,
    };
    let generation: i64 = row.get(5)?;
    let data: Value = unpack(row.get(6)?)?;
    Ok(
        json!({"metadata":id,"extension":extension,"name":name,"generation":generation,"spec":MetadataSpec {owner, data}}),
    )
}

const METADATA: &str =
    "SELECT id,extension,name,owner,vm,generation,data FROM metadata_objects WHERE namespace=?";

fn metadata(c: &Connection, r: &Request) -> Result<Value> {
    let (filter, args): (_, &[&dyn rusqlite::ToSql]) = match (&r.metadata, &r.extension, &r.name) {
        (Some(id), None, None) => ("id=?", &[&r.namespace, id]),
        (None, Some(extension), Some(name)) => {
            ("extension=? AND name=?", &[&r.namespace, extension, name])
        }
        _ => bail!("specify metadata ID or extension and name"),
    };
    let mut stmt = c.prepare(&format!("{METADATA} AND {filter}"))?;
    metadata_resource(stmt.query(args)?.next()?.context("unknown metadata")?)
}

fn delete_metadata(c: &Connection, ns: &str, id: &str) -> Result<Value> {
    let deleted = c.execute(
        "DELETE FROM metadata_objects WHERE namespace=? AND id=?",
        [ns, id],
    )?;
    ensure!(deleted == 1, "unknown metadata");
    let v = json!({"metadata":id,"deleted":true});
    event(c, ns, &v)?;
    Ok(v)
}

pub fn mutate_metadata(c: &mut Connection, r: &Request) -> Result<Value> {
    let t = c.transaction_with_behavior(Immediate)?;
    if r.op == "delete" {
        let id = r.metadata.as_ref().context("missing metadata ID")?;
        ensure!(
            r.extension.is_none() && r.name.is_none(),
            "delete by metadata ID"
        );
        let v = delete_metadata(&t, &r.namespace, id)?;
        t.commit()?;
        return Ok(v);
    }
    ensure!(
        matches!(r.op.as_str(), "create_metadata" | "update"),
        "invalid metadata operation"
    );
    let Some(Spec::Metadata(spec)) = &r.spec else {
        bail!("expected metadata spec")
    };
    // Keep the parent pod for cascading deletes, even for VM owners.
    let (pod, vm) = match &spec.owner {
        Owner::Pod(id) => (Some(load(&t, &r.namespace, id)?.id), None),
        Owner::Vm(id) => (Some(vm_parent(&t, &r.namespace, id)?), Some(id)),
        Owner::Global => (None, None),
    };
    let data = pack(&spec.data)?;
    let id = if r.op == "create_metadata" {
        ensure!(
            r.metadata.is_none() && r.generation.is_none(),
            "unexpected metadata ID or generation"
        );
        let extension = r
            .extension
            .as_deref()
            .filter(|s| !s.is_empty())
            .context("missing extension")?;
        ensure!(r.name.as_deref() != Some(""), "empty metadata name");
        let id = random(12)?;
        let inserted = t.execute(
            "INSERT INTO metadata_objects(namespace,id,extension,name,owner,vm,generation,data) VALUES(?,?,?,?,?,?,1,?) ON CONFLICT(namespace,extension,name) DO NOTHING",
            params![r.namespace,id,extension,r.name,pod,vm,data],
        )?;
        ensure!(inserted == 1, "metadata name already exists");
        id
    } else {
        let id = r.metadata.as_ref().context("missing metadata ID")?;
        let current = metadata(&t, r)?;
        r.check(current["generation"].as_u64().unwrap())?;
        t.execute(
            "UPDATE metadata_objects SET generation=generation+1,owner=?,vm=?,data=? WHERE namespace=? AND id=?",
            params![pod,vm,data,r.namespace,id],
        )?;
        id.clone()
    };
    let v = metadata(
        &t,
        &Request {
            namespace: r.namespace.clone(),
            metadata: Some(id),
            ..Default::default()
        },
    )?;
    event(&t, &r.namespace, &v)?;
    t.commit()?;
    Ok(v)
}

pub fn observe(c: &mut Connection, s: &UnixStream, r: &Request) -> Result<Value> {
    let t = c.transaction()?;
    let ns = &r.namespace;
    let mut seq = sequence(&t, ns)?;
    let initial = if r.metadata.is_some() || r.extension.is_some() || r.name.is_some() {
        metadata(&t, r)?
    } else if r.pod.is_some() || r.vm.is_some() {
        let p = target_pod(&t, r)?;
        if let Some(id) = &r.vm {
            p.vm(id)?.resource()
        } else {
            p.resource()
        }
    } else {
        let objects = t
            .prepare(&format!("{METADATA} ORDER BY id"))?
            .query([ns])?
            .and_then(metadata_resource)
            .collect::<Result<Vec<_>>>()?;
        let (cpus, memory_mib) = supervisor::host_capacity()?;
        json!({"global":{"cpus":cpus,"memory_mib":memory_mib},"metadata":objects,"pods":list(&t,ns)?.iter().map(Pod::resource).collect::<Vec<_>>()})
    };
    t.commit()?;
    if !r.watch {
        return Ok(initial);
    }
    send(s, &initial)?;
    let mut stmt = c.prepare(
        "SELECT seq,data FROM namespace_events WHERE namespace=? AND seq>? ORDER BY seq LIMIT 64",
    )?;
    loop {
        let events = stmt
            .query_map(params![ns, seq], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if events.is_empty() {
            let mut fd = [tunnel::readable(s)];
            if tunnel::poll(&mut fd, Some(Duration::from_millis(80)))? != 0 {
                return Ok(Value::Null);
            }
        }
        for (next, b) in events {
            ensure!(next == seq + 1, "watch lagged, reconnect");
            seq = next;
            let v: Value = unpack(b)?;
            if let Some(id) = initial.get("metadata").filter(|v| v.is_string()) {
                if v["metadata"] != *id {
                    continue;
                }
                if v["deleted"] == true {
                    return Ok(v);
                }
            }
            if initial.get("pod").is_some_and(|id| v["pod"] != *id) {
                continue;
            }
            if let Some(id) = &r.vm {
                if v["deleted"] == true {
                    return Ok(v);
                }
                if v["vm"] == *id {
                    send(s, &v)?
                } else if let Some(vm) = v["vms"]
                    .as_array()
                    .and_then(|vms| vms.iter().find(|vm| vm["vm"] == *id))
                {
                    send(s, vm)?
                }
            } else {
                send(s, &v)?
            }
        }
    }
}

#[derive(Default)]
pub struct Pending(Vec<PathBuf>);
impl Drop for Pending {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_dir_all(path);
        }
    }
}
impl Pod {
    pub fn append_vm(&mut self, network_group: u32, machine: Machine) -> Result<()> {
        self.vms.push(Vm {
            network_group,
            pod: self.id.clone(),
            id: random(12)?,
            index: self.vms.len(),
            lease: None,
            generation: 1,
            machine,
            live: Runtime::default(),
            saved: false,
        });
        Ok(())
    }
}

impl Pending {
    pub fn prepare(&mut self, v: &Vm) -> Result<PathBuf> {
        let dir = v.dir();
        fs::create_dir(&dir)?;
        self.0.push(dir.clone());
        Ok(dir)
    }
    pub fn commit(mut self) {
        self.0.clear();
    }
}

pub fn blank_disk(dir: &Path) -> Result<()> {
    let stat = rustix::fs::statvfs(root())?;
    File::create_new(dir.join("disk"))?.set_len(stat.f_blocks * stat.f_frsize)?;
    checkpoint!("storage.ready");
    Ok(())
}

pub fn create_pod(c: &mut Connection, r: &Request, source: Option<&Pod>) -> Result<Value> {
    c.execute(
        "INSERT OR IGNORE INTO namespaces(name) VALUES(?)",
        [&r.namespace],
    )?;
    // Namespace rows are permanent. Their IDs double as stable Linux link
    // groups across supervisor restarts, including when an uplink is added later.
    let network_group = c.query_row(
        "SELECT id FROM namespaces WHERE name=?",
        [&r.namespace],
        |row| row.get::<_, u32>(0),
    )?;
    let mut p = Pod {
        namespace: r.namespace.clone(),
        id: random(12)?,
        generation: 1,
        state: "stopped".into(),
        ..Default::default()
    };
    if let Some(src) = source {
        for vm in &src.vms {
            p.append_vm(network_group, vm.machine.clone())?;
        }
        let ids: BTreeMap<_, _> = src
            .vms
            .iter()
            .zip(&p.vms)
            .map(|(old, new)| (&old.id, &new.id))
            .collect();
        p.spec.links = src.spec.links.clone();
        for (id, _) in p.spec.links.iter_mut().flatten() {
            *id = (*ids.get(&*id).context("unknown VM")?).clone();
        }
    } else {
        p.append_vm(network_group, r.machine()?)?;
    }
    p.validate()?;
    let mut pending = Pending::default();
    for v in &mut p.vms {
        let dir = pending.prepare(v)?;
        let disk = dir.join("disk");
        if let Some(s) = source {
            let from = &s.vms[v.index];
            v.saved = !r.fresh && from.machine.copy_ram && (from.live.running || from.saved);
            if from.live.running {
                runtime::snapshot(from, &dir, v.saved)?;
            } else {
                runtime::clone_file(&from.dir().join("disk"), &disk, 0o600)?;
                if v.saved {
                    let state = dir.join("state");
                    fs::create_dir(&state)?;
                    for e in fs::read_dir(from.dir().join("state"))? {
                        let e = e?;
                        let target = state.join(e.file_name());
                        if from.machine.backend == Backend::Firecracker && e.file_name() == "ram" {
                            // Firecracker maps the read-only backing privately on restore.
                            runtime::verify_ram(&e.path())?;
                            fs::hard_link(e.path(), target)?;
                        } else {
                            runtime::clone_file(&e.path(), &target, 0o444)?;
                        }
                    }
                    fs::set_permissions(state, fs::Permissions::from_mode(0o555))?;
                }
            }
            if from.dir().join("tpm-state").try_exists()? {
                runtime::clone_file(&from.dir().join("tpm-state"), &dir.join("tpm-state"), 0o600)?;
            }
            checkpoint!("storage.ready");
        } else {
            blank_disk(&dir)?;
        }
    }
    // Capture every disk, TPM and VM before letting any source run again.
    // The destination stays private until all RAM files have been synced.
    if let Some(s) = source
        && s.state == "running"
    {
        for from in &s.vms {
            runtime::ensure_running(from)?;
        }
        for v in p.vms.iter().filter(|v| v.saved) {
            runtime::finish_snapshot(&s.vms[v.index], &v.dir())?;
        }
    }
    // Allocate addresses only at publication. Failed copies consume none,
    // and slow snapshots never hold the catalog write lock.
    publish_members(c, &mut p, 0)?;
    pending.commit();
    Ok(if source.is_some() {
        p.resource()
    } else {
        p.vms[0].resource()
    })
}

// A pod can have only one uplink. Allocate in the same transaction as the
// spec update, including when a previously isolated VM gets its uplink.
pub fn publish(c: &mut Connection, p: &mut Pod, index: Option<usize>) -> Result<()> {
    let t = c.transaction_with_behavior(Immediate)?;
    assign_lease(&t, p, index)?;
    store(&t, p, index)?;
    t.commit()?;
    Ok(())
}

fn assign_lease(t: &Connection, p: &mut Pod, index: Option<usize>) -> Result<()> {
    let uplink = p.vms.iter_mut().find(|v| v.machine.uplink);
    if let Some(v) = uplink {
        if v.lease.is_none() {
            let pool: network::Pool =
                unpack(t.query_row("SELECT config FROM pool WHERE id=1", [], |row| row.get(0))?)?;
            let used = t
                .prepare("SELECT guest FROM leases UNION ALL SELECT subnet FROM leases")?
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let lease = pool.allocate(&used)?;
            t.execute(
                "INSERT INTO leases VALUES(?,?,?)",
                params![p.id, lease.guest.to_string(), lease.subnet.to_string()],
            )?;
            v.lease = Some(lease);
        }
    } else if let Some(i) = index
        && p.vms[i].lease.take().is_some()
    {
        t.execute("DELETE FROM leases WHERE pod=?", [&p.id])?;
    }
    Ok(())
}

// Reserve a live sidecar's lease and record enough to undo an interrupted
// boot. Keep it out of snapshots and watches until the guest is ready.
pub fn stage_vm(c: &mut Connection, next: &mut Pod) -> Result<()> {
    let t = c.transaction_with_behavior(Immediate)?;
    assign_lease(&t, next, None)?;
    t.execute(
        "INSERT INTO pending_vms VALUES(?,?)",
        params![next.id, pack(next.vms.last().unwrap())?],
    )?;
    t.commit()?;
    Ok(())
}

// Publish the lookup entries with the pod and its watch event. New pods
// and copies register all VMs. An append registers only the new member.
pub fn publish_members(c: &mut Connection, p: &mut Pod, first: usize) -> Result<()> {
    let t = c.transaction_with_behavior(Immediate)?;
    assign_lease(&t, p, None)?;
    store(&t, p, None)?;
    {
        let mut insert = t.prepare("INSERT INTO vm_ids(id,pod) VALUES(?,?)")?;
        for vm in &p.vms[first..] {
            insert.execute([&vm.id, &p.id])?;
        }
    }
    t.execute("DELETE FROM pending_vms WHERE pod=?", [&p.id])?;
    t.commit()?;
    Ok(())
}

pub fn rollback_vm(c: &mut Connection, pod: &str) -> Result<()> {
    use rusqlite::OptionalExtension;
    let Some(data) = c
        .query_row("SELECT data FROM pending_vms WHERE pod=?", [pod], |row| {
            row.get(0)
        })
        .optional()?
    else {
        return Ok(());
    };
    let v: Vm = unpack(data)?;
    runtime::stop(&v)?;
    if v.dir().try_exists()? {
        fs::remove_dir_all(v.dir())?;
    }
    let t = c.transaction_with_behavior(Immediate)?;
    if v.lease.is_some() {
        t.execute("DELETE FROM leases WHERE pod=?", [pod])?;
    }
    t.execute("DELETE FROM pending_vms WHERE pod=?", [pod])?;
    t.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_update_requires_a_complete_spec() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut request = json!({"version":1,"namespace":"test","op":"create_metadata","extension":"app","spec":{"owner":"global","data":{}}});
        let mut send = |v: &Value| {
            let r: Request = serde_cbor::from_slice(&serde_cbor::to_vec(v)?)?;
            mutate_metadata(&mut c, &r)
        };
        let object = send(&request)?;
        assert_eq!(object["spec"]["data"], json!({}));
        request = json!({"version":1,"namespace":"test","op":"update",
            "metadata":object["metadata"],"generation":1});
        assert!(send(&request).is_err());
        request["spec"] = json!({"owner":"global","data":null});
        let updated = send(&request)?;
        assert_eq!(updated["spec"].get("data"), Some(&Value::Null));
        assert_eq!(updated["generation"], 2);
        Ok(())
    }

    #[test]
    fn watch_retention_is_per_namespace() -> Result<()> {
        let c = Connection::open_in_memory()?;
        schema(&c)?;
        event(&c, "quiet", &json!(1))?;
        for i in 1..=4097 {
            event(&c, "busy", &json!(i))?;
        }
        assert_eq!(sequence(&c, "quiet")?, 1);
        assert_eq!(sequence(&c, "busy")?, 4097);
        let oldest: i64 = c.query_row(
            "SELECT min(seq) FROM namespace_events WHERE namespace='busy'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(oldest, 2);
        Ok(())
    }
}

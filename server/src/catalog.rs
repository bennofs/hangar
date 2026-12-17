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
    CREATE TABLE IF NOT EXISTS metadata_objects(
        id TEXT PRIMARY KEY, namespace TEXT NOT NULL, extension TEXT NOT NULL, name TEXT, owner TEXT, vm INTEGER,
        generation INTEGER NOT NULL, data BLOB NOT NULL, UNIQUE(namespace,extension,name)
    );
    CREATE INDEX IF NOT EXISTS metadata_owner ON metadata_objects(namespace,owner);
    CREATE TABLE IF NOT EXISTS pool(id INTEGER PRIMARY KEY, config BLOB);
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
        &vm.map_or_else(|| p.spec(), |i| p.vms[i].spec()),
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
    event(&t, &p.namespace, &json!({"deleted":true,"pod":p.id}))?;
    t.commit()?;
    for v in &p.vms {
        fs::remove_dir_all(v.dir())?;
    }
    Ok(())
}
fn metadata_spec(row: &rusqlite::Row) -> Result<Value> {
    let id: String = row.get(0)?;
    let extension: String = row.get(1)?;
    let name: Option<String> = row.get(2)?;
    let pod: Option<String> = row.get(3)?;
    let vm: Option<u16> = row.get(4)?;
    let owner = pod.map_or(Owner::Global, |pod| Owner::Resource { pod, vm });
    let generation: i64 = row.get(5)?;
    let data: Value = unpack(row.get(6)?)?;
    Ok(
        json!({"metadata":id,"extension":extension,"name":name,"owner":owner,"generation":generation,"data":data}),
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
    metadata_spec(stmt.query(args)?.next()?.context("unknown metadata")?)
}

fn delete_metadata(c: &Connection, ns: &str, id: &str) -> Result<Value> {
    c.execute(
        "DELETE FROM metadata_objects WHERE namespace=? AND id=?",
        [ns, id],
    )?;
    let v = json!({"metadata":id,"deleted":true});
    event(c, ns, &v)?;
    Ok(v)
}

pub fn mutate_metadata(c: &mut Connection, r: &Request) -> Result<Value> {
    let t = c.transaction_with_behavior(Immediate)?;
    let (pod, vm) = match &r.owner {
        Some(Owner::Resource { pod, vm }) => {
            let p = load(&t, &r.namespace, pod)?;
            if let Some(i) = vm {
                ensure!(usize::from(*i) < p.vms.len(), "unknown owner VM");
            }
            (Some(pod), *vm)
        }
        _ => (None, None),
    };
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
            params![r.namespace,id,extension,r.name,pod,vm,pack(r.data.as_ref().unwrap_or(&json!({})))?],
        )?;
        ensure!(inserted == 1, "metadata name already exists");
        id
    } else {
        let id = r.metadata.as_ref().context("missing metadata ID")?;
        let current = metadata(&t, r)?;
        r.check(current["generation"].as_u64().unwrap())?;
        match r.op.as_str() {
            "delete" => {
                let v = delete_metadata(&t, &r.namespace, id)?;
                t.commit()?;
                return Ok(v);
            }
            "update" => {
                ensure!(
                    r.data.is_some() || r.owner.is_some(),
                    "missing data or owner"
                );
                t.execute(
                    "UPDATE metadata_objects SET generation=generation+1,
                    owner=CASE WHEN ?1 THEN ?2 ELSE owner END,
                    vm=CASE WHEN ?1 THEN ?3 ELSE vm END,
                    data=coalesce(?4,data) WHERE namespace=?5 AND id=?6",
                    params![
                        r.owner.is_some(),
                        pod,
                        vm,
                        r.data.as_ref().map(pack).transpose()?,
                        r.namespace,
                        id
                    ],
                )?;
            }
            _ => bail!("invalid metadata operation"),
        }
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
    } else if let Some(id) = &r.pod {
        let p = load(&t, ns, id)?;
        if let Some(i) = r.vm {
            p.vms.get(i).context("unknown VM")?.spec()
        } else {
            p.spec()
        }
    } else {
        ensure!(r.vm.is_none(), "missing pod");
        let objects = t
            .prepare(&format!("{METADATA} ORDER BY id"))?
            .query([ns])?
            .and_then(metadata_spec)
            .collect::<Result<Vec<_>>>()?;
        let (cpus, memory_mib) = supervisor::host_capacity()?;
        json!({"global":{"cpus":cpus,"memory_mib":memory_mib},"metadata":objects,"pods":list(&t,ns)?.iter().map(Pod::spec).collect::<Vec<_>>()})
    };
    t.commit()?;
    if r.op == "get" {
        return Ok(initial);
    }
    write(s, &initial)?;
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
            if r.pod.as_ref().is_some_and(|id| v["pod"] != *id) {
                continue;
            }
            if let Some(i) = r.vm {
                if v["deleted"] == true {
                    return Ok(v);
                }
                if v["vm"] == i {
                    write(s, &v)?
                } else if let Some(vm) = v["vms"].get(i) {
                    write(s, vm)?
                }
            } else {
                write(s, &v)?
            }
        }
    }
}

struct Pending(Vec<PathBuf>);
impl Drop for Pending {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_dir_all(path);
        }
    }
}
pub fn create(c: &mut Connection, r: &Request, source: Option<&Pod>) -> Result<Value> {
    let configs = if let Some(p) = source {
        p.vms.iter().map(|v| v.machine.clone()).collect()
    } else {
        r.vms.clone().context("missing vms")?
    };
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
        links: source
            .map(|p| p.links.clone())
            .or(r.links.clone())
            .unwrap_or_default(),
        frozen: r.frozen.unwrap_or(false),
        ..Default::default()
    };
    for (index, machine) in configs.into_iter().enumerate() {
        p.vms.push(Vm {
            network_group,
            pod: p.id.clone(),
            id: random(12)?,
            index,
            lease: None,
            generation: 1,
            machine,
            live: Runtime::default(),
            saved: false,
        });
    }
    p.validate()?;
    let mut pending = Pending(vec![]);
    let stat = rustix::fs::statvfs(root())?;
    for v in &mut p.vms {
        let dir = v.dir();
        fs::create_dir(&dir)?;
        pending.0.push(dir.clone());
        let disk = dir.join("disk");
        if let Some(s) = source {
            let from = &s.vms[v.index];
            v.saved = !r.fresh.unwrap_or(false)
                && from.machine.copy_ram
                && (from.live.running || from.saved);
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
        } else {
            File::create_new(disk)?.set_len(stat.f_blocks * stat.f_frsize)?;
        }
        checkpoint!("storage.ready");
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
    publish(c, &mut p, None)?;
    pending.0.clear();
    Ok(p.spec())
}

// A pod can have only one uplink. Allocate in the same transaction as the
// spec update, including when a previously isolated VM gets its uplink.
pub fn publish(c: &mut Connection, p: &mut Pod, index: Option<usize>) -> Result<()> {
    let t = c.transaction_with_behavior(Immediate)?;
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
    store(&t, p, index)?;
    t.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_payload_distinguishes_null_from_omission() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut request =
            json!({"version":1,"namespace":"test","op":"create_metadata","extension":"app"});
        let mut send = |v: &Value| {
            let r: Request = serde_cbor::from_slice(&serde_cbor::to_vec(v)?)?;
            mutate_metadata(&mut c, &r)
        };
        let object = send(&request)?;
        assert_eq!(object["data"], json!({}));
        request = json!({"version":1,"namespace":"test","op":"update",
            "metadata":object["metadata"],"generation":1});
        assert!(send(&request).is_err());
        request["data"] = Value::Null;
        let updated = send(&request)?;
        assert_eq!(updated.get("data"), Some(&Value::Null));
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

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
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS pods(id TEXT PRIMARY KEY, data BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS global(generation INTEGER, data BLOB);
    CREATE TABLE IF NOT EXISTS metadata(
        id TEXT PRIMARY KEY, name TEXT UNIQUE, owner TEXT, generation INTEGER NOT NULL, data BLOB NOT NULL
    );
    CREATE INDEX IF NOT EXISTS metadata_owner ON metadata(owner);
    CREATE TABLE IF NOT EXISTS pool(id INTEGER PRIMARY KEY, config BLOB);
    CREATE TABLE IF NOT EXISTS leases(pod TEXT PRIMARY KEY, guest TEXT UNIQUE, subnet TEXT UNIQUE);
    CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, data BLOB NOT NULL);",
    )?;
    c.execute(
        "INSERT INTO global(generation,data) SELECT 1,? WHERE NOT EXISTS(SELECT 1 FROM global)",
        [pack(&json!({}))?],
    )?;
    c.execute("INSERT OR REPLACE INTO pool VALUES(1,?)", [pack(&pool)?])?;
    Ok(())
}
pub fn list(c: &Connection) -> Result<Vec<Pod>> {
    c.prepare("SELECT data FROM pods ORDER BY id")?
        .query_map([], |r| r.get(0))?
        .map(|b| unpack(b?))
        .collect()
}
pub fn load(c: &Connection, id: &str) -> Result<Pod> {
    unpack(
        c.query_row("SELECT data FROM pods WHERE id=?", [id], |r| r.get(0))
            .context("unknown pod")?,
    )
}
fn event(c: &Connection, v: &Value) -> Result<()> {
    c.execute("INSERT INTO events(data) VALUES(?)", [pack(v)?])?;
    c.execute("DELETE FROM events WHERE seq<=last_insert_rowid()-4096", [])?;
    Ok(())
}
fn store(c: &Connection, p: &Pod, vm: Option<usize>) -> Result<()> {
    c.execute(
        "INSERT OR REPLACE INTO pods VALUES(?,?)",
        params![p.id, pack(p)?],
    )?;
    event(c, &vm.map_or_else(|| p.spec(), |i| p.vms[i].spec()))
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
        .prepare("SELECT id FROM metadata WHERE owner=?")?
        .query_map([&p.id], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in owned {
        delete_metadata(&t, &id)?;
    }
    t.execute("DELETE FROM pods WHERE id=?", [&p.id])?;
    t.execute("DELETE FROM leases WHERE pod=?", [&p.id])?;
    event(&t, &json!({"deleted":true,"pod":p.id}))?;
    t.commit()?;
    for v in &p.vms {
        fs::remove_dir_all(v.dir())?;
    }
    Ok(())
}
fn current(c: &Connection) -> Result<Value> {
    let (generation, b): (i64, Vec<u8>) =
        c.query_row("SELECT generation,data FROM global", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let (cpus, memory) = supervisor::host_capacity()?;
    Ok(
        json!({"generation":generation,"extensions":unpack::<Extensions>(b)?,"cpus":cpus,"memory_mib":memory}),
    )
}
pub fn global(c: &mut Connection, r: &Request) -> Result<Value> {
    let t = c.transaction_with_behavior(Immediate)?;
    r.check(current(&t)?["generation"].as_u64().unwrap())?;
    t.execute(
        "UPDATE global SET generation=generation+1,data=?",
        [pack(r.extensions.as_ref().context("missing extensions")?)?],
    )?;
    let v = current(&t)?;
    event(&t, &v)?;
    t.commit()?;
    Ok(v)
}
fn metadata_spec(row: &rusqlite::Row) -> Result<Value> {
    let id: String = row.get(0)?;
    let name: Option<String> = row.get(1)?;
    let owner: Option<String> = row.get(2)?;
    let generation: i64 = row.get(3)?;
    let extensions: Extensions = unpack(row.get(4)?)?;
    Ok(
        json!({"metadata":id,"name":name,"owner":owner,"generation":generation,"extensions":extensions}),
    )
}

fn metadata(c: &Connection, r: &Request) -> Result<Value> {
    let (sql, key) = match (&r.metadata, &r.name) {
        (Some(id), None) => (
            "SELECT id,name,owner,generation,data FROM metadata WHERE id=?",
            id,
        ),
        (None, Some(name)) => (
            "SELECT id,name,owner,generation,data FROM metadata WHERE name=?",
            name,
        ),
        _ => bail!("specify metadata ID or name"),
    };
    let mut stmt = c.prepare(sql)?;
    metadata_spec(stmt.query([key])?.next()?.context("unknown metadata")?)
}

fn delete_metadata(c: &Connection, id: &str) -> Result<Value> {
    c.execute("DELETE FROM metadata WHERE id=?", [id])?;
    let v = json!({"metadata":id,"deleted":true});
    event(c, &v)?;
    Ok(v)
}

pub fn mutate_metadata(c: &mut Connection, r: &Request) -> Result<Value> {
    let t = c.transaction_with_behavior(Immediate)?;
    if let Some(owner) = &r.owner {
        ensure!(
            t.prepare("SELECT 1 FROM pods WHERE id=?")?
                .exists([owner])?,
            "unknown owner pod"
        );
    }
    let id = if r.op == "create_metadata" {
        ensure!(
            r.metadata.is_none() && r.generation.is_none(),
            "unexpected metadata ID or generation"
        );
        ensure!(r.name.as_deref() != Some(""), "empty metadata name");
        let id = random(12)?;
        let inserted = t.execute(
            "INSERT INTO metadata(id,name,owner,generation,data) VALUES(?,?,?,1,?) ON CONFLICT(name) DO NOTHING",
            params![id,r.name,r.owner,pack(r.extensions.as_ref().unwrap_or(&Extensions::new()))?],
        )?;
        ensure!(inserted == 1, "metadata name already exists");
        id
    } else {
        let id = r.metadata.as_ref().context("missing metadata ID")?;
        let current = metadata(&t, r)?;
        r.check(current["generation"].as_u64().unwrap())?;
        match r.op.as_str() {
            "delete" => {
                let v = delete_metadata(&t, id)?;
                t.commit()?;
                return Ok(v);
            }
            "update" => {
                t.execute("UPDATE metadata SET generation=generation+1,owner=coalesce(?,owner),data=? WHERE id=?",
                    params![r.owner,pack(r.extensions.as_ref().context("missing extensions")?)?,id])?;
            }
            _ => bail!("invalid metadata operation"),
        }
        id.clone()
    };
    let v = metadata(
        &t,
        &Request {
            metadata: Some(id),
            ..Default::default()
        },
    )?;
    event(&t, &v)?;
    t.commit()?;
    Ok(v)
}

pub fn observe(c: &mut Connection, s: &UnixStream, r: &Request) -> Result<Value> {
    let t = c.transaction()?;
    let mut seq: i64 = t.query_row("SELECT coalesce(max(seq),0) FROM events", [], |r| r.get(0))?;
    let initial = if r.metadata.is_some() || r.name.is_some() {
        metadata(&t, r)?
    } else if let Some(id) = &r.pod {
        let p = load(&t, id)?;
        if let Some(i) = r.vm {
            p.vms.get(i).context("unknown VM")?.spec()
        } else {
            p.spec()
        }
    } else {
        ensure!(r.vm.is_none(), "missing pod");
        let objects = t
            .prepare("SELECT id,name,owner,generation,data FROM metadata ORDER BY id")?
            .query([])?
            .and_then(metadata_spec)
            .collect::<Result<Vec<_>>>()?;
        json!({"global":current(&t)?,"metadata":objects,"pods":list(&t)?.iter().map(Pod::spec).collect::<Vec<_>>()})
    };
    t.commit()?;
    if r.op == "get" {
        return Ok(initial);
    }
    write(s, &initial)?;
    let mut stmt = c.prepare("SELECT seq,data FROM events WHERE seq>? ORDER BY seq LIMIT 64")?;
    loop {
        let events = stmt
            .query_map([seq], |r| {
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
    let mut p = Pod {
        id: random(12)?,
        generation: 1,
        state: "stopped".into(),
        links: source
            .map(|p| p.links.clone())
            .or(r.links.clone())
            .unwrap_or_default(),
        frozen: r.frozen.unwrap_or(false),
        extensions: r
            .extensions
            .clone()
            .or_else(|| source.map(|p| p.extensions.clone()))
            .unwrap_or_default(),
        ..Default::default()
    };
    for (index, machine) in configs.into_iter().enumerate() {
        p.vms.push(Vm {
            pod: p.id.clone(),
            id: random(12)?,
            index,
            lease: None,
            generation: 1,
            extensions: source
                .map(|s| s.vms[index].extensions.clone())
                .unwrap_or_default(),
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
                        runtime::clone_file(&e.path(), &state.join(e.file_name()), 0o444)?;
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

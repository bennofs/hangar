//! Commit each materialized object and its watch notification together.
use super::*;
use rusqlite::{Transaction, TransactionBehavior::Immediate};
pub fn db() -> Result<Connection> {
    let c = Connection::open(root().join("catalog.db"))?;
    c.busy_timeout(Duration::from_secs(30))?;
    c.pragma_update(None, "foreign_keys", true)?;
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
pub fn init() -> Result<()> {
    let mut c = db()?;
    schema(&c)?;
    configure_ids(&mut c, startup_pool()?)?;
    for vm in all_vms(&c)? {
        storage::recover_pending(&c, &vm)?;
    }
    // Only the broker stages and retires VM storage. Replay before accepting requests.
    let ids = c
        .prepare("SELECT vm FROM storage_journal")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in ids {
        rollback_provisioning(&mut c, &id)?;
    }
    Ok(())
}
pub(super) fn schema(c: &Connection) -> Result<()> {
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS namespaces(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
    CREATE TABLE IF NOT EXISTS vms(
        id TEXT PRIMARY KEY NOT NULL, namespace TEXT NOT NULL REFERENCES namespaces(name),
        generation INTEGER NOT NULL, spec BLOB NOT NULL, status BLOB NOT NULL,
        UNIQUE(namespace,id)
    );
    CREATE TABLE IF NOT EXISTS cpu(
        vm TEXT PRIMARY KEY REFERENCES vms(id) ON DELETE CASCADE,
        weight INTEGER NOT NULL CHECK(weight BETWEEN 0 AND 10000)
    );
    CREATE TABLE IF NOT EXISTS metadata(
        id TEXT PRIMARY KEY NOT NULL, namespace TEXT NOT NULL REFERENCES namespaces(name),
        extension TEXT NOT NULL, name TEXT, owner_vm TEXT,
        generation INTEGER NOT NULL, data BLOB NOT NULL, UNIQUE(namespace,extension,name),
        FOREIGN KEY(namespace,owner_vm) REFERENCES vms(namespace,id)
    );
    CREATE INDEX IF NOT EXISTS metadata_owner ON metadata(namespace,owner_vm);
    CREATE TABLE IF NOT EXISTS storage_journal(
        vm TEXT PRIMARY KEY NOT NULL
    );
    CREATE TABLE IF NOT EXISTS id_config(singleton INTEGER PRIMARY KEY CHECK(singleton=1), width INTEGER NOT NULL);
    INSERT OR IGNORE INTO id_config VALUES(1,1);
    CREATE TABLE IF NOT EXISTS retired(id TEXT PRIMARY KEY, deleted REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS leases(vm TEXT PRIMARY KEY REFERENCES vms(id) ON DELETE CASCADE, guest TEXT UNIQUE);
    CREATE TABLE IF NOT EXISTS events(
        namespace TEXT REFERENCES namespaces(name), seq INTEGER, kind TEXT NOT NULL,
        resource_id TEXT NOT NULL, data BLOB NOT NULL, PRIMARY KEY(namespace,seq)
    ) WITHOUT ROWID;",
    )?;
    Ok(())
}

fn vms(c: &Connection, ns: Option<&str>, id: Option<&str>) -> Result<Vec<Vm>> {
    let (filter, args): (&str, &[&dyn rusqlite::ToSql]) = match (ns, id) {
        (Some(_), Some(_)) => ("WHERE namespace=? AND id=?", &[&ns, &id]),
        (Some(_), None) => ("WHERE namespace=?", &[&ns]),
        (None, Some(_)) => ("WHERE id=?", &[&id]),
        _ => ("", &[]),
    };
    let mut stmt = c.prepare(&format!(
        "SELECT id,namespace,generation,spec,status,coalesce((SELECT weight FROM cpu WHERE vm=vms.id),100),(SELECT width FROM id_config) FROM vms {filter} ORDER BY id"
    ))?;
    stmt.query(args)?
        .and_then(|row| {
            let (live, checkpoints, lease, state, graceful) = unpack(row.get(4)?)?;
            Ok(Vm {
                id: row.get(0)?,
                namespace: row.get(1)?,
                generation: row.get(2)?,
                machine: unpack(row.get(3)?)?,
                cpu_weight: row.get(5)?,
                id_width: row.get(6)?,
                live,
                runtime: Runtime::default(),
                checkpoints,
                lease,
                state: if graceful { State::Poweroff } else { state },
            })
        })
        .collect()
}
fn configure_ids(c: &mut Connection, pool: network::Pool) -> Result<()> {
    let t = c.transaction_with_behavior(Immediate)?;
    t.execute("UPDATE id_config SET width=?", [pool.width()])?;
    for mut v in all_vms(&t)? {
        let subnet = pool.subnet(&v.id)?;
        ensure!(internal_id(&v.id) == v.id, "invalid catalog VM ID");
        if let Some(lease) = &mut v.lease
            && lease.subnet != subnet
        {
            ensure!(
                v.state == State::Stopped,
                "stop VM {} before changing its IPv6 network",
                v.id
            );
            lease.subnet = subnet;
            t.execute(
                "UPDATE vms SET status=? WHERE id=?",
                params![vm_status(&v)?, v.id],
            )?;
        }
    }
    t.commit()?;
    Ok(())
}

// The same immediate transaction journals the selected ID before releasing
// the writer lock. In-flight copies therefore count even before publication.
fn free_id(t: &Transaction, pool: network::Pool, now: f64) -> Result<String> {
    t.execute("DELETE FROM retired WHERE deleted <= ? - 600", [now])?;
    let mut stmt = t.prepare(
        "SELECT id FROM vms UNION SELECT id FROM retired
        UNION SELECT vm FROM storage_journal WHERE length(vm) <= 10",
    )?;
    let used = stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    (0..pool.capacity())
        .map(|n| format!("{n:x}"))
        .find(|id| !used.contains(id))
        .context("VM ID pool exhausted")
}

pub fn list_namespaces(c: &Connection, prefix: Option<&str>) -> Result<Vec<String>> {
    if let Some(owner) = prefix {
        validate_namespace(owner)?;
    }
    // Namespace rows and events can outlive the last resource.
    let mut stmt = c.prepare(
        "SELECT namespace FROM vms UNION SELECT namespace FROM metadata ORDER BY namespace",
    )?;
    let mut names = stmt
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    if let Some(owner) = prefix {
        let start = format!("{owner}::");
        names.retain(|name| {
            name.strip_prefix(&start)
                .is_some_and(|suffix| validate_namespace(suffix).is_ok())
        });
    }
    Ok(names)
}

pub fn list(c: &Connection, ns: &str) -> Result<Vec<Vm>> {
    vms(c, Some(ns), None)
}
pub fn load(c: &Connection, ns: &str, id: &str) -> Result<Vm> {
    vms(c, Some(ns), Some(id))?.pop().context("unknown VM")
}
pub fn all_vms(c: &Connection) -> Result<Vec<Vm>> {
    vms(c, None, None)
}
pub fn global_vm(c: &Connection, id: &str) -> Result<Option<Vm>> {
    Ok(vms(c, None, Some(id))?.pop())
}
fn sequence(c: &Connection, ns: &str) -> Result<i64> {
    Ok(c.query_row(
        "SELECT coalesce(max(seq),0) FROM events WHERE namespace=?",
        [ns],
        |r| r.get(0),
    )?)
}
fn identity(v: &Value) -> Option<(&'static str, &str)> {
    ["vm", "metadata"]
        .into_iter()
        .find_map(|k| v[k].as_str().map(|id| (k, id)))
}
pub(super) fn event(c: &Connection, ns: &str, v: &Value) -> Result<()> {
    let (kind, id) = identity(v).context("missing event identity")?;
    let seq = sequence(c, ns)? + 1;
    c.execute(
        "INSERT INTO events VALUES(?,?,?,?,?)",
        params![ns, seq, kind, id, pack(v)?],
    )?;
    c.execute(
        "DELETE FROM events WHERE namespace=? AND seq<=?",
        params![ns, seq - 4096],
    )?;
    Ok(())
}
pub(super) fn vm_status(v: &Vm) -> Result<Vec<u8>> {
    pack(&(
        &v.live,
        &v.checkpoints,
        v.lease,
        v.state.public(),
        v.state == State::Poweroff,
    ))
}
pub fn cpu_weight(c: &Connection, id: &str) -> Result<u16> {
    Ok(c.query_row(
        "SELECT coalesce((SELECT weight FROM cpu WHERE vm=?),100)",
        [id],
        |r| r.get(0),
    )?)
}

// CPU policy belongs to the broker. Never publish a supervisor's cached value.
fn refresh_cpu(c: &Connection, v: &mut Vm) -> Result<()> {
    v.cpu_weight = cpu_weight(c, &v.id)?;
    Ok(())
}

pub fn set_cpu(c: &mut Connection, ns: &str, id: &str, weight: u16) -> Result<Value> {
    ensure!(weight <= 10000, "CPU weight must be in 0..10000");
    let t = c.transaction_with_behavior(Immediate)?;
    let mut v = load(&t, ns, id)?;
    t.execute(
        "INSERT INTO cpu VALUES(?,?) ON CONFLICT(vm) DO UPDATE SET weight=excluded.weight",
        params![id, weight],
    )?;
    v.cpu_weight = weight;
    let resource = v.resource();
    event(&t, ns, &resource)?;
    if v.state.controllable() {
        control::apply(&v)?;
    }
    t.commit()?;
    Ok(resource)
}

pub fn delete(v: &Vm) -> Result<()> {
    let _guard = volumes::lock()?;
    volumes::unused(v)?;
    let mut c = db()?;
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.delete");
    let current = load(&t, &v.namespace, &v.id)?;
    check_generation(v.generation, current.generation)?;
    ensure!(
        current.state == State::Stopped && v.live.boot_id == current.live.boot_id,
        "VM changed"
    );
    volumes::can_retire(&t, &current)?;
    let mut changed = Vec::new();
    for mut owner in all_vms(&t)? {
        if owner
            .machine
            .volumes
            .values()
            .any(|vol| vol.share.contains_key(&v.id))
        {
            for vol in owner.machine.volumes.values_mut().chain(
                owner
                    .live
                    .restored_volumes
                    .iter_mut()
                    .flat_map(|volumes| volumes.values_mut()),
            ) {
                vol.share.remove(&v.id);
            }
            if owner.live.applied_generation == owner.generation {
                owner.live.applied_generation += 1;
            }
            owner.generation += 1;
            write_spec(&t, &mut owner)?;
            changed.push(owner.id);
        }
    }
    delete_owned_metadata(&t, &v.namespace, &v.id)?;
    journal_storage(&t, v)?;
    ensure!(
        t.execute(
            "DELETE FROM vms WHERE namespace=? AND id=?",
            [&v.namespace, &v.id]
        )? == 1,
        "unknown VM"
    );
    event(
        &t,
        &v.namespace,
        &json!({"deleted":true,"vm":v.public_id(&v.id)}),
    )?;
    t.execute("INSERT INTO retired VALUES(?,unixepoch('subsec'))", [&v.id])?;
    t.commit()?;
    for id in changed {
        coordination::wake(&id);
    }
    fault_point!("delete.committed");
    rollback_provisioning(&mut c, v.storage())
}
fn metadata_resource(row: &rusqlite::Row) -> Result<Value> {
    let id: String = row.get(0)?;
    let extension: String = row.get(1)?;
    let name: Option<String> = row.get(2)?;
    let vm: Option<String> = row.get(3)?;
    let width: usize = row.get(6)?;
    let owner = vm.map_or(Owner::Global, |id| Owner::Vm(format!("{id:0>width$}")));
    let generation: i64 = row.get(4)?;
    let data: Value = unpack(row.get(5)?)?;
    Ok(
        json!({"metadata":id,"extension":extension,"name":name,"generation":generation,"spec":MetadataSpec {extension,name,owner, data}}),
    )
}

const METADATA: &str = "SELECT id,extension,name,owner_vm,generation,data,(SELECT width FROM id_config) FROM metadata WHERE namespace=?";

fn metadata(c: &Connection, ns: &str, id: &str) -> Result<Value> {
    lookup_metadata(c, "id=?", &[&ns, &id])
}

fn lookup_metadata(c: &Connection, filter: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Value> {
    let mut stmt = c.prepare(&format!("{METADATA} AND {filter}"))?;
    metadata_resource(stmt.query(args)?.next()?.context("unknown metadata")?)
}

fn delete_owned_metadata(t: &Transaction, ns: &str, id: &str) -> Result<()> {
    let query = "SELECT id FROM metadata WHERE namespace=? AND owner_vm=?";
    let ids = t
        .prepare(query)?
        .query_map([ns, id], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in ids {
        delete_metadata(t, ns, &id)?;
    }
    Ok(())
}

fn delete_metadata(c: &Connection, ns: &str, id: &str) -> Result<Value> {
    let deleted = c.execute("DELETE FROM metadata WHERE namespace=? AND id=?", [ns, id])?;
    ensure!(deleted == 1, "unknown metadata");
    let v = json!({"metadata":id,"deleted":true});
    event(c, ns, &v)?;
    Ok(v)
}

pub(crate) enum MetadataOp {
    Create(MetadataSpec),
    Update {
        id: String,
        generation: u64,
        spec: MetadataSpec,
    },
    Delete {
        metadata: String,
    },
}

pub fn mutate_metadata(
    c: &mut Connection,
    ns: &str,
    op: MetadataOp,
    allowed: &[String],
) -> Result<Value> {
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.metadata");
    let columns = |spec: &MetadataSpec| -> Result<_> {
        let vm = match &spec.owner {
            Owner::Vm(id) => Some(load(&t, ns, &internal_id(id))?.id),
            Owner::Global => None,
        };
        Ok((vm, pack(&spec.data)?))
    };
    let id = match op {
        MetadataOp::Delete { metadata: id } => {
            let extension: String = t
                .query_row(
                    "SELECT extension FROM metadata WHERE namespace=? AND id=?",
                    [ns, &id],
                    |row| row.get(0),
                )
                .context("unknown metadata")?;
            require_extension(&extension, allowed)?;
            let v = delete_metadata(&t, ns, &id)?;
            t.commit()?;
            return Ok(v);
        }
        MetadataOp::Create(spec) => {
            require_extension(&spec.extension, allowed)?;
            t.execute("INSERT OR IGNORE INTO namespaces(name) VALUES(?)", [ns])?;
            let MetadataSpec {
                extension, name, ..
            } = &spec;
            let (vm, data) = columns(&spec)?;
            ensure!(name.as_deref() != Some(""), "empty metadata name");
            let id = random(12)?;
            let inserted = t.execute(
                "INSERT INTO metadata(namespace,id,extension,name,owner_vm,generation,data)
                 VALUES(?,?,?,?,?,1,?) ON CONFLICT(namespace,extension,name) DO NOTHING",
                params![ns, id, extension, name, vm, data],
            )?;
            ensure!(inserted == 1, "metadata name already exists");
            id
        }
        MetadataOp::Update {
            id,
            generation,
            spec,
        } => {
            let (vm, data) = columns(&spec)?;
            let current = metadata(&t, ns, &id)?;
            ensure!(
                current["extension"] == spec.extension && current["name"] == json!(spec.name),
                "metadata extension and name are immutable"
            );
            require_extension(&spec.extension, allowed)?;
            check_generation(generation, current["generation"].as_u64().unwrap())?;
            let written = t.execute(
                "UPDATE metadata SET generation=generation+1,owner_vm=?,data=?
                 WHERE namespace=? AND id=? AND generation=?",
                params![vm, data, ns, id, generation],
            )?;
            ensure!(written == 1, "stale metadata");
            id
        }
    };
    let v = metadata(&t, ns, &id)?;
    event(&t, ns, &v)?;
    t.commit()?;
    Ok(v)
}

pub(crate) enum Lookup {
    Id(Kind, String),
    Named { extension: String, name: String },
}

pub fn observe(
    c: &mut Connection,
    s: &UnixStream,
    ns: &str,
    target: Lookup,
    watch: bool,
) -> Result<Value> {
    let t = c.transaction()?;
    let seq = sequence(&t, ns)?;
    fault_point!("lock.catalog.observe");
    let initial = snapshot(&t, ns, &target)?;
    t.commit()?;
    if !watch {
        return Ok(initial);
    }
    watch_events(c, s, ns, initial, seq)
}

fn snapshot(t: &Transaction, ns: &str, target: &Lookup) -> Result<Value> {
    Ok(match target {
        Lookup::Id(Kind::Metadata, id) => metadata(t, ns, id)?,
        Lookup::Named { extension, name } => {
            lookup_metadata(t, "extension=? AND name=?", &[&ns, extension, name])?
        }
        Lookup::Id(Kind::Vm, vm) => load(t, ns, vm)?.resource(),
        Lookup::Id(Kind::Namespace, _) => {
            let objects = t
                .prepare(&format!("{METADATA} ORDER BY id"))?
                .query([ns])?
                .and_then(metadata_resource)
                .collect::<Result<Vec<_>>>()?;
            let (cpus, memory_mib) = supervisor::host_capacity()?;
            let vms = list(t, ns)?;
            json!({
                "global": {"cpus": cpus, "memory_mib": memory_mib, "vm_id_width": startup_pool()?.width()},
                "metadata": objects,
                "vms": vms.iter().map(Vm::resource).collect::<Vec<_>>(),
            })
        }
    })
}

fn watch_events(
    c: &Connection,
    s: &UnixStream,
    ns: &str,
    initial: Value,
    mut seq: i64,
) -> Result<Value> {
    // A live SQLite reader keeps the WAL inode in place. Arm before the
    // first catch-up query, including commits racing the initial snapshot.
    use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
    let changes = inotify::init(CreateFlags::CLOEXEC)?;
    let wal = format!("{}-wal", c.path().context("missing catalog path")?);
    inotify::add_watch(&changes, wal, WatchFlags::MODIFY)?;
    // IN_MODIFY precedes publication of the WAL index. Cross the writer
    // lock after arming and after every drain so even the last write of
    // an in-flight transaction is visible. Never hold it while sending.
    let barrier = || Transaction::new_unchecked(c, Immediate)?.commit();
    barrier()?;
    s.set_write_timeout(Some(Duration::from_secs(30)))?;
    send(s, &initial)?;
    // A watch only needs the selected object's identity after the first frame.
    let target = identity(&initial).map(|(kind, id)| (kind, id.to_owned()));
    drop(initial);
    let mut stmt = c.prepare(
        "SELECT seq,kind,resource_id,data FROM events WHERE namespace=? AND seq>? ORDER BY seq LIMIT 64",
    )?;
    loop {
        let events = stmt
            .query_map(params![ns, seq], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if events.is_empty() {
            let mut fd = [poll::readable(s), poll::readable(&changes)];
            poll::poll(&mut fd, None)?;
            if !fd[0].revents().is_empty() {
                return Ok(Value::Null);
            }
            rustix::io::read(&changes, &mut [0u8; 4096])?;
            barrier()?;
        }
        for (next, kind, id, b) in events {
            ensure!(next == seq + 1, "watch lagged, reconnect");
            seq = next;
            if let Some((k, key)) = &target
                && (*k != kind || key != &id)
            {
                continue;
            }
            let v: Value = unpack(b)?;
            if target.is_some() && v["deleted"] == true {
                return Ok(v);
            }
            send(s, &v)?;
        }
    }
}

fn journal_storage(t: &Transaction, vm: &Vm) -> Result<()> {
    t.execute("INSERT INTO storage_journal(vm) VALUES(?)", [vm.storage()])?;
    Ok(())
}

fn stage_storage(t: Transaction, vm: &Vm) -> Result<()> {
    fault_point!("lock.catalog.stage");
    ensure!(!vm.dir().try_exists()?, "VM directory already exists");
    journal_storage(&t, vm)?;
    t.commit()?;
    Ok(())
}

fn publish_storage(
    c: &mut Connection,
    vm: &mut Vm,
    commit: impl FnOnce(&mut Connection, &mut Vm) -> Result<()>,
) -> Result<()> {
    // Never hold the catalog write lock while copying disks or booting.
    if let Err(e) = commit(c, vm) {
        rollback_provisioning(c, vm.storage())?;
        return Err(e);
    }
    Ok(())
}

pub enum NewVm<'a> {
    Blank(Machine),
    Copy(&'a Vm, BTreeMap<String, File>),
}

pub fn create_vm(c: &mut Connection, ns: &str, new: NewVm<'_>) -> Result<Value> {
    let (machine, source) = match new {
        NewVm::Blank(m) => (m, None),
        NewVm::Copy(src, files) => {
            let mut m = src.machine.clone();
            m.frozen = false;
            m.targets.links.clear();
            for spec in m.volumes.values_mut() {
                spec.share.clear();
                spec.id.clear();
            }
            for r in std::iter::once(&mut m.targets.disk).chain(m.targets.pmem_links.values_mut()) {
                if r.vm.as_ref() == Some(&src.id) {
                    r.vm = None;
                }
            }
            (m, Some((src, files)))
        }
    };
    let pool = startup_pool()?;
    let t = c.transaction_with_behavior(Immediate)?;
    let now = t.query_row("SELECT unixepoch('subsec')", [], |row| row.get(0))?;
    let mut v = Vm::with_id(ns, machine, free_id(&t, pool, now)?, pool.width())?;
    volumes::identify(&mut v, None)?;
    v.validate()?;
    stage_storage(t, &v)?;
    let blank = source.is_none();
    publish_storage(c, &mut v, |c, v| {
        fs::create_dir(v.dir())?;
        if let Some((src, files)) = source {
            copy_files(v, src, files)?;
        } else {
            volumes::provision(v)?;
        }
        fault_point!("storage.ready");
        let t = c.transaction_with_behavior(Immediate)?;
        fault_point!("lock.catalog.create");
        if blank {
            volumes::validate_imports(&t, v, None)?;
        }
        t.execute("INSERT OR IGNORE INTO namespaces(name) VALUES(?)", [ns])?;
        t.execute(
            "INSERT INTO vms VALUES(?,?,?,?,?)",
            params![v.id, ns, v.generation, pack(&v.machine)?, vm_status(v)?],
        )?;
        assign_lease(&t, v)?;
        t.execute(
            "UPDATE vms SET status=? WHERE id=?",
            params![vm_status(v)?, v.id],
        )?;
        event(&t, ns, &v.resource())?;
        t.execute("DELETE FROM storage_journal WHERE vm=?", [v.storage()])?;
        t.commit()?;
        Ok(())
    })?;
    Ok(v.resource())
}

fn copy_files(v: &mut Vm, from: &Vm, files: BTreeMap<String, File>) -> Result<()> {
    let dir = v.dir();
    v.checkpoints.clone_from(&from.checkpoints);
    for saved in &mut v.checkpoints {
        let path = dir.join(saved.name());
        fs::create_dir(&path)?;
        if saved.mode.is_some() {
            fs::create_dir(path.join("state"))?;
        }
        for a in saved
            .devices
            .values_mut()
            .filter(|a| a.reference.vm.is_none())
        {
            let name = &a.reference.volume;
            if from
                .machine
                .volumes
                .get(name)
                .is_some_and(|src| src.id == a.id)
                && let Some(volume) = v.machine.volumes.get(name)
            {
                a.id.clone_from(&volume.id);
            }
        }
    }
    for (path, file) in files {
        let mode = if path.contains("/state/") {
            0o444
        } else if Path::new(&path).ends_with("tpm-state") {
            0o600
        } else {
            0o666
        };
        runtime::clone_open(&file, &dir.join(path), mode)?;
    }
    for c in &v.checkpoints {
        if c.mode.is_some() {
            fs::set_permissions(c.dir(v).join("state"), fs::Permissions::from_mode(0o555))?;
        }
    }
    Ok(())
}

pub fn stage_publish<'a>(c: &'a mut Connection, v: &mut Vm) -> Result<Transaction<'a>> {
    let t = c.transaction_with_behavior(Immediate)?;
    write_spec(&t, v)?;
    Ok(t)
}

pub fn validate_update(c: &Connection, before: &Vm, change: &SpecUpdate) -> Result<Vm> {
    let current = load(c, &before.namespace, &before.id)?;
    ensure!(current.storage() == before.storage(), "storage replaced");
    current.apply_update(c, change)
}

pub fn commit_update(c: &mut Connection, before: &Vm, change: &SpecUpdate) -> Result<Vm> {
    let files = storage::files_changed(&before.machine, &change.spec);
    let publish = |c: &mut Connection| -> Result<Vm> {
        let t = c.transaction_with_behavior(Immediate)?;
        let mut next = validate_update(&t, before, change)?;
        if files {
            next.live.storage_revision += 1;
        }
        write_spec(&t, &mut next)?;
        t.commit()?;
        Ok(next)
    };
    if files {
        storage::with_edit(c, before, change, publish)
    } else {
        publish(c)
    }
}

pub fn write_spec(t: &Transaction, v: &mut Vm) -> Result<()> {
    fault_point!("lock.catalog.publish");
    refresh_cpu(t, v)?;
    assign_lease(t, v)?;
    ensure!(
        t.execute(
            "UPDATE vms SET spec=?,status=?,generation=generation+1 WHERE id=? AND generation=?",
            params![pack(&v.machine)?, vm_status(v)?, v.id, v.generation - 1]
        )? == 1,
        "stale VM"
    );
    event(t, &v.namespace, &v.resource())?;
    Ok(())
}

pub fn free_lease(t: &Connection, id: &str) -> Result<network::Lease> {
    let pool = startup_pool()?;
    let used = t
        .prepare("SELECT guest FROM leases")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    pool.allocate(id, &used)
}

pub(super) fn assign_lease(t: &Connection, v: &mut Vm) -> Result<()> {
    if v.machine.targets.uplink != Access::None {
        if v.lease.is_none() {
            let l = free_lease(t, &v.id)?;
            t.execute(
                "INSERT INTO leases VALUES(?,?)",
                params![v.id, l.guest.to_string()],
            )?;
            v.lease = Some(l);
        }
    } else if v.state == State::Stopped && v.lease.take().is_some() {
        t.execute("DELETE FROM leases WHERE vm=?", [&v.id])?;
    }
    Ok(())
}

// The journal takes ownership of the retired storage at the same instant
// the VM switches to the staged directory.
pub fn replace_contents(
    c: &mut Connection,
    target: &Vm,
    src: &Vm,
    allowed: &[String],
) -> Result<Vm> {
    let _guard = volumes::lock()?;
    volumes::unused(target)?;
    target.machine.check_extensions(&src.machine, allowed)?;
    let mut next = target.clone();
    next.generation += 1;
    next.machine = src.machine.clone();
    next.machine.frozen = target.machine.frozen;
    for volume in next.machine.volumes.values_mut() {
        volume.id.clear();
    }
    volumes::identify(&mut next, Some(target))?;
    next.live = VmStatus {
        boot_id: random(12)?,
        applied_generation: next.generation,
        storage: Some(random(12)?),
        ..Default::default()
    };
    next.checkpoints.clear();
    next.validate()?;
    stage_storage(c.transaction_with_behavior(Immediate)?, &next)?;
    publish_storage(c, &mut next, |c, v| {
        fs::create_dir(v.dir())?;
        copy_files(
            v,
            src,
            export::sources(&File::open(src.dir())?, &src.checkpoints)?,
        )?;
        fault_point!("storage.ready");
        let t = stage_publish(c, v)?;
        fault_point!("lock.catalog.replace");
        volumes::can_retire(&t, target)?;
        let current = load(&t, &src.namespace, &src.id)?;
        ensure!(
            current.generation == src.generation && current.storage() == src.storage(),
            "source changed"
        );
        volumes::validate_imports(&t, v, None)?;
        journal_storage(&t, target)?;
        t.execute("DELETE FROM storage_journal WHERE vm=?", [v.storage()])?;
        fault_point!("replace.staged");
        t.commit()?;
        Ok(())
    })?;
    if let Err(e) = rollback_provisioning(c, target.storage()) {
        eprintln!("retiring storage: {e:#}");
    }
    Ok(next)
}

fn rollback_provisioning(c: &mut Connection, id: &str) -> Result<()> {
    ensure!(
        (id.len() == 24 || (1..=10).contains(&id.len()))
            && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid provisioning VM ID"
    );
    // A crash can precede mkdir or follow an earlier cleanup attempt.
    let dir = root().join(id);
    if dir.try_exists()? {
        fs::remove_dir_all(dir)?;
    }
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.rollback");
    t.execute("DELETE FROM storage_journal WHERE vm=?", [id])?;
    t.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_reservations_and_cooldown() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let t = c.transaction_with_behavior(Immediate)?;
        let pool = network::Pool::parse(["--ipv6-subnet=fd00::/63".into()])?;
        t.execute("INSERT INTO retired VALUES('0',1000)", [])?;
        assert_eq!(free_id(&t, pool, 1599.999)?, "1");
        t.execute("INSERT INTO storage_journal VALUES('1')", [])?;
        assert!(free_id(&t, pool, 1599.999).is_err());
        assert_eq!(free_id(&t, pool, 1600.0)?, "0");
        Ok(())
    }

    #[test]
    fn list_namespaces_with_resources() -> Result<()> {
        let c = Connection::open_in_memory()?;
        schema(&c)?;
        c.execute_batch(
            "INSERT INTO namespaces(name) VALUES
                ('alice::z'),('alice::a'),('alice::empty'),('alice::  '),
                ('alice2::a'),('al%_::b'),('plain');
             INSERT INTO vms VALUES ('vm','alice::z',1,X'',X''),('q','plain',1,X'',X'');
             INSERT INTO metadata(id,namespace,extension,generation,data)
                SELECT name,name,'app',1,X'' FROM namespaces WHERE name != 'alice::empty';",
        )?;
        assert_eq!(
            list_namespaces(&c, None)?,
            [
                "al%_::b",
                "alice2::a",
                "alice::  ",
                "alice::a",
                "alice::z",
                "plain"
            ]
        );
        assert_eq!(
            list_namespaces(&c, Some("alice"))?,
            ["alice::a", "alice::z"]
        );
        assert_eq!(list_namespaces(&c, Some("al%_"))?, ["al%_::b"]);
        assert!(list_namespaces(&c, Some("Alice"))?.is_empty());
        assert!(list_namespaces(&c, Some(" ")).is_err());
        assert!(list_namespaces(&c, Some(&"é".repeat(128))).is_err());
        Ok(())
    }

    #[test]
    fn denied_creates_leave_no_namespace_or_events() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        for key in ["app", "", "/path", "app/", "other/path"] {
            let spec = json!({"extensions": {(key): null}});
            assert!(
                broker::create(
                    &mut c,
                    "test",
                    Kind::Vm,
                    serde_cbor::value::to_value(spec)?,
                    &["app".into()]
                )
                .is_err()
            );
        }
        let spec = json!({"extension":"app/cli/v1","owner":"global","data":false});
        let create = |c: &mut Connection, allowed: &[String]| {
            broker::create(
                c,
                "test",
                Kind::Metadata,
                serde_cbor::value::to_value(&spec)?,
                allowed,
            )
        };
        assert!(create(&mut c, &[]).is_err());
        assert_eq!(
            c.query_row("SELECT count(*) FROM namespaces", [], |row| row
                .get::<_, i64>(0))?,
            0
        );
        let object = create(&mut c, &["app".into()])?;
        let id = object["metadata"].as_str().unwrap();
        let delete = || MetadataOp::Delete {
            metadata: id.into(),
        };
        assert!(mutate_metadata(&mut c, "test", delete(), &["app/cli/v1".into()]).is_err());
        assert!(
            mutate_metadata(
                &mut c,
                "test",
                MetadataOp::Update {
                    id: id.into(),
                    generation: 1,
                    spec: serde_json::from_value(spec)?
                },
                &[]
            )
            .is_err()
        );
        assert_eq!(metadata(&c, "test", id)?, object);
        assert_eq!(sequence(&c, "test")?, 1);
        mutate_metadata(&mut c, "test", delete(), &["app".into()])?;
        assert!(metadata(&c, "test", id).is_err());
        Ok(())
    }

    #[test]
    fn cpu_policy_survives_stale_supervisor_publication() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut v = Vm::new("one", Machine::default())?;
        c.execute("INSERT INTO namespaces(name) VALUES('one'),('two')", [])?;
        c.execute(
            "INSERT INTO vms VALUES(?,?,?,?,?)",
            params![v.id, v.namespace, 1, pack(&v.machine)?, vm_status(&v)?],
        )?;
        assert_eq!(load(&c, "one", &v.id)?.cpu_weight, 100);
        assert!(set_cpu(&mut c, "two", &v.id, 0).is_err());
        assert!(set_cpu(&mut c, "one", &v.id, 10001).is_err());
        assert_eq!(sequence(&c, "one")?, 0);
        let frozen = set_cpu(&mut c, "one", &v.id, 0)?;
        assert_eq!(frozen["status"]["cpu_weight"], 0);
        assert_eq!(frozen["generation"], 1);
        assert_eq!(frozen["status"]["state"], "stopped");
        v.generation += 1;
        stage_publish(&mut c, &mut v)?.commit()?;
        assert_eq!(v.cpu_weight, 0);
        assert_eq!(sequence(&c, "one")?, 2);
        let event: Vec<u8> =
            c.query_row("SELECT data FROM events WHERE seq=2", [], |row| row.get(0))?;
        assert_eq!(unpack::<Value>(event)?, v.resource());
        set_cpu(&mut c, "one", &v.id, 10000)?;
        assert_eq!(load(&c, "one", &v.id)?.cpu_weight, 10000);
        Ok(())
    }

    #[test]
    fn vm_identity_and_metadata_are_namespace_scoped() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut v = Vm::new("one", Machine::default())?;
        c.execute("INSERT INTO namespaces(name) VALUES('one'),('two')", [])?;
        c.execute(
            "INSERT INTO vms VALUES(?,?,?,?,?)",
            params![v.id, v.namespace, 1, pack(&v.machine)?, vm_status(&v)?],
        )?;
        assert!(load(&c, "two", &v.id).is_err());
        let owner = || {
            MetadataOp::Create(MetadataSpec {
                extension: "app".into(),
                name: None,
                owner: Owner::Vm(v.id.clone()),
                data: Value::Null,
            })
        };
        assert!(mutate_metadata(&mut c, "two", owner(), &["app".into()]).is_err());
        let object = mutate_metadata(&mut c, "one", owner(), &["app".into()])?;
        assert_eq!(object["spec"]["owner"]["vm"], v.id);
        v.state = State::Paused;
        v.generation += 1;
        stage_publish(&mut c, &mut v)?.commit()?;
        assert!(stage_publish(&mut c, &mut v).is_err());
        assert_eq!(load(&c, "one", &v.id)?.resource(), v.resource());
        let t = c.transaction()?;
        delete_owned_metadata(&t, "one", &v.id)?;
        assert!(metadata(&t, "one", object["metadata"].as_str().unwrap()).is_err());
        Ok(())
    }
    #[test]
    fn metadata_update_requires_a_complete_spec() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let spec = json!({"extension":"app","name":"key","owner":"global","data":{}});
        let object = broker::create(
            &mut c,
            "test",
            Kind::Metadata,
            serde_cbor::value::to_value(&spec)?,
            &["app".into()],
        )?;
        assert_eq!(object["spec"], spec);
        let id = object["metadata"].as_str().unwrap();
        let mut replace = |spec: Value| {
            broker::update(
                &mut c,
                "test",
                Kind::Metadata,
                id.into(),
                1,
                serde_cbor::value::to_value(spec)?,
                vec!["app".into()],
            )
        };
        for field in ["extension", "name", "owner", "data"] {
            let mut invalid = spec.clone();
            invalid.as_object_mut().unwrap().remove(field);
            assert!(replace(invalid).is_err());
        }
        for field in ["extension", "name"] {
            let mut invalid = spec.clone();
            invalid[field] = json!("changed");
            assert!(replace(invalid).is_err());
        }
        let mut next = object["spec"].clone();
        next["data"] = Value::Null;
        let updated = replace(next.clone())?;
        assert_eq!(updated["spec"], next);
        assert_eq!(updated["generation"], 2);
        assert!(replace(next).is_err());
        Ok(())
    }

    #[test]
    fn watch_catches_up_and_wakes_across_connections() -> Result<()> {
        let path = env::temp_dir().join(format!("pasiv-watch-{}", random(12)?));
        let mut writer = Connection::open(&path)?;
        schema(&writer)?;
        writer.execute("INSERT INTO namespaces(name) VALUES('test')", [])?;
        let reader = Connection::open(&path)?;
        let (client, server) = UnixStream::pair()?;
        client.set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut input = BufReader::new(client);
        let object = |generation| json!({"vm":"v","generation":generation});
        event(&writer, "test", &object(1))?;
        let watcher = thread::spawn(move || watch_events(&reader, &server, "test", object(0), 0));
        for i in 0..=1 {
            assert_eq!(recv::<Value>(&mut input)?, object(i));
        }
        let tx = writer.transaction()?;
        for i in 2..=130 {
            event(&tx, "test", &object(i))?;
        }
        // Flush dirty pages before commit, as a large transaction would.
        tx.cache_flush()?;
        tx.commit()?;
        for i in 2..=130 {
            assert_eq!(recv::<Value>(&mut input)?, object(i));
        }
        drop(input);
        assert_eq!(watcher.join().unwrap()?, Value::Null);
        drop(writer);
        fs::remove_file(path)?;
        Ok(())
    }

    #[test]
    fn watch_retention_is_per_namespace() -> Result<()> {
        let c = Connection::open_in_memory()?;
        schema(&c)?;
        c.execute("INSERT INTO namespaces(name) VALUES('quiet'),('busy')", [])?;
        event(&c, "quiet", &json!({"vm":"vm"}))?;
        for i in 1..=4097 {
            event(&c, "busy", &json!({"vm":"vm","generation":i}))?;
        }
        assert_eq!(sequence(&c, "quiet")?, 1);
        assert_eq!(sequence(&c, "busy")?, 4097);
        let oldest: i64 = c.query_row(
            "SELECT min(seq) FROM events WHERE namespace='busy'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(oldest, 2);
        Ok(())
    }
}

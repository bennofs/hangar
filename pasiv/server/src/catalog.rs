//! Serialize catalog access and notify subscribers after successful commits.
use crate::{
    Access, Kind, Machine, MetadataSpec, Owner, Runtime, SpecUpdate, State, Vm, VmStatus, broker,
    check_generation, coordination, ignore_not_found, internal_id, network, random,
    require_extension, root, startup_pool, storage_root, supervisor, validate_namespace, volumes,
    watches,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, Transaction, TransactionBehavior::Immediate, params};
use serde::Serialize;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

pub type Catalog = parking_lot::FairMutex<Connection>;
static DB: std::sync::OnceLock<Catalog> = std::sync::OnceLock::new();
pub fn shared() -> &'static Catalog {
    DB.get().expect("broker catalog initialized")
}

const MAX_OBJECT_BYTES: usize = 64 << 20;
const BUSY_TIMEOUT: Duration = Duration::from_secs(30);

pub fn init() -> Result<()> {
    fs::create_dir_all(storage_root())?;
    let mut conn = db()?;
    schema(&conn)?;
    configure_ids(&mut conn, startup_pool()?)?;
    for vm in all_vms(&conn)? {
        ensure!(
            vm.dir().is_dir(),
            "missing VM storage at {} (check the storage mount or migrate the old layout offline)",
            vm.dir().display()
        );
        volumes::recover_pending(&conn, &vm)?;
    }
    // Only the broker stages and retires VM storage. Replay before accepting requests.
    let ids = conn
        .prepare("SELECT vm FROM storage_journal")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in &ids {
        ensure!(
            !root().join(id).try_exists()?,
            "move journaled VM storage {id} into storage/ offline before recovery"
        );
    }
    DB.set(Catalog::new(conn))
        .map_err(|_| anyhow::anyhow!("duplicate catalog"))?;
    for id in ids {
        remove_journaled_storage(&id)?;
    }
    Ok(())
}

pub fn db() -> Result<Connection> {
    let conn = Connection::open(root().join("catalog.db"))?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.pragma_update(None, "foreign_keys", true)?;
    Ok(conn)
}

pub fn admit_creation() -> Result<()> {
    let fs = rustix::fs::statvfs(root()).context("check catalog filesystem space")?;
    ensure!(
        fs.f_bavail.saturating_mul(fs.f_frsize) >= 50 * 1024 * 1024,
        "catalog filesystem has less than 50 MiB available"
    );
    Ok(())
}

pub fn create_vm(
    ns: &str,
    machine: Machine,
    source: Option<(&Vm, BTreeMap<String, File>)>,
) -> Result<Value> {
    let pool = startup_pool()?;
    let grant_source = source.as_ref().map(|(src, _)| src.id.clone());
    let mut conn = shared().lock();
    let tx = write_tx(&mut conn)?;
    let mut vm = Vm::with_id(ns, machine, free_id(&tx, pool)?, pool.width())?;
    volumes::identify(&mut vm, None)?;
    vm.validate()?;
    stage_storage(tx, &vm)?;
    drop(conn);
    let blank = source.is_none();
    publish_storage(&mut vm, |vm| {
        fs::create_dir(vm.dir())?;
        if let Some((src, files)) = source {
            copy_files(vm, src, files)?;
        } else {
            volumes::provision(vm)?;
        }
        fault_point!("storage.ready");
        let mut conn = shared().lock();
        let tx = write_tx(&mut conn)?;
        fault_point!("lock.catalog.create");
        if blank {
            volumes::validate_imports(&tx, vm, None)?;
        }
        tx.execute("INSERT OR IGNORE INTO namespaces(name) VALUES(?)", [ns])?;
        tx.execute(
            "INSERT INTO vms (id, namespace, generation, spec, status, incarnation) VALUES(?,?,?,?,?,?)",
            params![vm.id, ns, vm.generation, pack(&vm.machine)?, vm_status(vm)?, vm.incarnation],
        )?;
        assign_lease(&tx, vm)?;
        write_status(&tx, vm)?;
        if let Some(src) = &grant_source {
            copy_volume_grants(&tx, src, &vm.id)?;
        }
        tx.execute("DELETE FROM storage_journal WHERE vm=?", [vm.storage()])?;
        tx.commit()?;
        Ok(())
    })?;
    Ok(vm.resource())
}

pub fn load(conn: &Connection, ns: &str, id: &str) -> Result<Vm> {
    vms(conn, Some(ns), Some(id))?.pop().context("unknown VM")
}

pub fn list(conn: &Connection, ns: &str) -> Result<Vec<Vm>> {
    vms(conn, Some(ns), None)
}

fn validate_client(client: &str) -> Result<()> {
    ensure!(
        !client.trim().is_empty() && client.len() <= 255,
        "invalid binding client"
    );
    Ok(())
}

pub fn bind(
    conn: &mut Connection,
    ns: &str,
    client: &str,
    vm: &str,
    incarnation: &str,
) -> Result<()> {
    validate_client(client)?;
    let tx = write_tx(conn)?;
    let current: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM vms WHERE namespace=? AND id=? AND incarnation=?)",
        params![ns, vm, incarnation],
        |row| row.get(0),
    )?;
    ensure!(current, "unknown or replaced VM");
    tx.execute(
        "INSERT OR IGNORE INTO bindings(namespace,client,vm,incarnation) VALUES(?,?,?,?)",
        params![ns, client, vm, incarnation],
    )?;
    tx.commit()?;
    Ok(())
}

pub fn unbind(
    conn: &Connection,
    ns: &str,
    client: &str,
    vm: &str,
    incarnation: &str,
) -> Result<()> {
    validate_client(client)?;
    conn.execute(
        "DELETE FROM bindings WHERE namespace=? AND client=? AND vm=? AND incarnation=?",
        params![ns, client, vm, incarnation],
    )?;
    Ok(())
}

pub fn list_bindings(conn: &Connection, ns: &str, client: &str) -> Result<Value> {
    validate_client(client)?;
    let mut stmt = conn.prepare(
        "SELECT vm, incarnation, (SELECT width FROM id_config) FROM bindings
         WHERE namespace=? AND client=? ORDER BY vm",
    )?;
    let rows = stmt.query_map(params![ns, client], |row| {
        let id: String = row.get(0)?;
        let width: usize = row.get(2)?;
        Ok(json!({"vm":format!("{id:0>width$}"),"incarnation":row.get::<_, String>(1)?}))
    })?;
    Ok(Value::Array(rows.collect::<rusqlite::Result<_>>()?))
}

pub fn list_namespaces(conn: &Connection, prefix: Option<&str>) -> Result<Vec<String>> {
    if let Some(owner) = prefix {
        validate_namespace(owner)?;
    }
    // Namespace rows can outlive the last resource.
    let mut stmt = conn.prepare(
        "SELECT namespace FROM vms UNION SELECT namespace FROM metadata
         UNION SELECT namespace FROM bindings ORDER BY namespace",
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

pub fn all_vms(conn: &Connection) -> Result<Vec<Vm>> {
    vms(conn, None, None)
}

pub fn global_vm(conn: &Connection, id: &str) -> Result<Option<Vm>> {
    Ok(vms(conn, None, Some(id))?.pop())
}

pub fn copy_spec(src: &Vm) -> Machine {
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
    m
}

fn copy_volume_grants(tx: &WriteTx<'_>, src: &str, dst: &str) -> Result<()> {
    for mut owner in all_vms(tx)? {
        let mut changed = false;
        for volume in owner.machine.volumes.values_mut() {
            if let Some(grant) = volume.share.get(src).copied() {
                volume.share.insert(dst.to_owned(), grant);
                changed = true;
            }
        }
        if changed {
            owner.generation += 1;
            write_spec(tx, &mut owner)?;
        }
    }
    Ok(())
}

pub fn validate_update(conn: &Connection, before: &Vm, change: &SpecUpdate) -> Result<Vm> {
    let current = load(conn, &before.namespace, &before.id)?;
    ensure!(current.same_storage(before), "storage replaced");
    current.apply_update(conn, change)
}

pub fn commit_update(db: &Catalog, before: &Vm, change: &SpecUpdate) -> Result<Vm> {
    let files = volumes::files_changed(&before.machine, &change.spec);
    let publish = |conn: &mut Connection| -> Result<Vm> {
        let tx = write_tx(conn)?;
        let mut next = validate_update(&tx, before, change)?;
        if files {
            next.live.storage_revision += 1;
        }
        write_spec(&tx, &mut next)?;
        if next.state.controllable() && next.machine.cpu_weight != before.machine.cpu_weight {
            broker::apply_cpu(&next)?;
        }
        tx.commit()?;
        Ok(next)
    };
    if files {
        volumes::with_edit(db, before, change, publish)
    } else {
        publish(&mut db.lock())
    }
}

// The journal takes ownership of the retired storage at the same instant
// the VM switches to the staged directory.
pub fn replace_contents(target: &Vm, src: &Vm, allowed: &[String]) -> Result<Vm> {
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
    stage_storage(write_tx(&mut shared().lock())?, &next)?;
    publish_storage(&mut next, |v| {
        fs::create_dir(v.dir())?;
        copy_files(
            v,
            src,
            volumes::sources(&File::open(src.dir())?, &src.checkpoints)?,
        )?;
        fault_point!("storage.ready");
        let mut conn = shared().lock();
        let tx = stage_publish(&mut conn, v)?;
        fault_point!("lock.catalog.replace");
        volumes::can_retire(&tx, target)?;
        let current = load(&tx, &src.namespace, &src.id)?;
        ensure!(
            current.generation == src.generation && current.same_storage(src),
            "source changed"
        );
        volumes::validate_imports(&tx, v, None)?;
        journal_storage(&tx, target)?;
        tx.execute("DELETE FROM storage_journal WHERE vm=?", [v.storage()])?;
        fault_point!("replace.staged");
        tx.commit()?;
        Ok(())
    })?;
    if let Err(e) = remove_journaled_storage(target.storage()) {
        eprintln!("retiring storage: {e:#}");
    }
    Ok(next)
}

pub fn delete(v: &Vm) -> Result<()> {
    let _guard = volumes::lock()?;
    volumes::unused(v)?;
    let mut conn = shared().lock();
    let tx = write_tx(&mut conn)?;
    fault_point!("lock.catalog.delete");
    let current = load(&tx, &v.namespace, &v.id)?;
    check_generation(v.generation, current.generation)?;
    ensure!(
        current.state == State::Stopped && v.live.boot_id == current.live.boot_id,
        "VM changed"
    );
    volumes::can_retire(&tx, &current)?;
    let mut changed = Vec::new();
    for mut owner in all_vms(&tx)? {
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
            write_spec(&tx, &mut owner)?;
            changed.push(owner.id);
        }
    }
    delete_owned_metadata(&tx, &v.namespace, &v.id)?;
    journal_storage(&tx, v)?;
    ensure!(
        tx.execute(
            "DELETE FROM vms WHERE namespace=? AND id=?",
            [&v.namespace, &v.id]
        )? == 1,
        "unknown VM"
    );
    event(
        &tx,
        &v.namespace,
        &json!({"deleted":true,"vm":v.public_id(&v.id)}),
    )?;
    tx.commit()?;
    drop(conn);
    for id in changed {
        coordination::wake(&id);
    }
    fault_point!("delete.committed");
    remove_journaled_storage(v.storage())
}

pub fn create_metadata(
    conn: &mut Connection,
    ns: &str,
    spec: MetadataSpec,
    allowed: &[String],
) -> Result<Value> {
    with_metadata_tx(conn, |tx| {
        require_extension(&spec.extension, allowed)?;
        tx.execute("INSERT OR IGNORE INTO namespaces(name) VALUES(?)", [ns])?;
        let (vm, data) = metadata_columns(tx, ns, &spec)?;
        ensure!(spec.name.as_deref() != Some(""), "empty metadata name");
        let id = random(12)?;
        let inserted = tx.execute(
            "INSERT INTO metadata(namespace,id,extension,name,owner_vm,generation,data)
             VALUES(?,?,?,?,?,1,?) ON CONFLICT(namespace,extension,name) DO NOTHING",
            params![ns, id, spec.extension, spec.name, vm, data],
        )?;
        ensure!(inserted == 1, "metadata name already exists");
        let v = metadata(tx, ns, &id)?;
        event(tx, ns, &v)?;
        Ok(v)
    })
}

pub fn update_metadata(
    conn: &mut Connection,
    ns: &str,
    id: String,
    generation: u64,
    spec: MetadataSpec,
    allowed: &[String],
) -> Result<Value> {
    with_metadata_tx(conn, |tx| {
        let (vm, data) = metadata_columns(tx, ns, &spec)?;
        let current = metadata(tx, ns, &id)?;
        ensure!(
            current["extension"] == spec.extension && current["name"] == json!(spec.name),
            "metadata extension and name are immutable"
        );
        require_extension(&spec.extension, allowed)?;
        check_generation(generation, current["generation"].as_u64().unwrap())?;
        let written = tx.execute(
            "UPDATE metadata SET generation=generation+1,owner_vm=?,data=?
             WHERE namespace=? AND id=? AND generation=?",
            params![vm, data, ns, id, generation],
        )?;
        ensure!(written == 1, "stale metadata");
        let v = metadata(tx, ns, &id)?;
        event(tx, ns, &v)?;
        Ok(v)
    })
}

pub fn delete_metadata_resource(
    conn: &mut Connection,
    ns: &str,
    id: &str,
    allowed: &[String],
) -> Result<Value> {
    with_metadata_tx(conn, |tx| {
        let extension: String = tx
            .query_row(
                "SELECT extension FROM metadata WHERE namespace=? AND id=?",
                [ns, id],
                |row| row.get(0),
            )
            .context("unknown metadata")?;
        require_extension(&extension, allowed)?;
        delete_metadata(tx, ns, id)
    })
}

pub(super) fn lookup_metadata(
    conn: &Connection,
    filter: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Value> {
    let mut stmt = conn.prepare(&format!("{METADATA} AND {filter}"))?;
    metadata_resource(stmt.query(args)?.next()?.context("unknown metadata")?)
}

fn with_metadata_tx(
    conn: &mut Connection,
    work: impl FnOnce(&WriteTx) -> Result<Value>,
) -> Result<Value> {
    let tx = write_tx(conn)?;
    fault_point!("lock.catalog.metadata");
    let v = work(&tx)?;
    tx.commit()?;
    Ok(v)
}

const METADATA: &str = "SELECT id, extension, name, owner_vm, generation, data,
                                (SELECT width FROM id_config)
                         FROM metadata WHERE namespace = ?";

fn metadata(conn: &Connection, ns: &str, id: &str) -> Result<Value> {
    lookup_metadata(conn, "id=?", &[&ns, &id])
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

fn metadata_columns(
    tx: &Transaction,
    ns: &str,
    spec: &MetadataSpec,
) -> Result<(Option<String>, Vec<u8>)> {
    let vm = match &spec.owner {
        Owner::Vm(id) => Some(load(tx, ns, &internal_id(id))?.id),
        Owner::Global => None,
    };
    Ok((vm, pack(&spec.data)?))
}

fn delete_owned_metadata(tx: &WriteTx, ns: &str, id: &str) -> Result<()> {
    let query = "SELECT id FROM metadata WHERE namespace=? AND owner_vm=?";
    let ids = tx
        .prepare(query)?
        .query_map([ns, id], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in ids {
        delete_metadata(tx, ns, &id)?;
    }
    Ok(())
}

fn delete_metadata(conn: &WriteTx, ns: &str, id: &str) -> Result<Value> {
    let deleted = conn.execute("DELETE FROM metadata WHERE namespace=? AND id=?", [ns, id])?;
    ensure!(deleted == 1, "unknown metadata");
    let v = json!({"metadata":id,"deleted":true});
    event(conn, ns, &v)?;
    Ok(v)
}

pub fn snapshot_by_id(tx: &Connection, ns: &str, kind: Kind, id: &str) -> Result<Value> {
    Ok(match kind {
        Kind::Metadata => metadata(tx, ns, id)?,
        Kind::Vm => load(tx, ns, id)?.resource(),
        Kind::Namespace => {
            let objects = tx
                .prepare(&format!("{METADATA} ORDER BY id"))?
                .query([ns])?
                .and_then(metadata_resource)
                .collect::<Result<Vec<_>>>()?;
            let (cpus, memory_mib) = supervisor::host_capacity()?;
            let vms = list(tx, ns)?;
            json!({
                "global": {"cpus": cpus, "memory_mib": memory_mib, "vm_id_width": startup_pool()?.width()},
                "metadata": objects,
                "vms": vms.iter().map(Vm::resource).collect::<Vec<_>>(),
            })
        }
    })
}

fn event(tx: &WriteTx, ns: &str, value: &Value) -> Result<()> {
    if let Some(change) = watches::Change::prepare(ns, value)? {
        tx.changes.borrow_mut().push(change);
    }
    Ok(())
}

pub(super) fn assign_lease(tx: &Connection, v: &mut Vm) -> Result<()> {
    if v.machine.targets.uplink != Access::None {
        if v.lease.is_none() {
            let l = free_lease(tx, &v.id)?;
            tx.execute(
                "INSERT INTO leases (vm, guest) VALUES(?,?)",
                params![v.id, l.guest.to_string()],
            )?;
            v.lease = Some(l);
        }
    } else if v.state == State::Stopped && v.lease.take().is_some() {
        tx.execute("DELETE FROM leases WHERE vm=?", [&v.id])?;
    }
    Ok(())
}

pub fn free_lease(tx: &Connection, id: &str) -> Result<network::Lease> {
    let pool = startup_pool()?;
    let used = tx
        .prepare("SELECT guest FROM leases")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    pool.allocate(id, &used)
}

fn stage_storage(tx: WriteTx, vm: &Vm) -> Result<()> {
    fault_point!("lock.catalog.stage");
    ensure!(!vm.dir().try_exists()?, "VM directory already exists");
    journal_storage(&tx, vm)?;
    tx.commit()?;
    Ok(())
}

fn publish_storage(vm: &mut Vm, commit: impl FnOnce(&mut Vm) -> Result<()>) -> Result<()> {
    // Never hold the catalog write lock while copying disks or booting.
    if let Err(e) = commit(vm) {
        remove_journaled_storage(vm.storage())
            .with_context(|| format!("publishing storage failed: {e:#}; cleanup failed"))?;
        return Err(e);
    }
    Ok(())
}

pub fn stage_publish<'a>(conn: &'a mut Connection, v: &mut Vm) -> Result<WriteTx<'a>> {
    let tx = write_tx(conn)?;
    write_spec(&tx, v)?;
    Ok(tx)
}

fn journal_storage(tx: &Transaction, vm: &Vm) -> Result<()> {
    tx.execute("INSERT INTO storage_journal(vm) VALUES(?)", [vm.storage()])?;
    Ok(())
}

fn remove_journaled_storage(id: &str) -> Result<()> {
    ensure!(
        (id.len() == 24 || (1..=10).contains(&id.len()))
            && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid provisioning VM ID"
    );
    // A crash can precede mkdir or follow an earlier cleanup attempt.
    ignore_not_found(fs::remove_dir_all(storage_root().join(id)))?;
    let mut conn = shared().lock();
    let tx = write_tx(&mut conn)?;
    fault_point!("lock.catalog.rollback");
    tx.execute("DELETE FROM storage_journal WHERE vm=?", [id])?;
    tx.commit()?;
    Ok(())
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
        volumes::link_or_clone_open(&file, &dir.join(&path), volumes::storage_mode(&path))?;
    }
    for checkpoint in &v.checkpoints {
        if checkpoint.mode.is_some() {
            fs::set_permissions(
                checkpoint.dir(v).join("state"),
                fs::Permissions::from_mode(0o555),
            )?;
        }
    }
    Ok(())
}

// The caller holds the catalog lock through delivery. A rollback simply drops
// the prepared frames, including when SQLite rejects COMMIT.
pub struct WriteTx<'a> {
    tx: Transaction<'a>,
    changes: RefCell<Vec<watches::Change>>,
}

impl<'a> std::ops::Deref for WriteTx<'a> {
    type Target = Transaction<'a>;
    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl WriteTx<'_> {
    pub fn commit(self) -> Result<()> {
        self.tx.commit()?;
        for change in self.changes.into_inner() {
            change.publish();
        }
        Ok(())
    }
}

pub(super) fn write_tx(conn: &mut Connection) -> Result<WriteTx<'_>> {
    Ok(WriteTx {
        tx: conn.transaction_with_behavior(Immediate)?,
        changes: RefCell::default(),
    })
}

pub fn write_spec(tx: &WriteTx, v: &mut Vm) -> Result<()> {
    fault_point!("lock.catalog.publish");
    assign_lease(tx, v)?;
    ensure!(
        tx.execute(
            "UPDATE vms SET spec=?,status=?,generation=generation+1 WHERE id=? AND generation=?",
            params![pack(&v.machine)?, vm_status(v)?, v.id, v.generation - 1]
        )? == 1,
        "stale VM"
    );
    event(tx, &v.namespace, &v.resource())?;
    Ok(())
}

pub(super) fn write_status(tx: &WriteTx, v: &Vm) -> Result<()> {
    tx.execute(
        "UPDATE vms SET status=? WHERE id=?",
        params![vm_status(v)?, v.id],
    )?;
    event(tx, &v.namespace, &v.resource())
}

pub(super) fn vm_status(v: &Vm) -> Result<Vec<u8>> {
    pack(&(&v.live, &v.checkpoints, v.lease, v.state))
}

fn vms(conn: &Connection, ns: Option<&str>, id: Option<&str>) -> Result<Vec<Vm>> {
    let (filter, args): (&str, &[&dyn rusqlite::ToSql]) = match (ns, id) {
        (Some(_), Some(_)) => ("WHERE namespace=? AND id=?", &[&ns, &id]),
        (Some(_), None) => ("WHERE namespace=?", &[&ns]),
        (None, Some(_)) => ("WHERE id=?", &[&id]),
        _ => ("", &[]),
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT id, namespace, generation, spec, status,
                (SELECT width FROM id_config), incarnation
         FROM vms {filter}
         ORDER BY id"
    ))?;
    stmt.query(args)?
        .and_then(|row| {
            let (live, checkpoints, lease, state) = unpack(row.get(4)?)?;
            Ok(Vm {
                id: row.get(0)?,
                namespace: row.get(1)?,
                generation: row.get(2)?,
                machine: unpack(row.get(3)?)?,
                id_width: row.get(5)?,
                incarnation: row.get(6)?,
                live,
                runtime: Runtime::default(),
                checkpoints,
                lease,
                state,
            })
        })
        .collect()
}

fn configure_ids(conn: &mut Connection, pool: network::Pool) -> Result<()> {
    let tx = write_tx(conn)?;
    tx.execute("UPDATE id_config SET width=?", [pool.width()])?;
    for mut v in all_vms(&tx)? {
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
            tx.execute(
                "UPDATE vms SET status=? WHERE id=?",
                params![vm_status(&v)?, v.id],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

// The same immediate transaction journals the selected ID before releasing
// the writer lock. In-flight copies therefore count even before publication.
fn free_id(tx: &Transaction, pool: network::Pool) -> Result<String> {
    let mut stmt = tx.prepare(
        "SELECT id FROM vms UNION SELECT vm FROM bindings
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

fn pack(v: &impl Serialize) -> Result<Vec<u8>> {
    let data = serde_cbor::to_vec(v)?;
    ensure!(data.len() <= MAX_OBJECT_BYTES, "catalog object too large");
    Ok(zstd::bulk::compress(&data, 1)?)
}

fn unpack<T: serde::de::DeserializeOwned>(b: Vec<u8>) -> Result<T> {
    Ok(serde_cbor::from_slice(&zstd::bulk::decompress(
        &b,
        MAX_OBJECT_BYTES,
    )?)?)
}

pub(super) fn schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS namespaces(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
    CREATE TABLE IF NOT EXISTS vms(
        id TEXT PRIMARY KEY NOT NULL, namespace TEXT NOT NULL REFERENCES namespaces(name),
        generation INTEGER NOT NULL, spec BLOB NOT NULL, status BLOB NOT NULL,
        incarnation TEXT NOT NULL,
        UNIQUE(namespace,id)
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
    INSERT OR IGNORE INTO id_config (singleton, width) VALUES(1,1);
    DROP TABLE IF EXISTS retired;
    -- Bindings must outlive VM deletion, so vm has no foreign key.
    CREATE TABLE IF NOT EXISTS bindings(
        namespace TEXT NOT NULL REFERENCES namespaces(name), client TEXT NOT NULL,
        vm TEXT NOT NULL, incarnation TEXT NOT NULL,
        PRIMARY KEY(namespace, client, vm)
    );
    CREATE TABLE IF NOT EXISTS leases(vm TEXT PRIMARY KEY REFERENCES vms(id) ON DELETE CASCADE, guest TEXT UNIQUE);",
    )?;
    // Give pre-binding catalogs a stable identity for each existing VM.
    if !conn.column_exists(None, "vms", "incarnation")? {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "ALTER TABLE vms ADD COLUMN incarnation TEXT NOT NULL DEFAULT '';
             UPDATE vms SET incarnation=lower(hex(randomblob(16)));",
        )?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn migrate_existing_ids_once() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        c.execute_batch(
            "CREATE TABLE vms(id TEXT PRIMARY KEY, namespace TEXT, generation INTEGER, spec BLOB, status BLOB, UNIQUE(namespace,id));
             CREATE TABLE retired(id TEXT PRIMARY KEY, deleted REAL NOT NULL);
             INSERT INTO vms VALUES('0','ns',1,X'',X'');
             INSERT INTO retired VALUES('1',unixepoch());"
        )?;
        schema(&c)?;
        let token: String = c.query_row("SELECT incarnation FROM vms", [], |row| row.get(0))?;
        assert_eq!(token.len(), 32);
        schema(&c)?;
        c.execute("INSERT INTO namespaces(name) VALUES('ns')", [])?;
        bind(&mut c, "ns", "routes", "0", &token)?;
        let pool = network::Pool::parse(["--ipv6-subnet=fd00::/63".into()])?;
        let tx = write_tx(&mut c)?;
        assert_eq!(free_id(&tx, pool)?, "1");
        Ok(())
    }

    #[test]
    fn id_reservations_and_bindings() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let t = write_tx(&mut c)?;
        let pool = network::Pool::parse(["--ipv6-subnet=fd00::/63".into()])?;
        t.execute("INSERT INTO namespaces(name) VALUES('ns')", [])?;
        t.execute("INSERT INTO bindings VALUES('ns','client','0','old')", [])?;
        assert_eq!(free_id(&t, pool)?, "1");
        t.execute("INSERT INTO storage_journal (vm) VALUES('1')", [])?;
        assert!(free_id(&t, pool).is_err());
        unbind(&t, "ns", "client", "0", "old")?;
        assert_eq!(free_id(&t, pool)?, "0");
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
         INSERT INTO vms (id, namespace, generation, spec, status, incarnation) VALUES ('vm','alice::z',1,X'',X'','a'),('q','plain',1,X'',X'','b');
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
    fn denied_creates_leave_no_namespace() -> Result<()> {
        let c = Catalog::new(Connection::open_in_memory()?);
        schema(&c.lock())?;
        for key in ["app", "", "/path", "app/", "other/path"] {
            let spec = json!({"extensions": {(key): null}});
            assert!(
                broker::create(
                    &c,
                    "test",
                    Kind::Vm,
                    serde_cbor::value::to_value(spec)?,
                    &["app".into()]
                )
                .is_err()
            );
        }
        let spec = json!({"extension":"app/cli/v1","owner":"global","data":false});
        let create = |c: &Catalog, allowed: &[String]| {
            broker::create(
                c,
                "test",
                Kind::Metadata,
                serde_cbor::value::to_value(&spec)?,
                allowed,
            )
        };
        assert!(create(&c, &[]).is_err());
        assert_eq!(
            c.lock()
                .query_row("SELECT count(*) FROM namespaces", [], |row| row
                    .get::<_, i64>(0))?,
            0
        );
        let object = create(&c, &["app".into()])?;
        let id = object["metadata"].as_str().unwrap();
        assert!(
            delete_metadata_resource(&mut c.lock(), "test", id, &["app/cli/v1".into()]).is_err()
        );
        assert!(
            update_metadata(
                &mut c.lock(),
                "test",
                id.into(),
                1,
                serde_json::from_value(spec)?,
                &[]
            )
            .is_err()
        );
        assert_eq!(metadata(&c.lock(), "test", id)?, object);

        delete_metadata_resource(&mut c.lock(), "test", id, &["app".into()])?;
        assert!(metadata(&c.lock(), "test", id).is_err());
        Ok(())
    }

    #[test]
    fn cpu_weight_is_versioned_and_copied() -> Result<()> {
        let c = Connection::open_in_memory()?;
        schema(&c)?;
        let v = Vm::new("one", Machine::default())?;
        c.execute("INSERT INTO namespaces(name) VALUES('one')", [])?;
        c.execute(
            "INSERT INTO vms (id, namespace, generation, spec, status, incarnation) VALUES(?,?,?,?,?,?)",
            params![v.id, v.namespace, 1, pack(&v.machine)?, vm_status(&v)?, v.incarnation],
        )?;
        let mut change = SpecUpdate {
            generation: 1,
            spec: v.machine.clone(),
            allowed_extensions: vec![],
        };
        let c = Catalog::new(c);
        change.spec.cpu_weight = 10001;
        assert!(commit_update(&c, &v, &change).is_err());
        change.spec.cpu_weight = 0;
        let frozen = commit_update(&c, &v, &change)?;
        assert_eq!(frozen.generation, 2);
        assert_eq!(load(&c.lock(), "one", &v.id)?.machine.cpu_weight, 0);
        assert_eq!(copy_spec(&frozen).cpu_weight, 0);
        assert!(commit_update(&c, &v, &change).is_err());
        Ok(())
    }

    #[test]
    fn vm_identity_and_metadata_are_namespace_scoped() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut v = Vm::new("one", Machine::default())?;
        c.execute("INSERT INTO namespaces(name) VALUES('one'),('two')", [])?;
        c.execute(
            "INSERT INTO vms (id, namespace, generation, spec, status, incarnation) VALUES(?,?,?,?,?,?)",
            params![v.id, v.namespace, 1, pack(&v.machine)?, vm_status(&v)?, v.incarnation],
        )?;
        assert!(load(&c, "two", &v.id).is_err());
        let owner = || MetadataSpec {
            extension: "app".into(),
            name: None,
            owner: Owner::Vm(v.id.clone()),
            data: Value::Null,
        };
        assert!(create_metadata(&mut c, "two", owner(), &["app".into()]).is_err());
        let object = create_metadata(&mut c, "one", owner(), &["app".into()])?;
        assert_eq!(object["spec"]["owner"]["vm"], v.id);
        v.state = State::Paused;
        v.generation += 1;
        stage_publish(&mut c, &mut v)?.commit()?;
        assert!(stage_publish(&mut c, &mut v).is_err());
        assert_eq!(load(&c, "one", &v.id)?.resource(), v.resource());
        let t = write_tx(&mut c)?;
        delete_owned_metadata(&t, "one", &v.id)?;
        assert!(metadata(&t, "one", object["metadata"].as_str().unwrap()).is_err());
        Ok(())
    }

    #[test]
    fn metadata_update_requires_a_complete_spec() -> Result<()> {
        let c = Catalog::new(Connection::open_in_memory()?);
        schema(&c.lock())?;
        let spec = json!({"extension":"app","name":"key","owner":"global","data":{}});
        let object = broker::create(
            &c,
            "test",
            Kind::Metadata,
            serde_cbor::value::to_value(&spec)?,
            &["app".into()],
        )?;
        assert_eq!(object["spec"], spec);
        let id = object["metadata"].as_str().unwrap();

        let replace = |spec: Value| {
            broker::update(
                &c,
                "test",
                (Kind::Metadata, id.into()),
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
        let broker::Edit::Complete(updated) = replace(next.clone())? else {
            panic!()
        };
        assert_eq!(updated["spec"], next);
        assert_eq!(updated["generation"], 2);
        assert!(replace(next).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn watches_coalesce_commits_and_ignore_rollback() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        let ns = random(12)?;
        let mut all = watches::Subscription::new(&ns, &json!({}));
        let mut one = watches::Subscription::new(&ns, &json!({"vm":"1"}));
        for n in 1..=5 {
            let tx = write_tx(&mut c)?;
            event(&tx, &ns, &json!({"vm":"1","generation":n}))?;
            event(&tx, &ns, &json!({"metadata":"1"}))?;
            if n < 5 {
                tx.commit()?;
            }
        }
        let (frames, done) = one.next().await.unwrap();
        assert!(!done);
        assert_eq!(
            serde_cbor::from_slice::<Value>(&frames[0])?["generation"],
            4
        );
        let batch = all.next().await.unwrap().0;
        assert_eq!(batch.len(), 2);
        assert!(batch.iter().any(|f| std::sync::Arc::ptr_eq(f, &frames[0])));
        let tx = write_tx(&mut c)?;
        event(&tx, &ns, &json!({"vm":"1","deleted":true}))?;
        event(&tx, &ns, &json!({"vm":"1"}))?;
        tx.commit()?;
        assert!(one.next().await.unwrap().1);
        assert!(!all.next().await.unwrap().1);
        Ok(())
    }
}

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
pub fn init() -> Result<BTreeSet<String>> {
    let mut c = db()?;
    schema(&c)?;
    recover_provisioning(&mut c, None)?;
    // A stopped source can still own an interrupted copy after a host restart.
    let mut q =
        c.prepare("SELECT DISTINCT supervisor FROM storage_journal WHERE supervisor IS NOT NULL")?;
    Ok(q.query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}
fn schema(c: &Connection) -> Result<()> {
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS namespaces(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
    CREATE TABLE IF NOT EXISTS pods(
        id TEXT PRIMARY KEY NOT NULL, namespace TEXT NOT NULL REFERENCES namespaces(name),
        generation INTEGER NOT NULL, spec BLOB NOT NULL, status BLOB NOT NULL,
        UNIQUE(namespace,id)
    );
    CREATE TABLE IF NOT EXISTS vms(
        id TEXT PRIMARY KEY NOT NULL, pod TEXT NOT NULL REFERENCES pods(id) ON DELETE CASCADE,
        position INTEGER NOT NULL, generation INTEGER NOT NULL, spec BLOB NOT NULL, status BLOB NOT NULL,
        UNIQUE(pod,position), UNIQUE(pod,id)
    );
    CREATE TABLE IF NOT EXISTS metadata(
        id TEXT PRIMARY KEY NOT NULL, namespace TEXT NOT NULL REFERENCES namespaces(name),
        extension TEXT NOT NULL, name TEXT, owner_pod TEXT, owner_vm TEXT,
        generation INTEGER NOT NULL, data BLOB NOT NULL, UNIQUE(namespace,extension,name),
        CHECK(owner_vm IS NULL OR owner_pod IS NOT NULL),
        FOREIGN KEY(namespace,owner_pod) REFERENCES pods(namespace,id),
        FOREIGN KEY(owner_pod,owner_vm) REFERENCES vms(pod,id)
    );
    CREATE INDEX IF NOT EXISTS metadata_owner ON metadata(namespace,owner_pod);
    CREATE TABLE IF NOT EXISTS storage_journal(
        vm TEXT PRIMARY KEY NOT NULL, supervisor TEXT REFERENCES pods(id), boot BLOB
    );
    CREATE TABLE IF NOT EXISTS moving(
        source TEXT PRIMARY KEY, storage TEXT UNIQUE REFERENCES storage_journal(vm) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS leases(pod TEXT PRIMARY KEY REFERENCES pods(id) ON DELETE CASCADE, guest TEXT UNIQUE, subnet TEXT UNIQUE);
    CREATE TABLE IF NOT EXISTS events(
        namespace TEXT REFERENCES namespaces(name), seq INTEGER, kind TEXT NOT NULL,
        resource_id TEXT NOT NULL, pod TEXT, data BLOB NOT NULL, PRIMARY KEY(namespace,seq)
    ) WITHOUT ROWID;",
    )?;
    Ok(())
}

const VM_COLUMNS: &str = "v.id,v.pod,v.position,v.generation,v.spec,v.status,n.id";
fn read_vm(row: &rusqlite::Row) -> Result<Vm> {
    let (live, checkpoint, lease) = unpack(row.get(5)?)?;
    Ok(Vm {
        id: row.get(0)?,
        pod: row.get(1)?,
        index: row.get(2)?,
        generation: row.get(3)?,
        machine: unpack(row.get(4)?)?,
        live,
        checkpoint,
        lease,
        network_group: row.get(6)?,
    })
}

fn load_vm(c: &Connection, ns: &str, id: &str) -> Result<Vm> {
    let mut stmt = c.prepare(&format!(
        "SELECT {VM_COLUMNS} FROM vms v JOIN pods p ON p.id=v.pod
        JOIN namespaces n ON n.name=p.namespace WHERE n.name=? AND v.id=?"
    ))?;
    read_vm(stmt.query([ns, id])?.next()?.context("unknown VM")?)
}

// Keep the outer statement open so membership and pod state share one SQLite snapshot.
fn pods(c: &Connection, ns: Option<&str>, id: Option<&str>) -> Result<Vec<Pod>> {
    let (filter, args): (&str, &[&dyn rusqlite::ToSql]) = match (ns, id) {
        (Some(_), Some(_)) => ("WHERE namespace=? AND id=?", &[&ns, &id]),
        (Some(_), None) => ("WHERE namespace=?", &[&ns]),
        (None, Some(_)) => ("WHERE id=?", &[&id]),
        (None, None) => ("", &[]),
    };
    let mut stmt = c.prepare(&format!(
        "SELECT id,namespace,generation,spec,status FROM pods {filter} ORDER BY id"
    ))?;
    let mut members = c.prepare(&format!(
        "SELECT {VM_COLUMNS} FROM vms v JOIN namespaces n ON n.name=?
         WHERE v.pod=? ORDER BY v.position"
    ))?;
    let mut rows = stmt.query(args)?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let namespace: String = row.get(1)?;
        let (state, graceful) = unpack(row.get(4)?)?;
        let vms = members
            .query([&namespace, &id])?
            .and_then(read_vm)
            .collect::<Result<Vec<_>>>()?;
        result.push(Pod {
            id,
            namespace,
            generation: row.get(2)?,
            spec: unpack(row.get(3)?)?,
            state,
            graceful,
            vms,
        });
    }
    Ok(result)
}
pub fn list_namespaces(c: &Connection, prefix: Option<&str>) -> Result<Vec<String>> {
    if let Some(owner) = prefix {
        validate_namespace(owner)?;
    }
    // VMs belong to pods. Namespace rows and events can outlive the last resource.
    let mut stmt = c.prepare(
        "SELECT namespace FROM pods UNION SELECT namespace FROM metadata ORDER BY namespace",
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

pub fn list(c: &Connection, ns: &str) -> Result<Vec<Pod>> {
    pods(c, Some(ns), None)
}
pub fn load(c: &Connection, ns: &str, id: &str) -> Result<Pod> {
    pods(c, Some(ns), Some(id))?.pop().context("unknown pod")
}
fn vm_parent(c: &Connection, ns: &str, vm: &str) -> Result<String> {
    c.query_row(
        "SELECT p.id FROM pods p JOIN vms v ON p.id=v.pod WHERE p.namespace=? AND v.id=?",
        [ns, vm],
        |row| row.get(0),
    )
    .context("unknown VM")
}
pub fn target_pod(c: &Connection, ns: &str, target: Resource<'_>) -> Result<Pod> {
    match target {
        Resource::Pod(id) => load(c, ns, id),
        Resource::Vm(id) => load(c, ns, &vm_parent(c, ns, id)?),
    }
}

// Only daemon recovery and supervisor startup may look up pods across namespaces.
pub fn all_pods(c: &Connection) -> Result<Vec<Pod>> {
    pods(c, None, None)
}
pub fn supervisor_pod(c: &Connection, id: &str) -> Result<Pod> {
    pods(c, None, Some(id))?.pop().context("unknown pod")
}
fn sequence(c: &Connection, ns: &str) -> Result<i64> {
    Ok(c.query_row(
        "SELECT coalesce(max(seq),0) FROM events WHERE namespace=?",
        [ns],
        |r| r.get(0),
    )?)
}
fn event(c: &Connection, ns: &str, v: &Value) -> Result<()> {
    let (kind, id) = ["vm", "pod", "metadata"]
        .into_iter()
        .find_map(|k| v[k].as_str().map(|id| (k, id)))
        .context("missing event identity")?;
    let seq = sequence(c, ns)? + 1;
    c.execute(
        "INSERT INTO events VALUES(?,?,?,?,?,?)",
        params![ns, seq, kind, id, v["pod"].as_str(), pack(v)?],
    )?;
    c.execute(
        "DELETE FROM events WHERE namespace=? AND seq<=?",
        params![ns, seq - 4096],
    )?;
    Ok(())
}
fn pod_status(p: &Pod) -> Result<Vec<u8>> {
    pack(&(&p.state, p.graceful))
}
fn vm_status(v: &Vm) -> Result<Vec<u8>> {
    pack(&(&v.live, v.checkpoint, v.lease))
}
fn save_vm_status(t: &Connection, v: &Vm) -> Result<()> {
    ensure!(
        t.execute(
            "UPDATE vms SET status=? WHERE id=? AND pod=? AND generation=?",
            params![vm_status(v)?, v.id, v.pod, v.generation]
        )? == 1,
        "stale VM"
    );
    Ok(())
}
pub fn save(p: &Pod, vm: Option<usize>) -> Result<()> {
    let mut c = db()?;
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.save");
    if let Some(i) = vm {
        save_vm_status(&t, &p.vms[i])?;
        event(&t, &p.namespace, &p.vms[i].resource())?;
    } else {
        ensure!(
            t.execute(
                "UPDATE pods SET status=? WHERE namespace=? AND id=? AND generation=?",
                params![pod_status(p)?, p.namespace, p.id, p.generation]
            )? == 1,
            "stale pod"
        );
        for v in &p.vms {
            save_vm_status(&t, v)?;
        }
        event(&t, &p.namespace, &p.resource())?;
    }
    t.commit()?;
    Ok(())
}
pub fn delete(p: &Pod) -> Result<()> {
    let mut c = db()?;
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.delete");
    delete_owned_metadata(&t, &p.namespace, Resource::Pod(&p.id))?;
    // At commit the journal takes ownership of the directories from the pod.
    for v in &p.vms {
        journal_storage(&t, v, None)?;
    }
    ensure!(
        t.execute(
            "DELETE FROM pods WHERE namespace=? AND id=?",
            [&p.namespace, &p.id]
        )? == 1,
        "unknown pod"
    );
    event(&t, &p.namespace, &json!({"deleted":true,"pod":p.id}))?;
    t.commit()?;
    fault_point!("delete.committed");
    for v in &p.vms {
        rollback_provisioning(&mut c, v.storage())?;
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
        json!({"metadata":id,"extension":extension,"name":name,"generation":generation,"spec":MetadataSpec {extension,name,owner, data}}),
    )
}

const METADATA: &str =
    "SELECT id,extension,name,owner_pod,owner_vm,generation,data FROM metadata WHERE namespace=?";

fn metadata(c: &Connection, ns: &str, id: &str) -> Result<Value> {
    lookup_metadata(c, "id=?", &[&ns, &id])
}

fn lookup_metadata(c: &Connection, filter: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Value> {
    let mut stmt = c.prepare(&format!("{METADATA} AND {filter}"))?;
    metadata_resource(stmt.query(args)?.next()?.context("unknown metadata")?)
}

fn delete_owned_metadata(t: &Transaction, ns: &str, owner: Resource<'_>) -> Result<()> {
    let (column, id) = match owner {
        Resource::Pod(id) => ("owner_pod", id),
        Resource::Vm(id) => ("owner_vm", id),
    };
    let query = format!("SELECT id FROM metadata WHERE namespace=? AND {column}=?");
    let ids = t
        .prepare(&query)?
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
        // Keep the parent pod for cascading deletes, even for VM owners.
        let (pod, vm) = match &spec.owner {
            Owner::Pod(id) => (Some(load(&t, ns, id)?.id), None),
            Owner::Vm(id) => (Some(vm_parent(&t, ns, id)?), Some(id.clone())),
            Owner::Global => (None, None),
        };
        Ok((pod, vm, pack(&spec.data)?))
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
            let (pod, vm, data) = columns(&spec)?;
            ensure!(name.as_deref() != Some(""), "empty metadata name");
            let id = random(12)?;
            let inserted = t.execute(
                "INSERT INTO metadata(namespace,id,extension,name,owner_pod,owner_vm,generation,data)
                 VALUES(?,?,?,?,?,?,1,?) ON CONFLICT(namespace,extension,name) DO NOTHING",
                params![ns, id, extension, name, pod, vm, data],
            )?;
            ensure!(inserted == 1, "metadata name already exists");
            id
        }
        MetadataOp::Update {
            id,
            generation,
            spec,
        } => {
            let (pod, vm, data) = columns(&spec)?;
            let current = metadata(&t, ns, &id)?;
            ensure!(
                current["extension"] == spec.extension && current["name"] == json!(spec.name),
                "metadata extension and name are immutable"
            );
            require_extension(&spec.extension, allowed)?;
            check_generation(generation, current["generation"].as_u64().unwrap())?;
            let written = t.execute(
                "UPDATE metadata SET generation=generation+1,owner_pod=?,owner_vm=?,data=?
                 WHERE namespace=? AND id=? AND generation=?",
                params![pod, vm, data, ns, id, generation],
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
    watch_events(c, s, ns, target, initial, seq)
}

fn snapshot(t: &Transaction, ns: &str, target: &Lookup) -> Result<Value> {
    Ok(match target {
        Lookup::Id(Kind::Metadata, id) => metadata(t, ns, id)?,
        Lookup::Named { extension, name } => {
            lookup_metadata(t, "extension=? AND name=?", &[&ns, extension, name])?
        }
        Lookup::Id(Kind::Pod, pod) => load(t, ns, pod)?.resource(),
        Lookup::Id(Kind::Vm, vm) => load_vm(t, ns, vm)?.resource(),
        Lookup::Id(Kind::Namespace, _) => {
            let objects = t
                .prepare(&format!("{METADATA} ORDER BY id"))?
                .query([ns])?
                .and_then(metadata_resource)
                .collect::<Result<Vec<_>>>()?;
            let (cpus, memory_mib) = supervisor::host_capacity()?;
            let pods = list(t, ns)?;
            json!({
                "global": {"cpus": cpus, "memory_mib": memory_mib},
                "metadata": objects,
                "pods": pods.iter().map(Pod::resource).collect::<Vec<_>>(),
            })
        }
    })
}

fn watch_events(
    c: &Connection,
    s: &UnixStream,
    ns: &str,
    target: Lookup,
    mut initial: Value,
    mut seq: i64,
) -> Result<Value> {
    s.set_write_timeout(Some(Duration::from_secs(30)))?;
    send(s, &initial)?;
    let mut stmt = c.prepare(
        "SELECT seq,kind,resource_id,pod,data FROM events WHERE namespace=? AND seq>? ORDER BY seq LIMIT 64",
    )?;
    loop {
        let events = stmt
            .query_map(params![ns, seq], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if events.is_empty() {
            let mut fd = [poll::readable(s)];
            if poll::poll(&mut fd, Some(Duration::from_millis(80)))? != 0 {
                return Ok(Value::Null);
            }
        }
        for (next, kind, id, pod, b) in events {
            ensure!(next == seq + 1, "watch lagged, reconnect");
            seq = next;
            if let Some(want) = initial["metadata"].as_str()
                && (kind != "metadata" || id != want)
            {
                continue;
            }
            // Membership changes publish the receiving pod before retiring the source.
            let v: Value = unpack(b)?;
            if let Lookup::Id(Kind::Vm, vm) = &target
                && v["vms"]
                    .as_array()
                    .is_some_and(|members| members.iter().any(|m| m["vm"] == *vm))
            {
                initial["pod"] = v["pod"].clone();
            }
            if let Some(want) = initial["pod"].as_str()
                && (pod.as_deref() != Some(want)
                    || (kind == "vm" && initial["vm"].as_str().is_some_and(|vm| vm != id)))
            {
                continue;
            }
            if kind == "metadata" && initial["metadata"].is_string() && v["deleted"] == true {
                return Ok(v);
            }
            if let Lookup::Id(Kind::Vm, id) = &target {
                if v["deleted"] == true {
                    return Ok(json!({"pod":v["pod"],"vm":id,"deleted":true}));
                }
                if v["vm"] == *id {
                    send(s, &v)?
                } else if let Some(vms) = v["vms"].as_array() {
                    let Some(vm) = vms.iter().find(|vm| vm["vm"] == *id) else {
                        return Ok(json!({"pod":v["pod"],"vm":id,"deleted":true}));
                    };
                    send(s, vm)?
                }
            } else {
                send(s, &v)?
            }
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
            checkpoint: None,
        });
        Ok(())
    }
}

// A blank create belongs to the daemon. Copies and additions belong to
// the source pod's supervisor, which can outlive a daemon restart.
pub fn provision(
    c: &mut Connection,
    supervisor: Option<&str>,
    p: &mut Pod,
    first: usize,
    prepare: impl FnOnce(&mut Connection, &mut Pod) -> Result<()>,
) -> Result<()> {
    stage_storage(c, supervisor, p, first, |c, p| {
        prepare(c, p)?;
        publish_members(c, p, first)
    })
}

fn journal_storage(t: &Transaction, vm: &Vm, supervisor: Option<&str>) -> Result<()> {
    t.execute(
        "INSERT INTO storage_journal(vm,supervisor) VALUES(?,?)",
        params![vm.storage(), supervisor],
    )?;
    Ok(())
}

fn stage_storage(
    c: &mut Connection,
    supervisor: Option<&str>,
    p: &mut Pod,
    first: usize,
    commit: impl FnOnce(&mut Connection, &mut Pod) -> Result<()>,
) -> Result<()> {
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.stage");
    for v in &p.vms[first..] {
        ensure!(!v.dir().try_exists()?, "VM directory already exists");
        journal_storage(&t, v, supervisor)?;
    }
    t.commit()?;

    // Never hold the catalog write lock while copying disks or booting.
    if let Err(e) = commit(c, p) {
        for v in &p.vms[first..] {
            rollback_provisioning(c, v.storage())?;
        }
        return Err(e);
    }
    Ok(())
}

pub fn blank_disk(dir: &Path) -> Result<()> {
    let stat = rustix::fs::statvfs(root())?;
    File::create_new(dir.join("disk"))?.set_len(stat.f_blocks * stat.f_frsize)?;
    fault_point!("storage.ready");
    Ok(())
}

impl Pod {
    pub fn indexed_links(&self) -> Result<Vec<[(usize, u8); 2]>> {
        let positions: BTreeMap<_, _> = self.vms.iter().map(|vm| (&vm.id, vm.index)).collect();
        let endpoint = |(id, interface): &(String, u8)| -> Result<_> {
            Ok((*positions.get(id).context("unknown VM")?, *interface))
        };
        self.spec
            .links
            .iter()
            .map(|[a, b]| Ok([endpoint(a)?, endpoint(b)?]))
            .collect()
    }

    // Replacement retains VM identities by position. Missing slots on either
    // side represent additions or removals of every key in the other slot.
    pub(super) fn check_member_extensions(&self, next: &[Vm], allowed: &[String]) -> Result<()> {
        let empty = Machine::default();
        for i in 0..self.vms.len().max(next.len()) {
            let before = self.vms.get(i).map_or(&empty, |v| &v.machine);
            let after = next.get(i).map_or(&empty, |v| &v.machine);
            before.check_extensions(after, allowed)?;
        }
        Ok(())
    }

    fn copy_definition(&mut self, src: &Pod, group: u32) -> Result<()> {
        self.vms.truncate(src.vms.len());
        for vm in &src.vms {
            if let Some(existing) = self.vms.get_mut(vm.index) {
                existing.machine = vm.machine.clone();
                existing.checkpoint = None;
                existing.live.saved_mode = None;
                existing.live.exit = None;
                existing.generation += 1;
                existing.live.storage = Some(random(12)?);
                existing.lease = None;
            } else {
                self.append_vm(group, vm.machine.clone())?;
            }
        }
        self.spec.links = src
            .indexed_links()?
            .into_iter()
            .map(|link| link.map(|(i, interface)| (self.vms[i].id.clone(), interface)))
            .collect();
        Ok(())
    }
}

pub enum NewPod<'a> {
    Blank(Machine),
    Copy(&'a Pod),
}

pub fn create_pod(c: &mut Connection, ns: &str, new: NewPod<'_>) -> Result<Value> {
    c.execute("INSERT OR IGNORE INTO namespaces(name) VALUES(?)", [ns])?;
    // Namespace rows are permanent. Their IDs double as stable Linux link
    // groups across supervisor restarts, including when an uplink is added later.
    let network_group = c.query_row("SELECT id FROM namespaces WHERE name=?", [ns], |row| {
        row.get::<_, u32>(0)
    })?;
    let mut p = Pod {
        namespace: ns.to_owned(),
        id: random(12)?,
        generation: 1,
        state: "stopped".into(),
        ..Default::default()
    };
    let source = match new {
        NewPod::Copy(src) => {
            p.copy_definition(src, network_group)?;
            Some(src)
        }
        NewPod::Blank(spec) => {
            p.append_vm(network_group, spec)?;
            None
        }
    };
    p.validate()?;
    provision(c, source.map(|src| src.id.as_str()), &mut p, 0, |_, p| {
        prepare_storage(p, source, None)
    })?;
    Ok(if source.is_some() {
        p.resource()
    } else {
        p.vms[0].resource()
    })
}

fn copy_files(v: &mut Vm, from: &Vm, destination: Option<Slot>) -> Result<()> {
    let dir = v.dir();
    runtime::clone_storage(&from.dir(), &dir)?;
    if let Some(slot) = from.checkpoint {
        let src = slot.dir(from);
        let slot = destination.unwrap_or(slot);
        let dst = slot.dir(v);
        fs::create_dir(&dst)?;
        runtime::clone_storage(&src, &dst)?;
        let state = dst.join("state");
        fs::create_dir(&state)?;
        for e in fs::read_dir(src.join("state"))? {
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
        v.checkpoint = Some(slot);
        v.live.saved_mode = from.live.saved_mode;
    }
    Ok(())
}
fn prepare_storage(p: &mut Pod, source: Option<&Pod>, destination: Option<Slot>) -> Result<()> {
    for v in &mut p.vms {
        let dir = v.dir();
        fs::create_dir(&dir)?;
        if let Some(s) = source {
            let from = &s.vms[v.index];
            copy_files(v, from, destination)?;
            fault_point!("storage.ready");
        } else {
            blank_disk(&dir)?;
        }
    }
    if let Some(s) = source
        && s.state == "running"
    {
        for from in &s.vms {
            runtime::ensure_running(from)?;
        }
    }
    Ok(())
}

// A pod can have only one uplink. Allocate in the same transaction as the
// spec update, including when a previously isolated VM gets its uplink.
pub fn publish(c: &mut Connection, p: &mut Pod, index: Option<usize>) -> Result<()> {
    stage_publish(c, p, index)?.commit()?;
    Ok(())
}

pub fn stage_publish<'a>(
    c: &'a mut Connection,
    p: &mut Pod,
    index: Option<usize>,
) -> Result<Transaction<'a>> {
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.publish");
    assign_lease(&t, p, index)?;
    if let Some(i) = index {
        let v = &p.vms[i];
        let written = t.execute(
            "UPDATE vms SET spec=?,status=?,generation=generation+1
             WHERE id=? AND pod=? AND generation=?",
            params![
                pack(&v.machine)?,
                vm_status(v)?,
                v.id,
                p.id,
                i64::try_from(v.generation)? - 1
            ],
        )?;
        ensure!(written == 1, "stale VM");
        event(&t, &p.namespace, &v.resource())?;
    } else {
        let written = t.execute(
            "UPDATE pods SET spec=?,generation=generation+1
             WHERE namespace=? AND id=? AND generation=?",
            params![
                pack(&p.spec)?,
                p.namespace,
                p.id,
                i64::try_from(p.generation)? - 1
            ],
        )?;
        ensure!(written == 1, "stale pod");
        event(&t, &p.namespace, &p.resource())?;
    }
    Ok(t)
}

pub fn free_lease(t: &Connection) -> Result<network::Lease> {
    let pool = startup_pool()?;
    let used = t
        .prepare("SELECT guest FROM leases UNION ALL SELECT subnet FROM leases")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    pool.allocate(&used)
}

fn assign_lease(t: &Connection, p: &mut Pod, index: Option<usize>) -> Result<()> {
    let uplink = p.vms.iter_mut().find(|v| v.machine.uplink);
    if let Some(v) = uplink {
        if v.lease.is_none() {
            let lease = free_lease(t)?;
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

// A live move uses private storage until the incoming VM is ready.
// The old pod retains its lease and disks if boot or publication fails.
pub fn check_source(c: &Connection, id: &str) -> Result<()> {
    let available = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM pods WHERE id=? AND id NOT IN (SELECT source FROM moving))",
        [id],
        |r| r.get::<_, bool>(0),
    )?;
    ensure!(available, "pod moved or busy");
    Ok(())
}
pub fn move_vm(
    c: &mut Connection,
    src: &Pod,
    next: &mut Pod,
    boot: impl FnOnce(&mut Vm) -> Result<()>,
) -> Result<()> {
    let i = next.vms.len() - 1;
    let old = &src.vms[0];
    if next.state == "stopped" {
        return commit_move(c, src, next);
    }
    next.vms[i].live.storage = Some(random(12)?);
    let supervisor = next.id.clone();
    stage_storage(c, Some(&supervisor), next, i, |c, p| {
        let v = &mut p.vms[i];
        fs::create_dir(v.dir())?;
        copy_files(v, old, None)?;
        let t = c.transaction_with_behavior(Immediate)?;
        fault_point!("lock.catalog.stage_move");
        t.execute(
            "INSERT INTO moving VALUES(?,?)",
            params![src.id, v.storage()],
        )?;
        t.execute(
            "UPDATE storage_journal SET boot=? WHERE vm=?",
            params![pack(v)?, v.storage()],
        )?;
        t.commit()?;
        boot(v)?;
        commit_move(c, src, p)
    })?;
    if let Err(e) = recover_provisioning(c, Some(&next.id)) {
        eprintln!("retiring moved storage: {e}");
    }
    Ok(())
}
fn commit_move(c: &mut Connection, src: &Pod, next: &Pod) -> Result<()> {
    let v = next.vms.last().context("missing VM")?;
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.move");
    t.pragma_update(None, "defer_foreign_keys", true)?;
    let changed = t.execute(
        "UPDATE vms SET pod=?,position=?,generation=generation+1,spec=?,status=?
         WHERE id=? AND pod=? AND generation=?",
        params![
            next.id,
            v.index,
            pack(&v.machine)?,
            vm_status(v)?,
            v.id,
            src.id,
            i64::try_from(v.generation)? - 1
        ],
    )?;
    ensure!(changed == 1, "stale VM");
    t.execute(
        "UPDATE metadata SET owner_pod=? WHERE owner_vm=?",
        params![next.id, v.id],
    )?;
    t.execute(
        "UPDATE leases SET pod=? WHERE pod=?",
        params![next.id, src.id],
    )?;
    delete_owned_metadata(&t, &src.namespace, Resource::Pod(&src.id))?;
    t.execute("DELETE FROM pods WHERE id=?", [&src.id])?;
    if v.storage() != src.vms[0].storage() {
        t.execute("DELETE FROM storage_journal WHERE vm=?", [v.storage()])?;
        journal_storage(&t, &src.vms[0], Some(&next.id))?;
    }
    event(&t, &next.namespace, &next.resource())?;
    event(&t, &src.namespace, &json!({"deleted":true,"pod":src.id}))?;
    t.commit()?;
    Ok(())
}
pub fn remove_sidecar(c: &mut Connection, next: &Pod, v: &Vm) -> Result<()> {
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.remove_sidecar");
    delete_owned_metadata(&t, &next.namespace, Resource::Vm(&v.id))?;
    if v.lease.is_some() {
        t.execute("DELETE FROM leases WHERE pod=?", [&next.id])?;
    }
    ensure!(
        t.execute(
            "DELETE FROM vms WHERE id=? AND pod=?",
            params![v.id, next.id]
        )? == 1,
        "stale VM"
    );
    for member in &next.vms[v.index..] {
        t.execute(
            "UPDATE vms SET position=? WHERE id=?",
            params![member.index, member.id],
        )?;
    }
    journal_storage(&t, v, Some(&next.id))?;
    event(&t, &next.namespace, &next.resource())?;
    t.commit()?;
    Ok(())
}

// Publish membership and its pod event atomically.
fn publish_members(c: &mut Connection, p: &mut Pod, first: usize) -> Result<()> {
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.members");
    if first == 0 {
        t.execute(
            "INSERT INTO pods VALUES(?,?,?,?,?)",
            params![
                p.id,
                p.namespace,
                p.generation,
                pack(&p.spec)?,
                pod_status(p)?
            ],
        )?;
    }
    finish_members(t, p, first)
}

fn finish_members(t: Transaction<'_>, p: &mut Pod, first: usize) -> Result<()> {
    assign_lease(&t, p, None)?;
    {
        let mut insert = t.prepare(
            "INSERT INTO vms VALUES(?,?,?,?,?,?)
            ON CONFLICT(pod,position) DO UPDATE SET generation=excluded.generation,
            spec=excluded.spec,status=excluded.status WHERE id=excluded.id",
        )?;
        for v in &p.vms[first..] {
            let written = insert.execute(params![
                v.id,
                p.id,
                v.index,
                v.generation,
                pack(&v.machine)?,
                vm_status(v)?
            ])?;
            ensure!(written == 1, "stale VM");
        }
    }
    event(&t, &p.namespace, &p.resource())?;
    for v in &p.vms[first..] {
        t.execute("DELETE FROM storage_journal WHERE vm=?", [v.storage()])?;
    }
    t.commit()?;
    Ok(())
}

// Before the transaction the journal owns the staged directories. At commit
// it takes ownership of the retired ones instead, including after a crash.
pub fn replace_contents(
    c: &mut Connection,
    target: &Pod,
    src: &Pod,
    allowed: &[String],
    prepare: impl Fn(&mut Vm) -> Result<()>,
) -> Result<Pod> {
    target.check_member_extensions(&src.vms, allowed)?;
    let mut next = target.clone();
    next.generation += 1;
    next.copy_definition(src, target.vms[0].network_group)?;
    next.validate()?;
    let lease = target.vms.iter().find_map(|v| v.lease);
    if let Some(vm) = next.vms.iter_mut().find(|v| v.machine.uplink) {
        vm.lease = lease;
    }
    stage_storage(c, Some(&target.id), &mut next, 0, |c, p| {
        // The physical slot belongs to the target, independent of the source.
        let slot = target.vms[0].checkpoint.unwrap_or(Slot::A);
        prepare_storage(p, Some(src), Some(slot))?;
        for vm in &mut p.vms {
            prepare(vm)?;
        }
        let t = c.transaction_with_behavior(Immediate)?;
        fault_point!("lock.catalog.replace");
        let written = t.execute(
            "UPDATE pods SET spec=?,generation=generation+1 WHERE id=? AND generation=?",
            params![pack(&p.spec)?, p.id, target.generation],
        )?;
        ensure!(written == 1, "stale pod");
        if lease.is_some() && !p.vms.iter().any(|v| v.machine.uplink) {
            t.execute("DELETE FROM leases WHERE pod=?", [&p.id])?;
        }
        // The metadata foreign key protects owners that would disappear.
        t.execute(
            "DELETE FROM vms WHERE pod=? AND position>=?",
            params![p.id, p.vms.len()],
        )
        .context("cannot remove VMs with owned metadata")?;
        for vm in &target.vms {
            journal_storage(&t, vm, Some(&p.id))?;
        }
        fault_point!("replace.staged");
        finish_members(t, p, 0)
    })?;
    if let Err(e) = recover_provisioning(c, Some(&target.id)) {
        eprintln!("retiring storage for {}: {e:#}", target.id);
    }
    Ok(next)
}

pub fn recover_provisioning(c: &mut Connection, supervisor: Option<&str>) -> Result<()> {
    let ids = c
        .prepare("SELECT vm FROM storage_journal WHERE supervisor IS ?")?
        .query_map([supervisor], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for id in ids {
        rollback_provisioning(c, &id)?;
    }
    Ok(())
}

fn rollback_provisioning(c: &mut Connection, id: &str) -> Result<()> {
    ensure!(
        id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid provisioning VM ID"
    );
    let boot: Option<Vec<u8>> =
        c.query_row("SELECT boot FROM storage_journal WHERE vm=?", [id], |row| {
            row.get(0)
        })?;
    let vm = boot.map(unpack::<Vm>).transpose()?;
    if let Some(v) = &vm {
        ensure!(v.storage() == id, "inconsistent provisioning VM");
        runtime::stop(v)?;
    }
    // A crash can precede mkdir or follow an earlier cleanup attempt.
    let dir = root().join(id);
    if dir.try_exists()? {
        fs::remove_dir_all(dir)?;
    }
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.rollback");
    if let Some(v) = vm
        && v.live.storage.is_none()
        && v.lease.is_some()
    {
        t.execute("DELETE FROM leases WHERE pod=?", [&v.pod])?;
    }
    t.execute("DELETE FROM storage_journal WHERE vm=?", [id])?;
    t.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_namespaces_with_resources() -> Result<()> {
        let c = Connection::open_in_memory()?;
        schema(&c)?;
        c.execute_batch(
            "INSERT INTO namespaces(name) VALUES
                ('alice::z'),('alice::a'),('alice::empty'),('alice::  '),
                ('alice2::a'),('al%_::b'),('plain');
             INSERT INTO pods VALUES ('p','alice::z',1,X'',X''),('q','plain',1,X'',X'');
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
    fn extension_changes_cover_all_member_positions() -> Result<()> {
        let mut target = Pod::default();
        target.append_vm(1, Machine::default())?;
        let mut source = target.clone();
        let machine: Machine = serde_json::from_value(json!({
            "extensions": {"app/cli/v1": {"items": [true, null, 2.5]}, "other/value": null}
        }))?;
        source.append_vm(1, machine.clone())?;
        let both = ["app".into(), "other".into()];
        for (old, new) in [(&source, &target), (&target, &source)] {
            assert!(
                old.check_member_extensions(&new.vms, &["app".into()])
                    .is_err()
            );
            old.check_member_extensions(&new.vms, &both)?;
        }
        target.copy_definition(&source, 1)?;
        assert_eq!(target.vms[1].machine.extensions, machine.extensions);
        target.check_member_extensions(&source.vms, &[])?;
        source.vms[1]
            .machine
            .extensions
            .insert("app/cli/v1".into(), json!(false));
        assert!(
            target
                .check_member_extensions(&source.vms, &["app/cli".into(), "ap".into()])
                .is_err()
        );
        target.check_member_extensions(&source.vms, &["app".into()])?;
        assert!(target.check_member_extensions(&[], &[]).is_err());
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
    fn replacement_without_checkpoint_clears_saved_boot_mode() -> Result<()> {
        let mut source = Pod::default();
        source.append_vm(1, Machine::default())?;
        let mut target = Pod::default();
        target.append_vm(1, Machine::default())?;
        target.vms[0].checkpoint = Some(Slot::A);
        target.vms[0].live.saved_mode = Some(BootMode::Initrd);
        target.vms[0].live.exit = Some((13, 12345));

        target.copy_definition(&source, 1)?;

        assert!(target.vms[0].checkpoint.is_none());
        assert!(target.vms[0].live.saved_mode.is_none());
        assert!(target.vms[0].live.exit.is_none());
        Ok(())
    }

    #[test]
    fn independent_resources_and_leases() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        assert!(!c.table_exists(None, "pool")?);
        c.execute("INSERT INTO namespaces(name) VALUES('test'),('other')", [])?;
        let mut p = Pod {
            id: "p".into(),
            namespace: "test".into(),
            generation: 1,
            state: "stopped".into(),
            ..Default::default()
        };
        p.append_vm(1, Machine::default())?;
        publish_members(&mut c, &mut p, 0)?;
        p.append_vm(1, Machine::default())?;
        publish_members(&mut c, &mut p, 1)?;
        let id = p.vms[1].id.clone();
        assert!(load_vm(&c, "other", &id).is_err());
        assert_eq!(load(&c, "test", "p")?.resource(), p.resource());

        let pool = network::Pool::parse(["--ipv4-subnet=172.20.8.0/29".to_string()])?;
        POOL.set(network::Pool::parse(pool.args())?).unwrap();
        p.vms[1].machine.uplink = true;
        p.vms[1].machine.exportable = false;
        p.vms[1].generation += 1;
        publish(&mut c, &mut p, Some(1))?;
        let vm = load_vm(&c, "test", &id)?;
        assert_eq!(vm.lease.unwrap().guest.to_string(), "172.20.8.2");
        assert_eq!(vm.generation, 2);
        assert!(!vm.machine.exportable);

        // A failed live disconnect leaves the lease, generation and watch intact.
        let mut next = p.clone();
        next.vms[1].machine.uplink = false;
        next.vms[1].generation += 1;
        let staged = stage_publish(&mut c, &mut next, Some(1))?;
        assert!(next.vms[1].lease.is_none());
        assert_eq!(free_lease(&staged)?, vm.lease.unwrap());
        staged.rollback()?;
        assert_eq!(load_vm(&c, "test", &id)?.resource(), vm.resource());
        assert_ne!(free_lease(&c)?, vm.lease.unwrap());
        assert!(publish(&mut c, &mut p, Some(1)).is_err());
        assert_eq!(sequence(&c, "test")?, 3);
        p.spec.frozen = true;
        p.generation += 1;
        publish(&mut c, &mut p, None)?;
        assert!(publish(&mut c, &mut p, None).is_err());
        assert_eq!(load(&c, "test", "p")?.resource(), p.resource());
        assert_eq!(sequence(&c, "test")?, 4);
        c.execute("DELETE FROM pods WHERE id='p'", [])?;
        assert!(load_vm(&c, "test", &id).is_err());
        assert_eq!(
            c.query_row("SELECT count(*) FROM leases", [], |row| row
                .get::<_, i64>(0))?,
            0
        );
        Ok(())
    }

    #[test]
    fn move_keeps_vm_owners_and_reindexes_survivors() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        c.execute("INSERT INTO namespaces(name) VALUES('test')", [])?;
        let mut src = Pod {
            id: "src".into(),
            namespace: "test".into(),
            state: "stopped".into(),
            ..Default::default()
        };
        let mut dst = Pod {
            id: "dst".into(),
            ..src.clone()
        };
        for p in [&mut src, &mut dst] {
            p.append_vm(1, Machine::default())?;
            publish_members(&mut c, p, 0)?;
        }
        let mut v = src.vms[0].clone();
        let create_owner = |c: &mut Connection, owner| -> Result<String> {
            let spec = MetadataSpec {
                extension: "test".into(),
                name: None,
                owner,
                data: Value::Null,
            };
            Ok(
                mutate_metadata(c, "test", MetadataOp::Create(spec), &["test".into()])?["metadata"]
                    .as_str()
                    .unwrap()
                    .into(),
            )
        };
        let vm_owner = create_owner(&mut c, Owner::Vm(v.id.clone()))?;
        let pod_owner = create_owner(&mut c, Owner::Pod(src.id.clone()))?;
        let mac = v.mac(0);
        v.pod = dst.id.clone();
        v.index = 1;
        v.generation += 1;
        v.machine.extensions.insert("test/key".into(), json!(42));
        dst.vms.push(v.clone());
        commit_move(&mut c, &src, &dst)?;
        assert!(load(&c, "test", "src").is_err());
        let moved = load_vm(&c, "test", &v.id)?;
        assert_eq!(moved.mac(0), mac);
        assert_eq!(moved.machine.extensions, v.machine.extensions);
        assert!(metadata(&c, "test", &vm_owner).is_ok());
        assert!(metadata(&c, "test", &pod_owner).is_err());
        dst.append_vm(1, Machine::default())?;
        publish_members(&mut c, &mut dst, 2)?;
        let last = dst.vms[2].clone();
        dst.vms.remove(1);
        dst.vms[1].index = 1;
        remove_sidecar(&mut c, &dst, &v)?;
        let survivor = load_vm(&c, "test", &last.id)?;
        assert_eq!(survivor.index, 1);
        assert_eq!(survivor.mac(0), last.mac(0));
        assert_ne!(survivor.mac(0), mac);
        assert_ne!(survivor.mac(1), last.mac(0));
        assert!(metadata(&c, "test", &vm_owner).is_err());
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
    fn watch_retention_is_per_namespace() -> Result<()> {
        let c = Connection::open_in_memory()?;
        schema(&c)?;
        c.execute("INSERT INTO namespaces(name) VALUES('quiet'),('busy')", [])?;
        event(&c, "quiet", &json!({"pod":"p"}))?;
        for i in 1..=4097 {
            event(&c, "busy", &json!({"pod":"p","generation":i}))?;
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

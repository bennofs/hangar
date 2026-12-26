//! Public API, supervisor admission, and emergency cgroup control.
#[cfg(feature = "fault-injection")]
use crate::faults;
use crate::storage::Storage;
use crate::watches::Subscription;
use crate::{
    BrokerOp, Kind, Machine, Operation, Request, SpecUpdate, State, Vm, VmRequest, bind, catalog,
    coordination, exec_unit, ignore_not_found, internal_id, network, random, root, run,
    runtime_dir, session, startup_pool, supervisor, supervisor_path, validate_namespace, volumes,
};
use anyhow::{Context, Result, bail, ensure};
use pasiv_guest::SESSION_PORT;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};
use std::fs::File;

use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{env, fs, io, thread};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener as Listener, UnixStream as Client};
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;
use tokio::time::timeout;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn serve() -> Result<()> {
    for dir in [root(), runtime_dir()] {
        fs::create_dir_all(&dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let lock = File::create(runtime_dir().join("broker.lock"))?;
    lock.try_lock()?;
    fault_point!("lock.daemon");
    let storage = Arc::new(Storage::from_env()?);
    catalog::init()?;
    network::reload_firewall()?;
    let vms = catalog::all_vms(&catalog::shared().lock())?;
    // Remove stale sockets before accepting creates. Reconnecting to an old
    // supervisor, on the other hand, must never delay opening the API.
    clean_sockets(&vms);
    let private = bind(&coordination::path())?;
    thread::Builder::new().spawn(move || {
        for machine in vms {
            if let Err(e) = reconnect(&machine) {
                eprintln!("recovering {}: {e:#}", machine.id);
            }
        }
    })?;

    let socket = PathBuf::from("/run/pasiv.sock");
    #[cfg(feature = "fault-injection")]
    let socket = faults::socket(socket);
    let public = bind(&socket)?;
    public.set_nonblocking(true)?;
    private.set_nonblocking(true)?;
    // Keep the storage runtime alive outside the async context.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(48)
        .build()?
        .block_on(listen(public, private, storage.clone()))
}

async fn listen(public: UnixListener, private: UnixListener, storage: Arc<Storage>) -> Result<()> {
    let public = Listener::from_std(public)?;
    let private = Listener::from_std(private)?;
    let clients = Arc::new(Semaphore::new(4096));
    let supervisors = Arc::new(Semaphore::new(16));
    loop {
        let (stream, internal) = tokio::select! {
            result = private.accept() => (result,true),
            result = public.accept() => (result,false),
        };
        let (client, _) = match stream {
            Ok(pair) => pair,
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS)
                ) =>
            {
                eprintln!("accepting broker connection: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        if internal {
            tokio::spawn(coordination::serve(client));
            continue;
        }
        let Ok(slot) = clients.clone().try_acquire_owned() else {
            continue;
        };
        let storage = storage.clone();
        let supervisors = supervisors.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = serve_client(client, storage, supervisors).await;
        });
    }
}

// Scan each definite-length CBOR header once, even for trickled requests.
// Preserve bytes read past the first item for pipelined guest sessions.
async fn read_request(client: &mut Client) -> Result<(Vec<u8>, Vec<u8>)> {
    const LIMIT: usize = 4 << 20;
    let mut bytes = Vec::with_capacity(1024);
    let mut cursor = 0;
    let mut items = 1;
    while items > 0 || bytes.len() < cursor {
        if cursor >= bytes.len() || bytes.len() - cursor < header_size(bytes[cursor]) {
            ensure!(bytes.len() < LIMIT, "request too large");
            ensure!(
                (&mut *client).take(8192).read_buf(&mut bytes).await? > 0,
                "incomplete request"
            );
            continue;
        }
        let byte = bytes[cursor];
        let size = header_size(byte);
        let mut arg = u64::from(byte & 31);
        ensure!(arg < 28, "expected definite-length CBOR");
        if size > 1 {
            arg = 0;
            for &b in &bytes[cursor + 1..cursor + size] {
                arg = (arg << 8) | u64::from(b);
            }
        }
        cursor += size;
        items -= 1;
        let kind = byte >> 5;
        if (2..=5).contains(&kind) {
            ensure!(arg <= LIMIT as u64, "request too large");
        }
        match kind {
            2 | 3 => cursor += arg as usize,
            4 => items += arg as usize,
            5 => items += 2 * arg as usize,
            6 => items += 1,
            _ => {}
        }
        ensure!(cursor + items <= LIMIT, "request too large");
    }
    let prefix = bytes.split_off(cursor);
    Ok((bytes, prefix))
}

fn header_size(byte: u8) -> usize {
    match byte & 31 {
        n @ 24..=27 => 1 + (1 << (n - 24)),
        _ => 1,
    }
}

async fn serve_client(
    mut client: Client,
    storage: Arc<Storage>,
    supervisors: Arc<Semaphore>,
) -> Result<()> {
    let result = async {
        let (bytes, prefix) = timeout(HANDSHAKE_TIMEOUT, read_request(&mut client)).await??;
        let request = spawn_blocking(move || -> Result<Request> {
            let mut r = serde_cbor::from_slice(&bytes)?;
            normalize_request(&mut r);
            validate_request(&r)?;
            Ok(r)
        })
        .await??;
        let ns = request.namespace;
        let (id, command) = match request.op {
            Operation::Supervisor(control) => (control.vm, Some(control.op)),
            Operation::Broker(BrokerOp::Vsock { vm, port }) => {
                ensure!(port == SESSION_PORT, "unsupported guest port");
                (vm, None)
            }
            Operation::Broker(op) => return dispatch(storage, ns, op).await.map(Some),
        };
        let permit = supervisors
            .try_acquire_owned()
            .context("supervisor admission busy")?;
        let fd = rustix::io::fcntl_dupfd_cloexec(&client, 0)?;
        spawn_blocking(move || -> Result<()> {
            let _permit = permit;
            let vm = catalog::load(&catalog::shared().lock(), &ns, &id)?;
            let socket = supervisor_socket(&vm, true)?.context("missing supervisor socket")?;
            crate::handoff::send(
                &socket,
                &fd,
                &VmRequest {
                    incarnation: vm.incarnation,
                    namespace: ns,
                    vm: id,
                    command,
                    prefix,
                },
            )
        })
        .await??;
        Ok(None)
    }
    .await;
    let (value, watch) = match result {
        Ok(None) => return Ok(()),
        Ok(Some(pair)) => pair,
        Err(e) => (json!({"error":format!("{e:#}")}), None),
    };
    let frame = spawn_blocking(move || serde_cbor::to_vec(&value)).await??;
    timeout(REQUEST_TIMEOUT, client.write_all(&frame)).await??;
    drop(frame);
    if let Some(mut watch) = watch {
        loop {
            let mut byte = [0];
            let batch = tokio::select! {
                _ = client.read(&mut byte) => break,
                batch = watch.next() => batch,
            };
            let Some((frames, done)) = batch else { break };
            for frame in frames {
                timeout(REQUEST_TIMEOUT, client.write_all(&frame)).await??;
            }
            if done {
                break;
            }
        }
    }
    Ok(())
}

async fn dispatch(
    storage: Arc<Storage>,
    ns: String,
    op: BrokerOp,
) -> Result<(Value, Option<Subscription>)> {
    let value = match op {
        BrokerOp::Copy { vm, to_namespace } => {
            storage
                .run(move || copy_vm(&ns, &vm, to_namespace.as_deref().unwrap_or(&ns)))
                .await?
        }
        BrokerOp::Replace {
            vm,
            from,
            if_hash,
            allowed_extensions,
        } => {
            storage
                .run(move || replace_vm(&ns, &vm, &from, &if_hash, &allowed_extensions))
                .await?
        }
        BrokerOp::Create {
            kind: Kind::Vm,
            spec,
            allowed_extensions,
        } => {
            storage
                .run(move || create(catalog::shared(), &ns, Kind::Vm, spec, &allowed_extensions))
                .await?
        }
        BrokerOp::Delete {
            kind: Kind::Vm, id, ..
        } => {
            storage
                .run(move || {
                    Kind::Vm.validate_id(&id)?;
                    let (_lock, v) = stopped(&ns, &id)?;
                    catalog::delete(&v)?;
                    coordination::peers(&v);
                    coordination::wake(&id);
                    Ok(json!({"deleted":true}))
                })
                .await?
        }
        BrokerOp::Update {
            kind,
            id,
            generation,
            spec,
            allowed_extensions,
        } => {
            let db = catalog::shared();
            let edit = spawn_blocking(move || {
                update(db, &ns, (kind, id), generation, spec, allowed_extensions)
            })
            .await??;
            match edit {
                Edit::Complete(value) => value,
                Edit::Storage(edit) => {
                    storage
                        .run(move || Ok(coordination::update(db, &edit.0, &edit.1)?.resource()))
                        .await?
                }
            }
        }
        BrokerOp::Metrics {} => {
            storage
                .run(move || {
                    let vms = catalog::list(&catalog::shared().lock(), &ns)?;
                    supervisor::namespace_metrics(&vms)
                })
                .await?
        }
        other => return spawn_blocking(move || simple(&ns, other)).await?,
    };
    Ok((value, None))
}

fn simple(ns: &str, op: BrokerOp) -> Result<(Value, Option<Subscription>)> {
    if let BrokerOp::Create {
        kind,
        spec,
        allowed_extensions,
    } = op
    {
        return Ok((
            create(catalog::shared(), ns, kind, spec, &allowed_extensions)?,
            None,
        ));
    }
    let mut conn = catalog::shared().lock();
    let observe = |initial, watch: bool| {
        fault_point!("lock.catalog.observe");
        let sub = watch.then(|| Subscription::new(ns, &initial));
        Ok((initial, sub))
    };
    let value = match op {
        BrokerOp::Get { kind, id, watch } => {
            kind.validate_id(&id)?;
            return observe(catalog::snapshot_by_id(&conn, ns, kind, &id)?, watch);
        }
        BrokerOp::GetByName {
            extension,
            name,
            watch,
        } => {
            return observe(
                catalog::lookup_metadata(
                    &conn,
                    "extension=? AND name=?",
                    &[&ns, &extension, &name],
                )?,
                watch,
            );
        }
        BrokerOp::Kill { vm } => kill(&mut conn, ns, &vm)?,
        BrokerOp::Bind {
            vm,
            incarnation,
            client,
        } => {
            catalog::bind(&mut conn, ns, &client, &vm, &incarnation)?;
            json!({})
        }
        BrokerOp::Unbind {
            vm,
            incarnation,
            client,
        } => {
            catalog::unbind(&conn, ns, &client, &vm, &incarnation)?;
            json!({})
        }
        BrokerOp::ListBindings { client } => catalog::list_bindings(&conn, ns, &client)?,
        BrokerOp::ListNamespaces { prefix } => {
            json!(catalog::list_namespaces(&conn, prefix.as_deref())?)
        }

        BrokerOp::Delete {
            kind: Kind::Metadata,
            id,
            allowed_extensions,
        } => {
            Kind::Metadata.validate_id(&id)?;
            catalog::delete_metadata_resource(&mut conn, ns, &id, &allowed_extensions)?
        }
        BrokerOp::Delete {
            kind: Kind::Namespace,
            ..
        } => bail!("cannot delete namespace"),
        _ => unreachable!(),
    };
    Ok((value, None))
}

fn normalize_request(request: &mut Request) {
    if let Operation::Broker(
        BrokerOp::Get {
            kind: Kind::Vm, id, ..
        }
        | BrokerOp::Update {
            kind: Kind::Vm, id, ..
        }
        | BrokerOp::Delete {
            kind: Kind::Vm, id, ..
        },
    ) = &mut request.op
    {
        *id = internal_id(id);
    }
}

fn validate_request(r: &Request) -> Result<()> {
    ensure!(r.version == 1, "unsupported version");
    if !matches!(r.op, Operation::Broker(BrokerOp::ListNamespaces { .. })) {
        validate_namespace(&r.namespace)?;
    }
    if let Operation::Broker(BrokerOp::Copy {
        to_namespace: Some(ns),
        ..
    }) = &r.op
    {
        validate_namespace(ns)?;
    }
    Ok(())
}

fn copy_vm(ns: &str, vm: &str, destination: &str) -> Result<Value> {
    catalog::admit_creation()?;
    let before = catalog::load(&catalog::shared().lock(), ns, vm)?;
    let lock = File::open(before.dir())?;
    lock.lock_shared()?;
    let guard = volumes::lock()?;
    let src = catalog::load(&catalog::shared().lock(), ns, vm)?;
    ensure!(
        src.same_storage(&before)
            && matches!(src.state, State::Stopped | State::Running | State::Paused)
            && !volumes::pending(&src)?,
        "source VM busy"
    );
    // Open every committed file before allowing discard. Live disks can still change.
    let files = volumes::pin(&lock, &src)?;
    drop(guard);
    drop(lock);
    catalog::create_vm(destination, catalog::copy_spec(&src), Some((&src, files)))
}

fn replace_vm(
    ns: &str,
    vm: &str,
    from: &str,
    if_hash: &str,
    allowed_extensions: &[String],
) -> Result<Value> {
    ensure!(vm != from, "cannot replace a VM from itself");
    let (_target_lock, target) = stopped(ns, vm)?;
    ensure!(volumes::vm_hash(&target)? == if_hash, "VM hash mismatch");
    let before = catalog::load(&catalog::shared().lock(), ns, from)?;
    let lock = File::open(before.dir())?;
    lock.try_lock_shared().context("source VM busy")?;
    fault_point!("lock.replace.source");
    let source = catalog::load(&catalog::shared().lock(), ns, from)?;
    ensure!(
        source.same_storage(&before)
            && source.state == State::Stopped
            && !volumes::pending(&source)?,
        "source VM busy"
    );
    let next = catalog::replace_contents(&target, &source, allowed_extensions)?;
    coordination::peers(&target);
    coordination::peers(&next);
    coordination::wake(vm);
    Ok(next.resource())
}

pub(super) fn create(
    db: &catalog::Catalog,
    ns: &str,
    kind: Kind,
    spec: serde_cbor::Value,
    allowed_extensions: &[String],
) -> Result<Value> {
    use serde_cbor::value::from_value;
    catalog::admit_creation()?;
    match kind {
        Kind::Namespace => bail!("cannot create namespace"),
        Kind::Metadata => {
            catalog::create_metadata(&mut db.lock(), ns, from_value(spec)?, allowed_extensions)
        }
        Kind::Vm => {
            let mut machine: Machine = from_value(spec)?;
            machine.map_ids(internal_id);
            Machine::default().check_extensions(&machine, allowed_extensions)?;
            catalog::create_vm(ns, machine, None)
        }
    }
}

pub(super) enum Edit {
    Complete(Value),
    Storage(Box<(Vm, SpecUpdate)>),
}

pub(super) fn update(
    db: &catalog::Catalog,
    ns: &str,
    (kind, id): (Kind, String),
    generation: u64,
    spec: serde_cbor::Value,
    allowed_extensions: Vec<String>,
) -> Result<Edit> {
    use serde_cbor::value::from_value;
    kind.validate_id(&id)?;
    let change = match kind {
        Kind::Namespace => bail!("cannot update namespace"),
        Kind::Metadata => {
            return catalog::update_metadata(
                &mut db.lock(),
                ns,
                id,
                generation,
                from_value(spec)?,
                &allowed_extensions,
            )
            .map(Edit::Complete);
        }
        Kind::Vm => SpecUpdate {
            spec: {
                let mut machine: Machine = from_value(spec)?;
                machine.map_ids(internal_id);
                machine
            },
            generation,
            allowed_extensions,
        },
    };
    // A full spec does not say which fields changed. Classify from a read-only
    // snapshot, then recheck the generation after waiting, before any file edit.
    let before = catalog::load(&db.lock(), ns, &id)?;
    crate::check_generation(change.generation, before.generation)?;
    if volumes::files_changed(&before.machine, &change.spec) {
        Ok(Edit::Storage(Box::new((before, change))))
    } else {
        Ok(Edit::Complete(
            coordination::update(db, &before, &change)?.resource(),
        ))
    }
}

fn stopped(ns: &str, id: &str) -> Result<(File, Vm)> {
    let before = catalog::load(&catalog::shared().lock(), ns, id)?;
    let lock = File::open(before.dir())?;
    lock.lock()?;
    let v = catalog::load(&catalog::shared().lock(), ns, id)?;
    ensure!(
        v.same_storage(&before) && v.state == State::Stopped,
        "stop first"
    );
    ensure!(!volumes::pending(&v)?, "storage recovery pending");
    Ok((lock, v))
}

fn supervisor_socket(machine: &Vm, wait: bool) -> Result<Option<UnixStream>> {
    let id = machine.id.as_str();
    ensure!(
        (1..=10).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid VM"
    );
    let path = supervisor_path(id);
    if let Some(s) = try_connect(&path)? {
        return Ok(Some(s));
    }
    let mut command = exec_unit(&format!("pasiv-supervisor-{id}"));
    #[cfg(feature = "fault-injection")]
    faults::supervisor_env(&mut command);
    command
        .arg("--slice=pasiv.slice")
        .arg("--property=Restart=on-failure")
        .arg(env::var("PASIV_BIN")?)
        .args(["supervise", id])
        .args(startup_pool()?.args());
    let launch = run(&mut command);
    if !wait && launch.is_ok() {
        return Ok(None);
    }
    // A competing launch can win the unit name, and Restart=on-failure
    // can replace its PID before bind. Follow the service through both.
    let unit = format!("pasiv-supervisor-{id}.service");
    loop {
        // The supervisor needs a few milliseconds to bind. Ask systemd only
        // if it takes much longer than that.
        for _ in 0..if wait { 50 } else { 1 } {
            if let Some(s) = try_connect(&path)? {
                return Ok(Some(s));
            }
            thread::sleep(Duration::from_millis(1));
        }
        let state =
            run(Command::new("systemctl").args(["show", "--value", "-p", "ActiveState", &unit]))?;
        if !matches!(state.as_str(), "active" | "activating" | "reloading") {
            launch?;
            bail!("supervisor exited before accepting commands. See journalctl -b -u {unit}");
        }
        if !wait {
            return Ok(None);
        }
    }
}

// A stopped supervisor can fill its Unix listen queue. A blocking connect
// would strand the entire startup recovery pass behind that one VM.
pub fn try_connect(path: &Path) -> Result<Option<UnixStream>> {
    use socket2::{Domain, SockAddr, Socket, Type};
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    if let Err(e) = socket.connect(&SockAddr::unix(path)?) {
        return match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => Ok(None),
            _ => Err(e.into()),
        };
    }
    socket.set_nonblocking(false)?;
    Ok(Some(socket.into()))
}

pub fn launched(v: &mut Vm) -> Result<()> {
    v.live.observed.cgroup = fs::metadata(slice(v).join(v.unit()))?.ino();
    // The guest must finish its boot handshake before we can freeze it.
    if v.machine.cpu_weight != 0 {
        apply_cpu(v)?;
    }
    Ok(())
}

pub fn frozen(v: &Vm) -> Result<bool> {
    Ok(fs::read_to_string(at(&workload(v)?, "cgroup.freeze"))?.trim() == "1")
}

pub fn apply_cpu(v: &Vm) -> Result<()> {
    let leaf = workload(v)?;
    if v.machine.cpu_weight != 0 {
        fs::write(at(&leaf, "../cpu.weight"), v.machine.cpu_weight.to_string())?;
    }
    fs::write(
        at(&leaf, "cgroup.freeze"),
        if v.machine.cpu_weight == 0 { "1" } else { "0" },
    )?;
    Ok(())
}

pub fn reconcile_cpu(conn: &mut Connection, vm: &Vm) -> Result<()> {
    let tx = catalog::write_tx(conn)?;
    let current = catalog::load(&tx, &vm.namespace, &vm.id)?;
    if current.state.controllable() {
        apply_cpu(&current)?;
    }
    Ok(())
}

pub fn kill(conn: &mut Connection, ns: &str, id: &str) -> Result<Value> {
    let vm = catalog::load(conn, ns, id)?;
    if vm.booting() {
        // A boot can be waiting on a template lock or helper before there
        // is a VMM. Serialize cancellation with publication either way.
        let tx = catalog::write_tx(conn)?;
        let mut current = catalog::load(&tx, ns, id)?;
        ensure!(
            current.state == vm.state && current.live.boot_id == vm.live.boot_id,
            "VM boot changed"
        );
        session::mark_killed(id)?;
        ignore_not_found(fs::write(cgroup(&current).join("cgroup.kill"), "1"))?;
        restart_supervisor(&vm.id)?;
        // A boot completion may already be waiting on this transaction.
        // Fence the old reporter without releasing any of its pins.
        current.live.boot_id = random(12)?;
        catalog::write_status(&tx, &current)?;
        tx.commit()?;
        coordination::wake(id);
        return Ok(current.resource());
    }
    ensure!(vm.state.controllable(), "not running");
    let leaf = match workload(&vm) {
        Ok(leaf) => Some(leaf),
        // A previous kill may have lost its recovery worker on broker
        // restart. A repeat request can still rescue a stuck supervisor.
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            None
        }
        Err(e) => return Err(e),
    };
    if let Some(dir) = &leaf {
        session::mark_killed(id)?;
        fs::write(at(dir, "cgroup.kill"), "1")?;
    }
    schedule_recovery(&vm, leaf)?;
    Ok(vm.resource())
}

// Only the broker changes CPU policy. Systemd owns the units, but emergency
// operations need neither a system bus round trip nor a supervisor RPC.
fn slice(v: &Vm) -> PathBuf {
    Path::new("/sys/fs/cgroup/pasiv.slice").join(format!("pasiv-{}.slice", v.id))
}

pub fn cgroup(v: &Vm) -> PathBuf {
    slice(v).join(v.unit())
}

/// How many of the VM's processes the kernel killed for lack of memory. The
/// slice outlives the unit but not always the VM's supervisor.
pub fn oom_kills(v: &Vm) -> u64 {
    fs::read_to_string(slice(v).join("memory.events"))
        .ok()
        .and_then(|events| {
            let count = events.lines().find_map(|l| l.strip_prefix("oom_kill "))?;
            count.trim().parse().ok()
        })
        .unwrap_or(0)
}

// Pin this boot's leaf before touching it. A restarted VM has the same
// systemd name but a new cgroup. Never signal a PID or reopen by unit name.
fn workload(v: &Vm) -> Result<File> {
    let dir = File::open(cgroup(v))?;
    ensure!(
        dir.metadata()?.ino() == v.live.observed.cgroup,
        "VM boot changed"
    );
    Ok(dir)
}

fn at(dir: &File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()))
}

fn reconnect(machine: &Vm) -> Result<()> {
    if machine.live.applied_generation != machine.generation
        || machine.state != State::Stopped
        || volumes::pending(machine)?
    {
        if let Err(e) = reconcile_cpu(&mut catalog::shared().lock(), machine) {
            eprintln!("reconciling CPU for {}: {e:#}", machine.id);
        }
        // Recovery can itself wait on a frozen guest. Launch this supervisor
        // without serializing all other VMs behind its readiness handshake.
        supervisor_socket(machine, false)?;
    }
    Ok(())
}

struct Recovery {
    id: String,
    cgroup: u64,
    due: Instant,
    // Pin the leaf until the identity check so its inode cannot be reused.
    _leaf: Option<File>,
}

static PENDING: Mutex<VecDeque<Recovery>> = Mutex::new(VecDeque::new());

fn schedule_recovery(v: &Vm, leaf: Option<File>) -> Result<()> {
    let mut pending = PENDING.lock().unwrap();
    if pending
        .iter()
        .any(|r| r.id == v.id && r.cgroup == v.live.observed.cgroup)
    {
        return Ok(());
    }
    // One worker per nonempty queue. Repeated kills cannot create more
    // threads or postpone the first check for this boot.
    if pending.is_empty() {
        thread::Builder::new().spawn(recovery_worker)?;
    }
    pending.push_back(Recovery {
        id: v.id.clone(),
        cgroup: v.live.observed.cgroup,
        due: Instant::now() + Duration::from_secs(1),
        _leaf: leaf,
    });
    Ok(())
}

fn recovery_worker() {
    loop {
        let (id, cgroup, due) = {
            let pending = PENDING.lock().unwrap();
            let Some(r) = pending.front() else { return };
            (r.id.clone(), r.cgroup, r.due)
        };
        thread::sleep(due.saturating_duration_since(Instant::now()));
        // Each attempt rechecks the boot identity before restarting a supervisor.
        for attempt in 1..=3 {
            match recover_killed(&id, cgroup) {
                Ok(()) => break,
                Err(err) => eprintln!("recovering killed VM {id} (attempt {attempt}/3): {err:#}"),
            }
            if attempt < 3 {
                thread::sleep(Duration::from_millis(100));
            }
        }
        let mut pending = PENDING.lock().unwrap();
        pending.pop_front();
        if pending.is_empty() {
            return;
        }
    }
}

fn recover_killed(id: &str, cgroup: u64) -> Result<()> {
    let mut conn = catalog::shared().lock();

    // Restart a wedged supervisor through Restart=on-failure. Serialize the
    // final identity check with lifecycle publication so a newer boot cannot
    // be interrupted. Recovery cleans up the now absent VMM.
    let tx = catalog::write_tx(&mut conn)?;
    if let Some(current) = catalog::global_vm(&tx, id)?
        && current.live.observed.cgroup == cgroup
        && current.state.controllable()
    {
        restart_supervisor(id)?;
    }
    Ok(())
}

fn restart_supervisor(id: &str) -> Result<()> {
    let path = format!("/sys/fs/cgroup/pasiv.slice/pasiv-supervisor-{id}.service/cgroup.kill");
    fs::write(path, "1")?;
    Ok(())
}

fn clean_sockets(vms: &[Vm]) {
    let live_ids: BTreeSet<&str> = vms.iter().map(|machine| machine.id.as_str()).collect();
    if let Ok(entries) = fs::read_dir(runtime_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".sock"))
                && !live_ids.contains(id)
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handoff::{self, relay};
    use std::io::{BufReader, Read, Write};

    #[test]
    fn list_namespaces_request() -> Result<()> {
        for (fields, owner) in [
            (json!({"version":1,"op":"list_namespaces"}), None),
            (
                json!({"version":1,"op":"list_namespaces","namespace":"","prefix":"alice"}),
                Some("alice"),
            ),
        ] {
            let r: Request = serde_cbor::from_slice(&serde_cbor::to_vec(&fields)?)?;
            validate_request(&r)?;
            let Operation::Broker(BrokerOp::ListNamespaces { prefix }) = r.op else {
                panic!()
            };
            assert_eq!(prefix.as_deref(), owner);
        }
        let fields = json!({"version":1,"op":"metrics"});
        let r: Request = serde_cbor::from_slice(&serde_cbor::to_vec(&fields)?)?;
        assert!(validate_request(&r).is_err());
        Ok(())
    }

    #[test]
    fn broker_checks_update_specs_before_lookup() {
        let c = catalog::Catalog::new(rusqlite::Connection::open_in_memory().unwrap());
        for fields in [
            json!({"kind":"vm","id":"v","spec":{"links":[],"frozen":false}}),
            json!({"kind":"metadata","id":"m","spec":{}}),
            json!({"kind":"metadata","id":"m","spec":{"extension":"app","owner":"global","data":0,"extra":false}}),
        ] {
            let mut request = fields.clone();
            request["namespace"] = json!("test");
            request["version"] = json!(1);
            request["op"] = json!("update");
            request["generation"] = json!(1);
            let r: Request =
                serde_cbor::from_slice(&serde_cbor::to_vec(&request).unwrap()).unwrap();
            let Operation::Broker(BrokerOp::Update {
                kind,
                id,
                generation,
                spec,
                allowed_extensions,
            }) = r.op
            else {
                panic!()
            };
            let err = update(&c, "test", (kind, id), generation, spec, allowed_extensions)
                .err()
                .unwrap();
            assert!(err.is::<serde_cbor::Error>(), "{fields}: {err}");
        }
        let err = update(
            &c,
            "test",
            (Kind::Namespace, String::new()),
            1,
            serde_cbor::Value::Null,
            vec![],
        )
        .err()
        .unwrap();
        assert_eq!(err.to_string(), "cannot update namespace");
    }

    #[tokio::test]
    async fn split_headers_and_oversize_items() -> Result<()> {
        let (mut client, mut broker) = Client::pair()?;
        let mut frame = serde_cbor::to_vec(
            &json!({"text":"x".repeat(66000),"items":[true,null,0.25,1234567]}),
        )?;
        let expected = frame.clone();
        frame.extend_from_slice(&[0x5a, 0xff, 0xff, 0xff, 0xff]);
        let sender = tokio::spawn(async move {
            for part in frame.chunks(37) {
                client.write_all(part).await?;
                tokio::task::yield_now().await;
            }
            io::Result::Ok(())
        });
        let (data, mut prefix) = read_request(&mut broker).await?;
        assert_eq!(data, expected);
        sender.await??;
        broker.read_to_end(&mut prefix).await?;
        let (mut client, mut broker) = Client::pair()?;
        client.write_all(&prefix).await?;
        assert!(read_request(&mut broker).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn raw_relay_preserves_handshake_read_ahead_and_half_closes() -> Result<()> {
        use std::{io::BufRead, net::Shutdown};
        let (mut client, input) = UnixStream::pair()?;
        let (mut peer, guest) = UnixStream::pair()?;
        input.set_nonblocking(true)?;
        let mut input = Client::from_std(input)?;
        let mut guest = BufReader::new(guest);
        let mut request = serde_cbor::to_vec(&json!({
            "version":1, "namespace":"test", "op":"vsock", "vm":"v", "port":1025
        }))?;
        request.extend_from_slice(b"\x00\xffinput");
        client.write_all(&request)?;
        client.shutdown(Shutdown::Write)?;
        let (frame, prefix) = read_request(&mut input).await?;
        let request: Request = serde_cbor::from_slice(&frame)?;
        assert!(matches!(
            request.op,
            Operation::Broker(BrokerOp::Vsock { port: 1025, .. })
        ));
        peer.write_all(b"OK 42\noutput\xff")?;
        guest.read_line(&mut String::new())?;
        assert!(!prefix.is_empty() && !guest.buffer().is_empty());
        let (broker, supervisor) = UnixStream::pair()?;
        handoff::send(
            &broker,
            &input,
            &VmRequest {
                incarnation: "old".into(),
                namespace: "test".into(),
                vm: "v".into(),
                command: None,
                prefix,
            },
        )?;
        drop(input);
        drop(broker);
        let (socket, req) = handoff::receive(&supervisor)?;
        guest.get_ref().write_all(&req.prefix)?;
        let worker = thread::spawn(move || relay(BufReader::new(socket), guest));
        let mut bytes = vec![];
        peer.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"\x00\xffinput");
        peer.write_all(b"tail")?;
        peer.shutdown(Shutdown::Write)?;
        bytes.clear();
        client.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"output\xfftail");
        worker.join().unwrap()
    }

    #[test]
    fn raw_relay_releases_idle_peer_after_disconnect() -> Result<()> {
        for disconnect_client in [true, false] {
            let (client, input) = UnixStream::pair()?;
            let (peer, guest) = UnixStream::pair()?;
            let (closing, mut idle) = if disconnect_client {
                (client, peer)
            } else {
                (peer, client)
            };
            idle.set_read_timeout(Some(Duration::from_secs(2)))?;
            let (done, finished) = std::sync::mpsc::channel();
            let worker = thread::spawn(move || {
                let result = relay(BufReader::new(input), BufReader::new(guest));
                let _ = done.send(result);
            });
            closing.shutdown(std::net::Shutdown::Write)?;
            assert_eq!(idle.read(&mut [0])?, 0);
            drop(closing);
            finished.recv_timeout(Duration::from_secs(2))??;
            worker.join().unwrap();
        }
        Ok(())
    }

    #[test]
    fn raw_relay_keeps_reverse_traffic_moving_under_backpressure() -> Result<()> {
        let (mut client, input) = UnixStream::pair()?;
        let (mut peer, guest) = UnixStream::pair()?;
        for s in [&client, &peer] {
            s.set_read_timeout(Some(Duration::from_secs(3)))?;
            s.set_write_timeout(Some(Duration::from_secs(3)))?;
        }
        let worker = thread::spawn(move || relay(BufReader::new(input), BufReader::new(guest)));
        client.set_nonblocking(true)?;
        let mut sent = 0;
        loop {
            match client.write(&[42; 8192]) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        client.set_nonblocking(false)?;
        client.shutdown(std::net::Shutdown::Write)?;
        peer.write_all(b"reply")?;
        let mut reply = [0; 5];
        client.read_exact(&mut reply)?;
        assert_eq!(&reply, b"reply");
        let mut received = Vec::new();
        peer.read_to_end(&mut received)?;
        assert_eq!(received, vec![42; sent]);
        drop(peer);
        worker.join().unwrap()
    }
}

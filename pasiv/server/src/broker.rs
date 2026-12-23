//! Public API, supervisor admission, and emergency cgroup control.
#[cfg(feature = "fault-injection")]
use crate::faults;
use crate::{
    BrokerOp, Kind, Machine, Operation, Request, SpecUpdate, State, SupervisorOp, Vm, VmControl,
    VmRequest, bind, catalog, coordination, exec_unit, ignore_not_found, internal_id, network,
    poll, random, readable, reply, root, run, runtime, startup_pool, supervisor,
    validate_namespace, volumes,
};
use anyhow::{Context, Result, bail, ensure};
use pasiv_guest::{SESSION_PORT, recv, send};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};
use std::fs::File;
use std::io::{BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};
use std::{env, fs, io, thread};

const ORDINARY_LIMIT: usize = 128;
const CONNECTION_LIMIT: usize = ORDINARY_LIMIT + 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn serve() -> Result<()> {
    fs::create_dir_all(root())?;
    fs::set_permissions(root(), fs::Permissions::from_mode(0o700))?;
    let lock = File::create(root().join("lock"))?;
    lock.try_lock()?;
    fault_point!("lock.daemon");
    catalog::init()?;
    network::reload_firewall()?;
    let vms = catalog::all_vms(&catalog::db()?)?;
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
    let mut listeners = [readable(&private), readable(&public)];
    loop {
        poll(&mut listeners, None)?;
        if !listeners[0].revents().is_empty() {
            // Supervisors must be able to publish while every public slot is busy.
            accept(&private, coordination::serve)?;
        }
        // Public callers can wait on supervisors. Keep their admission independent.
        if !listeners[1].revents().is_empty() {
            let Some(slot) = SlotGuard::take(&CONNECTIONS, CONNECTION_LIMIT) else {
                drop(accept_stream(&public)?);
                continue;
            };
            accept(&public, move |s| {
                let _slot = slot;
                if let Err(e) = dispatch(&s) {
                    let _ = reply(&s, Err(e));
                }
                let _ = s.shutdown(std::net::Shutdown::Both);
            })?;
        }
    }
}

fn dispatch(client: &UnixStream) -> Result<()> {
    client.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    client.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let mut input = BufReader::new(client.try_clone()?);
    let mut request: Request = recv(&mut input)?;
    normalize_request(&mut request);
    validate_request(&request)?;
    let _slot = admit_request(&request)?;
    client.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    let ns = &request.namespace;
    let op = match request.op {
        Operation::Supervisor(op) => return stream_output(client, ns, op),
        Operation::Broker(BrokerOp::Vsock { vm, port }) => {
            ensure!(port == SESSION_PORT, "unsupported guest port");
            let v = catalog::load(&catalog::db()?, ns, &vm)?;
            ensure!(
                v.state == State::Running && v.cpu_weight != 0 && !v.mode().firmware(),
                "workload unavailable"
            );
            runtime::verify(&v)?;
            let guest = runtime::connect_guest(&v, port)?;
            return relay(input, guest);
        }
        Operation::Broker(op) => op,
    };
    let mut conn = catalog::db()?;
    let result = match op {
        BrokerOp::Copy { vm, to_namespace } => {
            copy_vm(&mut conn, ns, &vm, to_namespace.as_deref().unwrap_or(ns))
        }
        BrokerOp::Replace {
            vm,
            from,
            if_hash,
            allowed_extensions,
        } => replace_vm(&mut conn, ns, &vm, &from, &if_hash, &allowed_extensions),
        BrokerOp::Cpu { vm, weight } => {
            let value = catalog::set_cpu(&mut conn, ns, &vm, weight)?;
            coordination::wake(&vm);
            Ok(value)
        }
        BrokerOp::Kill { vm } => kill(&mut conn, ns, &vm),
        BrokerOp::Vsock { .. } => unreachable!(),
        BrokerOp::ListNamespaces { prefix } => {
            Ok(json!(catalog::list_namespaces(&conn, prefix.as_deref())?))
        }
        BrokerOp::Get { kind, id, watch } => {
            kind.validate_id(&id)?;
            catalog::observe(&mut conn, client, ns, watch, |t| {
                catalog::snapshot_by_id(t, ns, kind, &id)
            })
        }
        BrokerOp::GetByName {
            extension,
            name,
            watch,
        } => catalog::observe(&mut conn, client, ns, watch, |t| {
            catalog::lookup_metadata(t, "extension=? AND name=?", &[&ns, &extension, &name])
        }),
        BrokerOp::Create {
            kind,
            spec,
            allowed_extensions,
        } => create(&mut conn, ns, kind, spec, &allowed_extensions),
        BrokerOp::Update {
            kind,
            id,
            generation,
            spec,
            allowed_extensions,
        } => update(
            &mut conn,
            ns,
            kind,
            id,
            generation,
            spec,
            allowed_extensions,
        ),
        BrokerOp::Delete {
            kind,
            id,
            allowed_extensions,
        } => delete_resource(&mut conn, ns, kind, id, &allowed_extensions),
        BrokerOp::Metrics {} => supervisor::namespace_metrics(&catalog::list(&conn, ns)?),
    };
    reply(client, result)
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

fn admit_request(request: &Request) -> Result<Option<SlotGuard>> {
    // Keep room for control even if every ordinary slot is held by a long
    // watch, stream or unresponsive supervisor.
    if matches!(
        request.op,
        Operation::Broker(
            BrokerOp::Cpu { .. }
                | BrokerOp::Kill { .. }
                | BrokerOp::Get {
                    kind: Kind::Vm,
                    watch: false,
                    ..
                }
        )
    ) {
        Ok(None)
    } else {
        SlotGuard::take(&ORDINARY, ORDINARY_LIMIT)
            .map(Some)
            .context("broker busy")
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

fn copy_vm(conn: &mut Connection, ns: &str, vm: &str, destination: &str) -> Result<Value> {
    let dir = catalog::load(conn, ns, vm)?.dir();
    let lock = File::open(&dir)?;
    lock.lock_shared()?;
    let guard = volumes::lock()?;
    let src = catalog::load(conn, ns, vm)?;
    ensure!(
        src.dir() == dir
            && matches!(src.state, State::Stopped | State::Running | State::Paused)
            && !volumes::pending(&src)?,
        "source VM busy"
    );
    // Open every committed file before allowing discard. Live disks can still change.
    let files = volumes::pin(&lock, &src)?;
    drop(guard);
    drop(lock);
    catalog::create_vm(
        conn,
        destination,
        catalog::copy_spec(&src),
        Some((&src, files)),
    )
}

fn replace_vm(
    conn: &mut Connection,
    ns: &str,
    vm: &str,
    from: &str,
    if_hash: &str,
    allowed_extensions: &[String],
) -> Result<Value> {
    ensure!(vm != from, "cannot replace a VM from itself");
    let (_target_lock, target) = stopped(conn, ns, vm)?;
    ensure!(volumes::vm_hash(&target)? == if_hash, "VM hash mismatch");
    let dir = catalog::load(conn, ns, from)?.dir();
    let lock = File::open(&dir)?;
    lock.try_lock_shared().context("source VM busy")?;
    fault_point!("lock.replace.source");
    let source = catalog::load(conn, ns, from)?;
    ensure!(
        source.dir() == dir && source.state == State::Stopped && !volumes::pending(&source)?,
        "source VM busy"
    );
    let next = catalog::replace_contents(conn, &target, &source, allowed_extensions)?;
    coordination::peers(&target);
    coordination::peers(&next);
    coordination::wake(vm);
    Ok(next.resource())
}

pub(super) fn create(
    c: &mut Connection,
    ns: &str,
    kind: Kind,
    spec: serde_cbor::Value,
    allowed_extensions: &[String],
) -> Result<Value> {
    use serde_cbor::value::from_value;
    match kind {
        Kind::Namespace => bail!("cannot create namespace"),
        Kind::Metadata => catalog::create_metadata(c, ns, from_value(spec)?, allowed_extensions),
        Kind::Vm => {
            let mut machine: Machine = from_value(spec)?;
            machine.map_ids(internal_id);
            Machine::default().check_extensions(&machine, allowed_extensions)?;
            catalog::create_vm(c, ns, machine, None)
        }
    }
}

pub(super) fn update(
    c: &mut Connection,
    ns: &str,
    kind: Kind,
    id: String,
    generation: u64,
    spec: serde_cbor::Value,
    allowed_extensions: Vec<String>,
) -> Result<Value> {
    use serde_cbor::value::from_value;
    kind.validate_id(&id)?;
    let change = match kind {
        Kind::Namespace => bail!("cannot update namespace"),
        Kind::Metadata => {
            return catalog::update_metadata(
                c,
                ns,
                id,
                generation,
                from_value(spec)?,
                &allowed_extensions,
            );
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
    Ok(coordination::update(c, ns, &id, &change)?.resource())
}

fn delete_resource(
    c: &mut Connection,
    ns: &str,
    kind: Kind,
    id: String,
    allowed_extensions: &[String],
) -> Result<Value> {
    kind.validate_id(&id)?;
    match kind {
        Kind::Namespace => bail!("cannot delete namespace"),
        Kind::Metadata => catalog::delete_metadata_resource(c, ns, &id, allowed_extensions),
        Kind::Vm => {
            let (_lock, v) = stopped(c, ns, &id)?;
            catalog::delete(&v)?;
            coordination::peers(&v);
            coordination::wake(&id);
            Ok(json!({"deleted":true}))
        }
    }
}

fn stopped(c: &Connection, ns: &str, id: &str) -> Result<(File, Vm)> {
    let dir = catalog::load(c, ns, id)?.dir();
    let lock = File::open(&dir)?;
    lock.lock()?;
    let v = catalog::load(c, ns, id)?;
    ensure!(v.dir() == dir && v.state == State::Stopped, "stop first");
    ensure!(!volumes::pending(&v)?, "storage recovery pending");
    Ok((lock, v))
}

fn stream_output(client: &UnixStream, ns: &str, control: VmControl) -> Result<()> {
    let vm = catalog::load(&catalog::db()?, ns, &control.vm)?;
    if matches!(
        control.op,
        SupervisorOp::Export { .. } | SupervisorOp::Serial { .. }
    ) {
        client.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    }
    forward_reply(client, open_command(&vm, control.op)?)
}

// The supervisor owns the framing, including intermediate checkpoint replies.
fn forward_reply(mut client: &UnixStream, source: UnixStream) -> Result<()> {
    use std::io::BufRead;
    let mut source = BufReader::new(source);
    ensure!(
        !source.fill_buf()?.is_empty(),
        "supervisor closed without a reply"
    );
    // Once a write has been attempted, even an error can leave a partial frame.
    let _ = std::io::copy(&mut source, &mut client);
    Ok(())
}

fn open_command(machine: &Vm, command: SupervisorOp) -> Result<UnixStream> {
    let supervisor = supervisor_socket(machine, true)?.context("missing supervisor socket")?;
    send(
        &supervisor,
        &VmRequest {
            namespace: machine.namespace.clone(),
            vm: machine.id.clone(),
            command,
        },
    )?;
    Ok(supervisor)
}

fn supervisor_socket(machine: &Vm, wait: bool) -> Result<Option<UnixStream>> {
    let id = machine.id.as_str();
    ensure!(
        (1..=10).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid VM"
    );
    let path = root().join(format!("{id}.sock"));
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
        if let Some(s) = try_connect(&path)? {
            return Ok(Some(s));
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
        thread::sleep(Duration::from_millis(50));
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
    v.cpu_weight = catalog::cpu_weight(&catalog::db()?, &v.id)?;
    // The guest must finish its boot handshake before we can freeze it.
    if v.cpu_weight != 0 {
        apply_cpu(v)?;
    }
    Ok(())
}

pub fn frozen(v: &Vm) -> Result<bool> {
    Ok(fs::read_to_string(at(&workload(v)?, "cgroup.freeze"))?.trim() == "1")
}

pub fn apply_cpu(v: &Vm) -> Result<()> {
    let leaf = workload(v)?;
    if v.cpu_weight != 0 {
        fs::write(at(&leaf, "../cpu.weight"), v.cpu_weight.to_string())?;
    }
    fs::write(
        at(&leaf, "cgroup.freeze"),
        if v.cpu_weight == 0 { "1" } else { "0" },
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

fn kill(conn: &mut Connection, ns: &str, id: &str) -> Result<Value> {
    conn.busy_timeout(Duration::from_millis(100))?;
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
        ignore_not_found(fs::write(
            slice(&current).join(current.unit()).join("cgroup.kill"),
            "1",
        ))?;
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

// Pin this boot's leaf before touching it. A restarted VM has the same
// systemd name but a new cgroup. Never signal a PID or reopen by unit name.
fn workload(v: &Vm) -> Result<File> {
    let dir = File::open(slice(v).join(v.unit()))?;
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
        if let Err(e) = reconcile_cpu(&mut catalog::db()?, machine) {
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
    let mut conn = catalog::db()?;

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
    if let Ok(entries) = fs::read_dir(root()) {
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

fn accept(listener: &UnixListener, handle: impl FnOnce(UnixStream) + Send + 'static) -> Result<()> {
    if let Some(stream) = accept_stream(listener)?
        && let Err(err) = thread::Builder::new().spawn(move || handle(stream))
    {
        eprintln!("starting broker connection worker: {err}");
    }
    Ok(())
}

fn accept_stream(listener: &UnixListener) -> Result<Option<UnixStream>> {
    match listener.accept() {
        Ok((stream, _)) => Ok(Some(stream)),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::Interrupted
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::WouldBlock
            ) =>
        {
            Ok(None)
        }
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS)
            ) =>
        {
            eprintln!("accepting broker connection: {err}");
            thread::sleep(Duration::from_millis(100));
            Ok(None)
        }
        Err(err) => Err(err).context("accepting broker connection"),
    }
}

static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

static ORDINARY: AtomicUsize = AtomicUsize::new(0);

struct SlotGuard(&'static AtomicUsize);

impl SlotGuard {
    fn take(counter: &'static AtomicUsize, max: usize) -> Option<Self> {
        (counter.fetch_add(1, Relaxed) < max).then_some(Self(counter))
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

// Duplex Unix socket transport. No knowledge of VM state or message framing.
// Keep both readers: either handshake can read the first payload bytes.
// Once connected, EOF and I/O errors must never append a broker frame.
fn relay(input: BufReader<UnixStream>, guest: BufReader<UnixStream>) -> Result<()> {
    use rustix::event::{PollFd, PollFlags};
    use std::io::{BufRead, ErrorKind};

    // Nonblocking writes bypass SO_SNDTIMEO. Keep the client's existing
    // write limit while output is queued, even if input keeps arriving.
    let write_limit = input.get_ref().write_timeout()?;
    let mut blocked = None;
    let mut streams = [input, guest];
    for s in &streams {
        s.get_ref().set_nonblocking(true)?;
    }
    let mut eof = [false; 2];
    while eof != [true, true] {
        // Each reader is also its direction's bounded write queue. After a
        // half-close, keep watching for a full disconnect on the idle end.
        let mut fds = [0, 1].map(|i| {
            if eof[i] {
                PollFd::new(streams[i].get_ref(), PollFlags::empty())
            } else if streams[i].buffer().is_empty() {
                readable(streams[i].get_ref())
            } else {
                PollFd::new(streams[1 - i].get_ref(), PollFlags::OUT)
            }
        });
        let timeout =
            blocked.map(|deadline: Instant| deadline.saturating_duration_since(Instant::now()));
        if timeout == Some(Duration::ZERO) || !matches!(poll(&mut fds, timeout), Ok(1..)) {
            break;
        }
        let events = fds.map(|fd| fd.revents());
        for i in 0..2 {
            if events[i].is_empty() {
                continue;
            }
            if eof[i] {
                return Ok(());
            }
            let [a, b] = &mut streams;
            let (src, mut dst) = if i == 0 {
                (a, b.get_ref())
            } else {
                (b, a.get_ref())
            };
            match src.fill_buf().and_then(|bytes| dst.write(bytes)) {
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => (),
                // The destination may have closed after sending its final
                // bytes. Drain those in the other direction before returning.
                Ok(0) | Err(_) => {
                    eof[i] = true;
                    let _ = dst.shutdown(std::net::Shutdown::Write);
                }
                Ok(n) => {
                    src.consume(n);
                    if i == 1 {
                        blocked = None;
                    }
                }
            }
            if i == 1
                && !src.buffer().is_empty()
                && let Some(limit) = write_limit
            {
                blocked.get_or_insert_with(|| Instant::now() + limit);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn supervisor_replies_stream_before_completion() -> Result<()> {
        let (client, output) = UnixStream::pair()?;
        let (supervisor, source) = UnixStream::pair()?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut client = BufReader::new(client);
        let worker = thread::spawn(move || forward_reply(&output, source));
        for frame in [
            json!({"type":"captured"}),
            json!({"type":"done","vm":{"id":"v"}}),
        ] {
            send(&supervisor, &frame)?;
            assert_eq!(recv::<Value>(&mut client)?, frame);
        }
        drop(supervisor);
        worker.join().unwrap()?;
        let (supervisor, source) = UnixStream::pair()?;
        drop(supervisor);
        assert!(forward_reply(client.get_ref(), source).is_err());
        Ok(())
    }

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
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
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
            let err = update(
                &mut c,
                "test",
                kind,
                id,
                generation,
                spec,
                allowed_extensions,
            )
            .unwrap_err();
            assert!(err.is::<serde_cbor::Error>(), "{fields}: {err}");
        }
        let err = update(
            &mut c,
            "test",
            Kind::Namespace,
            String::new(),
            1,
            serde_cbor::Value::Null,
            vec![],
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "cannot update namespace");
    }

    #[test]
    fn raw_relay_preserves_handshake_read_ahead_and_half_closes() -> Result<()> {
        use std::{io::BufRead, net::Shutdown};
        let (mut client, input) = UnixStream::pair()?;
        let (mut peer, guest) = UnixStream::pair()?;
        let mut input = BufReader::new(input);
        let mut guest = BufReader::new(guest);
        let mut request = serde_cbor::to_vec(&json!({
            "version":1, "namespace":"test", "op":"vsock", "vm":"v", "port":1025
        }))?;
        request.extend_from_slice(b"\x00\xffinput");
        client.write_all(&request)?;
        client.shutdown(Shutdown::Write)?;
        let request: Request = recv(&mut input)?;
        assert!(matches!(
            request.op,
            Operation::Broker(BrokerOp::Vsock { port: 1025, .. })
        ));
        peer.write_all(b"OK 42\noutput\xff")?;
        guest.read_line(&mut String::new())?;
        assert!(!input.buffer().is_empty() && !guest.buffer().is_empty());
        let worker = thread::spawn(move || relay(input, guest));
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

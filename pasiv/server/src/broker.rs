use super::*;
mod relay;

pub(super) fn serve(pool: network::Pool) -> Result<()> {
    fs::create_dir_all(root())?;
    fs::set_permissions(root(), fs::Permissions::from_mode(0o700))?;
    let lock = File::create(root().join("lock"))?;
    lock.try_lock()?;
    fault_point!("lock.daemon");
    POOL.set(pool).unwrap();
    catalog::init()?;
    network::reload_firewall()?;
    let vms = all_vms(&db()?)?;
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
    let socket = env::var_os("PASIV_TEST_SOCKET")
        .map(PathBuf::from)
        .unwrap_or(socket);
    let public = bind(&socket)?;
    let mut listeners = [poll::readable(&private), poll::readable(&public)];
    loop {
        poll::poll(&mut listeners, None)?;
        if !listeners[0].revents().is_empty() {
            accept(&private, coordination::serve);
        }
        // Public callers can wait on supervisors. Keep their admission independent.
        if !listeners[1].revents().is_empty() {
            let Some(slot) = SlotGuard::take(&CONNECTIONS, 144) else {
                let _ = public.accept();
                continue;
            };
            accept(&public, move |s| {
                let _slot = slot;
                if let Err(e) = dispatch(&s) {
                    let _ = reply(&s, Err(e));
                }
                let _ = s.shutdown(std::net::Shutdown::Both);
            });
        }
    }
}

fn accept(listener: &UnixListener, handle: impl FnOnce(UnixStream) + Send + 'static) {
    let Ok((s, _)) = listener.accept() else {
        thread::sleep(Duration::from_millis(10));
        return;
    };
    let _ = thread::Builder::new().spawn(move || handle(s));
}

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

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

fn reconnect(machine: &Vm) -> Result<()> {
    if machine.live.applied_generation != machine.generation
        || machine.state != "stopped"
        || machine.dir().join("changes").try_exists()?
    {
        if let Err(e) = control::reconcile(&mut db()?, machine) {
            eprintln!("reconciling CPU for {}: {e:#}", machine.id);
        }
        // Recovery can itself wait on a frozen guest. Launch this supervisor
        // without serializing all other VMs behind its readiness handshake.
        supervisor_socket(machine, false)?;
    }
    Ok(())
}

fn dispatch(client: &UnixStream) -> Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    client.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut input = BufReader::new(client.try_clone()?);
    let mut request: Request = recv(&mut input)?;
    match &mut request.op {
        Operation::Supervisor(VmControl { vm, .. })
        | Operation::Broker(
            BrokerOp::Get {
                kind: Kind::Vm,
                id: vm,
                ..
            }
            | BrokerOp::Update {
                kind: Kind::Vm,
                id: vm,
                ..
            }
            | BrokerOp::Delete {
                kind: Kind::Vm,
                id: vm,
                ..
            }
            | BrokerOp::Copy { vm, .. }
            | BrokerOp::Cpu { vm, .. }
            | BrokerOp::Kill { vm }
            | BrokerOp::Vsock { vm, .. },
        ) => *vm = internal_id(vm),
        Operation::Broker(BrokerOp::Replace { vm, from, .. }) => {
            *vm = internal_id(vm);
            *from = internal_id(from);
        }
        _ => {}
    }
    validate_request(&request)?;
    // Keep room for control even if every ordinary slot is held by a long
    // watch, stream or unresponsive supervisor.
    let _ordinary = if matches!(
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
        None
    } else {
        Some(SlotGuard::take(&ORDINARY, 128).context("broker busy")?)
    };
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    let ns = &request.namespace;
    let result = match request.op {
        Operation::Supervisor(op) => return stream_output(client, ns, op),
        Operation::Broker(BrokerOp::Vsock { vm, port }) => {
            ensure!(port == SESSION_PORT, "unsupported guest port");
            let v = load(&db()?, ns, &vm)?;
            ensure!(
                v.state == "running"
                    && v.cpu_weight != 0
                    && v.live.observed.running
                    && !v.mode().firmware(),
                "workload unavailable"
            );
            runtime::verify(&v)?;
            let guest = runtime::connect_guest(&v, port)?;
            return relay::relay(input, guest);
        }
        Operation::Broker(op) => handle_request(client, ns, op),
    };
    reply(client, result)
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

fn handle_request(client: &UnixStream, ns: &str, op: BrokerOp) -> Result<Value> {
    let mut catalog = db()?;
    match op {
        BrokerOp::Copy { vm, to_namespace } => {
            let dir = load(&catalog, ns, &vm)?.dir();
            let lock = File::open(&dir)?;
            lock.lock_shared()?;
            let guard = volumes::lock()?;
            let src = load(&catalog, ns, &vm)?;
            ensure!(
                src.dir() == dir
                    && matches!(src.state.as_str(), "stopped" | "running" | "paused")
                    && src.live.owned == src.machine.volumes
                    && !dir.join("changes").try_exists()?,
                "source VM busy"
            );
            // Open every committed file before allowing discard. Live disks can still change.
            let files = export::pin(&lock, &src)?;
            drop(guard);
            drop(lock);
            create_vm(
                &mut catalog,
                to_namespace.as_deref().unwrap_or(ns),
                NewVm::Copy(&src, files),
            )
        }
        BrokerOp::Replace {
            vm,
            from,
            if_hash,
            allowed_extensions,
        } => {
            ensure!(vm != from, "cannot replace a VM from itself");
            let (_target_lock, target) = stopped(&catalog, ns, &vm)?;
            ensure!(
                target.live.owned == target.machine.volumes,
                "storage changes pending"
            );
            ensure!(export::vm_hash(&target)? == if_hash, "VM hash mismatch");
            let dir = load(&catalog, ns, &from)?.dir();
            let lock = File::open(&dir)?;
            lock.try_lock_shared().context("source VM busy")?;
            fault_point!("lock.replace.source");
            let source = load(&catalog, ns, &from)?;
            ensure!(
                source.dir() == dir
                    && source.state == "stopped"
                    && source.machine.volumes == source.live.owned
                    && !dir.join("changes").try_exists()?,
                "source VM busy"
            );
            let next = replace_contents(&mut catalog, &target, &source, &allowed_extensions)?;
            coordination::peers(&target);
            coordination::peers(&next);
            coordination::wake(&vm);
            Ok(next.resource())
        }
        BrokerOp::Cpu { vm, weight } => {
            let value = set_cpu(&mut catalog, ns, &vm, weight)?;
            coordination::wake(&vm);
            Ok(value)
        }
        BrokerOp::Kill { vm } => control::kill(&mut catalog, ns, &vm),
        BrokerOp::Vsock { .. } => unreachable!("raw stream handled in dispatch"),
        BrokerOp::ListNamespaces { prefix } => {
            Ok(json!(list_namespaces(&catalog, prefix.as_deref())?))
        }
        BrokerOp::Get { kind, id, watch } => {
            kind.validate_id(&id)?;
            observe(&mut catalog, client, ns, Lookup::Id(kind, id), watch)
        }
        BrokerOp::GetByName {
            extension,
            name,
            watch,
        } => observe(
            &mut catalog,
            client,
            ns,
            Lookup::Named { extension, name },
            watch,
        ),
        BrokerOp::Create {
            kind,
            spec,
            allowed_extensions,
        } => create(&mut catalog, ns, kind, spec, &allowed_extensions),
        BrokerOp::Update {
            kind,
            id,
            generation,
            spec,
            allowed_extensions,
        } => update(
            &mut catalog,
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
        } => delete_resource(&mut catalog, ns, kind, id, &allowed_extensions),
        BrokerOp::Metrics {} => metrics::namespace(&list(&catalog, ns)?),
    }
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
        Kind::Metadata => mutate_metadata(
            c,
            ns,
            MetadataOp::Create(from_value(spec)?),
            allowed_extensions,
        ),
        Kind::Vm => {
            let mut machine: Machine = from_value(spec)?;
            machine.map_ids(internal_id);
            Machine::default().check_extensions(&machine, allowed_extensions)?;
            create_vm(c, ns, NewVm::Blank(machine))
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
            return mutate_metadata(
                c,
                ns,
                MetadataOp::Update {
                    id,
                    generation,
                    spec: from_value(spec)?,
                },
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

fn stopped(c: &Connection, ns: &str, id: &str) -> Result<(File, Vm)> {
    let dir = load(c, ns, id)?.dir();
    let lock = File::open(&dir)?;
    lock.lock()?;
    let v = load(c, ns, id)?;
    ensure!(v.dir() == dir && v.state == "stopped", "stop first");
    ensure!(
        !dir.join("changes").try_exists()?,
        "storage recovery pending"
    );
    Ok((lock, v))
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
        Kind::Metadata => mutate_metadata(
            c,
            ns,
            MetadataOp::Delete { metadata: id },
            allowed_extensions,
        ),
        Kind::Vm => {
            let (_lock, v) = stopped(c, ns, &id)?;
            delete(&v)?;
            coordination::peers(&v);
            coordination::wake(&id);
            Ok(json!({"deleted":true}))
        }
    }
}

fn stream_output(client: &UnixStream, ns: &str, control: VmControl) -> Result<()> {
    let vm = load(&db()?, ns, &control.vm)?;
    if matches!(
        control.op,
        SupervisorOp::Export { .. } | SupervisorOp::Serial { .. }
    ) {
        client.set_write_timeout(Some(Duration::from_secs(30)))?;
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
    if env::var_os("PASIV_TEST_ROOT").is_some() {
        command.arg("--setenv=PASIV_TEST_ROOT");
        for key in ["PASIV_TEST_TABLE", "PASIV_TEST_MEMORY_MIB"] {
            if env::var_os(key).is_some() {
                command.arg(format!("--setenv={key}"));
            }
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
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
}

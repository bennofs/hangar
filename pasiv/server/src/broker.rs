use super::*;

pub(super) fn serve(pool: network::Pool) -> Result<()> {
    fs::create_dir_all(root())?;
    fs::set_permissions(root(), fs::Permissions::from_mode(0o700))?;
    let lock = File::create(root().join("lock"))?;
    lock.try_lock()?;
    fault_point!("lock.daemon");
    POOL.set(pool).unwrap();
    let interrupted = catalog::init()?;
    network::reload_firewall()?;
    let vms = all_vms(&db()?)?;
    // Remove stale sockets before accepting creates. Reconnecting to an old
    // supervisor, on the other hand, must never delay opening the API.
    clean_sockets(&vms);
    thread::Builder::new().spawn(move || {
        for machine in vms {
            if let Err(e) = reconnect(&machine, &interrupted) {
                eprintln!("recovering {}: {e:#}", machine.id);
            }
        }
    })?;

    let socket = PathBuf::from("/run/pasiv.sock");
    #[cfg(feature = "fault-injection")]
    let socket = env::var_os("PASIV_TEST_SOCKET")
        .map(PathBuf::from)
        .unwrap_or(socket);
    for stream in bind(&socket)?.incoming() {
        let Ok(s) = stream else {
            thread::sleep(Duration::from_millis(10));
            continue;
        };
        let Some(slot) = SlotGuard::take(&CONNECTIONS, 144) else {
            continue;
        };
        let _ = thread::Builder::new().spawn(move || {
            let _slot = slot;
            if let Err(e) = dispatch(&s) {
                let _ = reply(&s, Err(e));
            }
            let _ = s.shutdown(std::net::Shutdown::Both);
        });
    }
    Ok(())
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

fn reconnect(machine: &Vm, interrupted: &BTreeSet<String>) -> Result<()> {
    if machine.state != "stopped"
        || interrupted.contains(&machine.id)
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
    let request: Request = recv(&mut input)?;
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
        Operation::Supervisor(op @ (SupervisorOp::Export { .. } | SupervisorOp::Serial { .. })) => {
            return stream_output(client, ns, op);
        }
        Operation::Supervisor(op @ SupervisorOp::Checkpoint { .. }) => {
            let vm = load(&db()?, ns, op.target())?;
            let mut input = BufReader::new(open_command(&vm, VmCommand::Control(op))?);
            let first: Value = recv(&mut input)?;
            if first["type"] == "captured" {
                send(client, &first)?;
                recv_limited(&mut input, 64 << 20)
            } else {
                Ok(first)
            }
        }
        Operation::Supervisor(op) => {
            let vm = load(&db()?, ns, op.target())?;
            submit(&vm, VmCommand::Control(op))
        }
        Operation::Broker(BrokerOp::Vsock { vm, port }) => {
            ensure!(port == 1025, "unsupported guest port");
            let v = load(&db()?, ns, &vm)?;
            ensure!(
                v.state == "running" && v.cpu_weight != 0 && v.live.running && v.linux_init(),
                "workload unavailable"
            );
            runtime::verify(&v)?;
            let guest = runtime::connect_guest(&v, port)?;
            return relay(input, guest);
        }
        Operation::Broker(op) => handle_request(client, input, ns, op),
    };
    reply(client, result)
}

// Keep both readers: either handshake can read the first payload bytes.
// Once connected, EOF and I/O errors must never append a broker frame.
fn relay(mut input: BufReader<UnixStream>, mut guest: BufReader<UnixStream>) -> Result<()> {
    use std::{io::copy, net::Shutdown};
    input.get_ref().set_read_timeout(None)?;
    let mut upstream = guest.get_ref().try_clone()?;
    let mut downstream = input.get_ref().try_clone()?;
    thread::scope(|scope| {
        scope.spawn(move || {
            let _ = copy(&mut input, &mut upstream);
            let _ = upstream.shutdown(Shutdown::Write);
        });
        let _ = copy(&mut guest, &mut downstream);
        let _ = downstream.shutdown(Shutdown::Write);
    });
    Ok(())
}

fn validate_request(r: &Request) -> Result<()> {
    ensure!(r.version == 1, "unsupported version");
    if !matches!(r.op, Operation::Broker(BrokerOp::ListNamespaces { .. })) {
        validate_namespace(&r.namespace)?;
    }
    if let Operation::Supervisor(SupervisorOp::Copy {
        to_namespace: Some(ns),
        ..
    }) = &r.op
    {
        validate_namespace(ns)?;
    }
    Ok(())
}

fn handle_request(
    client: &UnixStream,
    input: BufReader<UnixStream>,
    ns: &str,
    op: BrokerOp,
) -> Result<Value> {
    let mut catalog = db()?;
    match op {
        BrokerOp::Cpu { vm, weight } => set_cpu(&mut catalog, ns, &vm, weight),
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
        BrokerOp::Exec {
            vm,
            args,
            tty,
            main,
        } => {
            ensure!(!args.is_empty(), "exec requires a command");
            let job = Job { args, tty };
            let message = if main {
                Guest::Main(job)
            } else {
                Guest::Run(job)
            };
            let guest = open_guest(&catalog, ns, &vm, message)?;
            guest_session(client, input, guest)
        }
        BrokerOp::Attach { vm } => {
            let guest = open_guest(&catalog, ns, &vm, Guest::Attach)?;
            guest_session(client, input, guest)
        }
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
            let machine = from_value(spec)?;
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
    let (machine, change) = match kind {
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
        Kind::Vm => {
            let change = SpecUpdate {
                spec: from_value(spec)?,
                generation,
                allowed_extensions,
            };
            (load(c, ns, &id)?, change)
        }
    };
    machine.apply_update(&change)?;
    submit(&machine, VmCommand::Update(change))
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
        Kind::Vm => submit(&load(c, ns, &id)?, VmCommand::Remove),
    }
}

fn open_guest(c: &Connection, ns: &str, vm: &str, msg: Guest) -> Result<UnixStream> {
    let machine = load(c, ns, vm)?;
    let v = &machine;
    ensure!(
        v.state == "running"
            && v.cpu_weight != 0
            && v.live.running
            && !v.mode().firmware()
            && !v.linux_init(),
        "agent unavailable"
    );
    if matches!(msg, Guest::Main(_)) {
        ensure!(
            v.mode() != BootMode::Systemd,
            "main exec requires a VM with Pasiv init"
        );
    }
    runtime::verify(v)?;
    runtime::stream(v, &msg)
}

fn guest_session(
    client: &UnixStream,
    mut input: BufReader<UnixStream>,
    guest: UnixStream,
) -> Result<Value> {
    client.set_read_timeout(None)?;
    let writer = guest.try_clone()?;
    thread::Builder::new().spawn(move || {
        while let Ok(
            f @ (Frame::Data(_) | Frame::Size(..) | Frame::Interrupt | Frame::Detach | Frame::Eof),
        ) = recv(&mut input)
        {
            if send(&writer, &f).is_err() {
                break;
            }
        }
        let _ = writer.shutdown(std::net::Shutdown::Write);
    })?;
    let mut reader = BufReader::new(guest);
    loop {
        let f: Frame = recv(&mut reader)?;
        if matches!(f, Frame::Exit(_) | Frame::ShellExit(_) | Frame::Detached) {
            return Ok(serde_json::to_value(f)?);
        }
        send(client, &f)?;
    }
}

fn stream_output(mut client: &UnixStream, ns: &str, op: SupervisorOp) -> Result<()> {
    let vm = load(&db()?, ns, op.target())?;
    let mut source = open_command(&vm, VmCommand::Control(op))?;
    client.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut buf = [0u8; 64 * 1024];
    let n = source.read(&mut buf)?;
    if n > 0 {
        client.write_all(&buf[..n])?;
        // Once output starts, an error reply would corrupt the stream.
        let _ = std::io::copy(&mut source, &mut client);
    }
    Ok(())
}

fn submit(machine: &Vm, command: VmCommand) -> Result<Value> {
    recv_limited(
        &mut BufReader::new(open_command(machine, command)?),
        64 << 20,
    )
}

fn open_command(machine: &Vm, command: VmCommand) -> Result<UnixStream> {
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
fn try_connect(path: &Path) -> Result<Option<UnixStream>> {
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
        id.len() == 24 && id.bytes().all(|c| c.is_ascii_hexdigit()),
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

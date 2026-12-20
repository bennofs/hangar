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
    reconnect_supervisors(&interrupted)?;

    let socket = PathBuf::from("/run/pasiv.sock");
    #[cfg(feature = "fault-injection")]
    let socket = env::var_os("PASIV_TEST_SOCKET")
        .map(PathBuf::from)
        .unwrap_or(socket);
    for stream in bind(&socket)?.incoming() {
        let s = stream?;
        thread::spawn(move || {
            if let Err(e) = dispatch(&s) {
                let _ = reply(&s, Err(e));
            }
            let _ = s.shutdown(std::net::Shutdown::Both);
        });
    }
    Ok(())
}

fn reconnect_supervisors(interrupted: &BTreeSet<String>) -> Result<()> {
    let pods = all_pods(&db()?)?;
    let live_ids: BTreeSet<&str> = pods.iter().map(|p| p.id.as_str()).collect();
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
    for p in &pods {
        if p.state != "stopped" || interrupted.contains(&p.id) {
            connect_supervisor(p)?;
        }
    }
    Ok(())
}

fn dispatch(client: &UnixStream) -> Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut input = BufReader::new(client.try_clone()?);
    let request: Request = recv(&mut input)?;
    validate_request(&request)?;
    let ns = &request.namespace;
    let result = match request.op {
        Operation::Supervisor(op @ (SupervisorOp::Export { .. } | SupervisorOp::Serial { .. })) => {
            return stream_output(client, ns, op);
        }
        Operation::Supervisor(op) => {
            let pod = target_pod(&db()?, ns, op.target())?;
            submit(&pod, PodCommand::Control(op))
        }
        Operation::Broker(op) => handle_request(client, input, ns, op),
    };
    reply(client, result)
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
        Kind::Pod => bail!("create a VM without a pod"),
        Kind::Metadata => mutate_metadata(
            c,
            ns,
            MetadataOp::Create(from_value(spec)?),
            allowed_extensions,
        ),
        Kind::Vm => {
            let machine = from_value(spec)?;
            Machine::default().check_extensions(&machine, allowed_extensions)?;
            create_pod(c, ns, NewPod::Blank(machine))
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
    let (p, change) = match kind {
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
            let VmSpec { pod, machine: spec } = from_value(spec)?;
            let vm = id;
            let p = target_pod(c, ns, Resource::Vm(&vm))?;
            if let Some(id) = pod.filter(|id| *id != p.id) {
                return submit(
                    &load(c, ns, &id)?,
                    PodCommand::Move {
                        source: p.id,
                        vm,
                        generation,
                        spec,
                        allowed_extensions,
                    },
                );
            }
            (
                p,
                SpecUpdate::Vm {
                    vm,
                    generation,
                    spec,
                    allowed_extensions,
                },
            )
        }
        Kind::Pod => {
            let spec = from_value(spec)?;
            (load(c, ns, &id)?, SpecUpdate::Pod { generation, spec })
        }
    };
    p.apply_update(&change)?;
    submit(&p, PodCommand::Update(change))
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
        Kind::Pod => submit(&load(c, ns, &id)?, PodCommand::Remove),
        Kind::Vm => submit(
            &target_pod(c, ns, Resource::Vm(&id))?,
            PodCommand::DeleteVm(id),
        ),
    }
}

fn open_guest(c: &Connection, ns: &str, vm: &str, msg: Guest) -> Result<UnixStream> {
    let p = target_pod(c, ns, Resource::Vm(vm))?;
    let v = p.vm(vm)?;
    ensure!(
        p.state == "running" && v.live.running && !v.mode().firmware(),
        "agent unavailable"
    );
    if matches!(msg, Guest::Main(_)) {
        ensure!(
            v.index == 0 && v.mode() != BootMode::Systemd,
            "main exec requires the primary VM with Pasiv init"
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
    guest.set_read_timeout(None)?;
    guest.set_write_timeout(None)?;
    client.set_read_timeout(None)?;
    let writer = guest.try_clone()?;
    thread::spawn(move || {
        while let Ok(
            f @ (Frame::Data(_) | Frame::Size(..) | Frame::Interrupt | Frame::Detach | Frame::Eof),
        ) = recv(&mut input)
        {
            if send(&writer, &f).is_err() {
                break;
            }
        }
        let _ = writer.shutdown(std::net::Shutdown::Write);
    });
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
    let pod = target_pod(&db()?, ns, op.target())?;
    let mut source = open_command(&pod, PodCommand::Control(op))?;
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

fn submit(p: &Pod, command: PodCommand) -> Result<Value> {
    recv_limited(&mut BufReader::new(open_command(p, command)?), 64 << 20)
}

fn open_command(p: &Pod, command: PodCommand) -> Result<UnixStream> {
    let supervisor = connect_supervisor(p)?;
    send(
        &supervisor,
        &PodRequest {
            namespace: p.namespace.clone(),
            pod: p.id.clone(),
            command,
        },
    )?;
    Ok(supervisor)
}

fn connect_supervisor(p: &Pod) -> Result<UnixStream> {
    let id = p.id.as_str();
    ensure!(
        id.len() == 24 && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid pod"
    );
    let path = root().join(format!("{id}.sock"));
    if let Ok(s) = UnixStream::connect(&path) {
        return Ok(s);
    }
    let mut command = exec_unit(&format!("pasiv-pod-{id}"));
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
        .arg("--property=Restart=on-failure")
        .arg(env::var("PASIV_BIN")?)
        .args(["supervise", id])
        .args(startup_pool()?.args());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(s) = UnixStream::connect(&path) {
            return Ok(s);
        }
        match run(&mut command) {
            Ok(_) => {
                for _ in 0..200 {
                    if let Ok(s) = UnixStream::connect(&path) {
                        return Ok(s);
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                bail!("supervisor unavailable");
            }
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(e);
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            json!({"kind":"pod","id":"p","spec":{}}),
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

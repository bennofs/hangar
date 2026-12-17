//! Each connection carries exactly one authorized operation. Guest streams are
//! passed through only after the broker has sent the initial guest request.
use super::*;
use crate::catalog::*;
use socket2::Socket;
use std::collections::BTreeSet;
use std::os::unix::{fs::PermissionsExt, net::UnixListener};
use std::sync::{Arc, Condvar};

enum Source {
    Blank(u64),
    Image(String),
    Capture(Stage),
}

enum Change<'a> {
    Scope(&'a str, Mode, Option<&'a str>),
    Vm(&'a Vm, Mode, Option<&'a str>),
    Settings(&'a Vm, &'a str),
}

const MAX_MIB: u64 = 1 << 20;
const SLOT_MIB: u64 = 128;

fn default_max(memory: u64) -> Result<u64> {
    let total = fs::read_to_string("/proc/meminfo")?
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|value| value.split_whitespace().next())
        .context("missing host MemTotal")?
        .parse::<u64>()?
        / 1024;
    let growth = total.min(MAX_MIB).saturating_sub(memory);
    Ok(memory + growth / SLOT_MIB * SLOT_MIB)
}

fn boot_defaults() -> Result<Machine> {
    Ok(Machine {
        cpus: 1,
        memory: 512,
        target: 512,
        max: default_max(512)?,
        ..Machine::default()
    })
}

fn configure_run(v: &mut Vm, op: &Op) -> Result<Start> {
    let Op::Run {
        linux,
        backend,
        uefi,
        windows,
        initrd,
        cpus,
        memory,
        max_memory,
        balloon,
        relai,
        online,
        relai_config,
        relai_settings,
        systemd,
        detach,
        tty,
        command,
        ..
    } = op
    else {
        unreachable!()
    };
    ensure!(
        !*online || !(*relai || relai_config.is_some()),
        "conflicting network modes"
    );
    let net = &mut v.machine.network;
    if let Some(policy) = relai_config {
        network::validate(policy)?;
        net.relai_config.clone_from(policy);
    }
    if *online || *relai || relai_config.is_some() {
        net.online = *online;
    }
    let mode = BootMode::requested(*linux, *systemd, *initrd, *uefi, *windows)?;
    if let Some(text) = relai_settings {
        network::settings(text)?;
        net.relai_settings.clone_from(text);
    }

    if v.resume {
        ensure!(
            mode.is_none()
                && backend.is_none()
                && cpus.is_none()
                && memory.is_none()
                && max_memory.is_none()
                && balloon.is_none()
                && tty.is_none()
                && command.is_empty(),
            "use --fresh to change settings when resuming execution"
        );
        return Ok(Start::Restore(v.dir().join("state")));
    }
    let m = &mut v.machine;
    let boot = &mut m.boot;
    let previous = boot.mode;
    if let Some(mode) = mode
        && (mode != previous || matches!(mode, BootMode::Linux | BootMode::Initrd))
    {
        *boot = Boot {
            mode,
            ..Boot::default()
        };
    }
    let switching = boot.mode.machine_defaults() != previous.machine_defaults();
    if switching {
        if boot.mode.firmware() {
            m.backend = Backend::CloudHypervisor;
            m.balloon = None;
        }
        if boot.mode == BootMode::Windows {
            m.cpus = 2;
            m.memory = 4096;
        }
        if boot.mode == BootMode::Initrd {
            m.memory = 2048;
        }
    }
    if let Some(b) = backend {
        m.backend = *b;
    }
    if let Some(c) = cpus {
        m.cpus = *c;
    }
    if let Some(size) = memory {
        m.memory = *size;
    }
    if memory.is_some() || switching {
        m.target = m.memory;
        m.max = if boot.mode.firmware() {
            m.memory
        } else {
            default_max(m.memory)?
        };
        if m.balloon.is_some() {
            m.balloon = Some(0);
        }
    }
    if let Some(size) = max_memory {
        m.max = *size;
        m.target = m.target.min(m.max);
    }
    if let Some(enabled) = balloon {
        m.balloon = enabled.then_some(0);
    }
    // systemd boots detached and has no main terminal. An explicit TTY
    // request on a later run selects the disk's normal workload again.
    if boot.mode == BootMode::Systemd
        && mode.is_none()
        && (*tty == Some(true) || !command.is_empty())
    {
        *boot = Boot::default();
    }
    boot.tty = boot.mode != BootMode::Systemd && tty.unwrap_or(boot.tty);
    if !command.is_empty() {
        ensure!(
            boot.mode != BootMode::Systemd,
            "systemd does not accept a workload"
        );
        boot.args = command.clone();
    } else if boot.mode == BootMode::Initrd && (!*detach || boot.tty) && boot.args.is_empty() {
        boot.args = vec!["/bin/sh".into()];
    }
    ensure!(
        m.balloon.is_none_or(|amount| amount < m.target),
        "target must exceed balloon inflation"
    );
    ensure!(
        boot.mode != BootMode::Windows || cfg!(target_arch = "x86_64"),
        "--windows requires an x86-64 host"
    );
    ensure!(
        (128..=MAX_MIB).contains(&m.memory)
            && (m.memory..=MAX_MIB).contains(&m.max)
            && (1..=128).contains(&m.cpus),
        "invalid machine size"
    );
    ensure!(
        (m.max - m.memory).is_multiple_of(SLOT_MIB),
        "max-memory minus memory must be a multiple of {SLOT_MIB} MiB"
    );
    if boot.mode.firmware() {
        ensure!(
            v.fs.is_none() && m.backend == Backend::CloudHypervisor,
            "UEFI requires a raw image and Cloud Hypervisor"
        );
        ensure!(
            !boot.tty && boot.args.is_empty(),
            "UEFI does not support --systemd, a terminal or a workload"
        );
        ensure!(
            m.balloon.is_none() && m.max == m.memory,
            "UEFI requires fixed memory"
        );
    }
    Ok(Start::Cold {
        detach: *detach || boot.mode == BootMode::Systemd || boot.mode.firmware(),
    })
}

struct Export {
    header: ExportHeader,
    disk: File,
    state: Vec<File>,
}
impl Export {
    // Open every file before releasing the catalog lock so deletion cannot split an export.
    fn open(v: &Vm) -> Result<Self> {
        let disk = File::open(v.dir().join("disk"))?;
        let mut files = vec![];
        let snapshot = if v.resume {
            let mut state = vec![];
            for entry in fs::read_dir(v.dir().join("state"))? {
                let entry = entry?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("invalid state name"))?;
                let file = File::open(entry.path())?;
                state.push((name, file.metadata()?.len()));
                files.push(file);
            }
            ensure!(!state.is_empty(), "missing snapshot state");
            let mut settings = json!(v);
            settings["fs"] = json!(v.fs);
            settings["frozen"] = json!(true);
            Some(SnapshotHeader { settings, state })
        } else {
            None
        };
        Ok(Self {
            header: ExportHeader {
                bytes: disk.metadata()?.len(),
                snapshot,
            },
            disk,
            state: files,
        })
    }

    fn send(self, socket: &UnixStream) -> Result<()> {
        send(socket, &self.header)?;
        for file in std::iter::once(self.disk).chain(self.state) {
            export_sparse(socket, file)?;
        }
        Ok(())
    }
}

// Stream allocated extents only. A mostly empty disk can span terabytes.
fn export_sparse(mut socket: &UnixStream, mut file: File) -> Result<()> {
    use std::io::{Seek, SeekFrom};
    let size = file.metadata()?.len();
    let mut offset = 0;
    while offset < size {
        use rustix::fs::{SeekFrom as Extent, seek};
        let start = match seek(&file, Extent::Data(offset)) {
            Ok(start) => start,
            Err(rustix::io::Errno::NXIO) => break,
            Err(e) => return Err(e.into()),
        };
        let end = seek(&file, Extent::Hole(start))?;
        ensure!(end > start, "invalid disk extent");
        offset = end.min(size);
        let len = offset - start;
        send(socket, &(start, len))?;
        file.seek(SeekFrom::Start(start))?;
        ensure!(
            std::io::copy(&mut (&mut file).take(len), &mut socket)? == len,
            "short disk"
        );
    }
    send(socket, &(size, 0))
}
struct Server {
    ca_cert: hyper::body::Bytes,
    // A TAP can exist before its VM is published or disappear during reboot.
    // Serialize attachment and removal with policy updates, before locking db.
    networks: Mutex<BTreeMap<String, network::Link>>,
    db: Mutex<Store>,
    busy: Mutex<BTreeSet<String>>,
    changed: Condvar,
}
struct Lease<'a>(&'a Server, Vec<String>);
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut b = self.0.busy.lock().unwrap();
        for k in &self.1 {
            b.remove(k);
        }
        self.0.changed.notify_all();
    }
}
impl Server {
    fn lock(&self, ids: Vec<String>) -> Lease<'_> {
        let mut b = self.busy.lock().unwrap();
        while ids.iter().any(|k| b.contains(k)) {
            b = self.changed.wait(b).unwrap();
        }
        b.extend(ids.iter().cloned());
        Lease(self, ids)
    }
    // A unit name or UID can be reused. Keep the lease through the action
    // and match the original pidfd watch, even after a concurrent reboot.
    fn with_boot(
        &self,
        id: &str,
        watch: &Arc<runtime::Watch>,
        action: impl FnOnce(&mut Vm) -> Result<()>,
    ) -> Result<()> {
        let _guard = self.lock(vec![id.to_owned()]);
        if let Some(mut v) = self.read(|c| Ok(c.instances.get(id).cloned()))?
            && v.live.running
            && v.live.watch.as_ref().is_some_and(|w| Arc::ptr_eq(w, watch))
        {
            action(&mut v)?;
        }
        Ok(())
    }
    fn transaction<T>(&self, f: impl FnOnce(&mut Catalog) -> Result<T>) -> Result<T> {
        let (value, published) = self.publish(f)?;
        published.finish()?;
        Ok(value)
    }
    fn publish<T>(&self, f: impl FnOnce(&mut Catalog) -> Result<T>) -> Result<(T, Publication)> {
        let mut db = self.db.lock().unwrap();
        let mut next = db.current.clone();
        let value = f(&mut next)?;
        if next.instances.len() > db.current.instances.len() {
            File::open(root())?.sync_all()?;
        }
        let published = db.commit(next).context("committing catalog transaction")?;
        Ok((value, published))
    }
    fn read<T>(&self, f: impl FnOnce(&Catalog) -> Result<T>) -> Result<T> {
        f(&self.db.lock().unwrap().current)
    }
}
struct Stage(PathBuf, bool);
impl Stage {
    fn new() -> Result<Self> {
        let path = root().join(random(12)?);
        fs::create_dir(&path).context("creating instance directory")?;
        Ok(Self(path, false))
    }
    fn id(&self) -> String {
        self.0.file_name().unwrap().to_str().unwrap().into()
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if !self.1 {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
mod http;
use http::{Reply, Session};

fn terminal(v: &Vm, exec: Option<String>) -> Frame {
    Frame::Terminal(TerminalSession {
        vm: v.id.clone(),
        boot: v.boot_id.clone(),
        exec,
    })
}

fn relay(
    session: Session,
    guest: UnixStream,
    handshake: Option<Frame>,
    finish: impl FnOnce(Option<&Frame>) -> Result<()>,
) -> Result<()> {
    let socket = match http::open(session) {
        Ok(socket) => socket,
        Err(e) => {
            finish(None)?;
            return Err(e);
        }
    };
    let result = forward(&socket, guest, handshake);
    // A client can immediately copy or restart the VM after receiving its
    // exit status. Publish the foreground stop before acknowledging exit.
    let finished = finish(result.as_ref().ok().and_then(Option::as_ref));
    if finished.is_err() {
        let _ = send(
            &socket,
            &Frame::Error(b"failed to finalize VM session\n".to_vec()),
        );
        let _ = send(&socket, &Frame::Exit(1));
    } else if let Ok(Some(frame)) = &result {
        let _ = send(&socket, frame);
    }
    let _ = socket.shutdown(std::net::Shutdown::Both);
    finished?;
    result.map(|_| ())
}

fn forward(
    mut s: &UnixStream,
    mut guest: UnixStream,
    handshake: Option<Frame>,
) -> Result<Option<Frame>> {
    guest.set_read_timeout(None)?;
    guest.set_write_timeout(None)?;
    let mut input = guest.try_clone()?;
    let mut r = s.try_clone()?;
    thread::Builder::new().spawn(move || {
        let _ = std::io::copy(&mut r, &mut input);
        let _ = input.shutdown(std::net::Shutdown::Both);
    })?;
    // A snapshot can reset vsock even though the foreground job is alive.
    // Only an explicit guest exit frame should end the VM.
    if let Some(frame) = handshake {
        let tty = matches!(frame, Frame::Terminal(_));
        send(s, &frame)?;
        let mut reader = BufReader::new(guest);
        while let Ok(frame) = recv::<Frame>(&mut reader) {
            match frame {
                Frame::ShellExit(_) if tty => return Ok(Some(frame)),
                Frame::Exit(_) => return Ok(Some(frame)),
                Frame::Detached => break,
                _ => send(s, &frame)?,
            }
        }
        Ok(Some(Frame::Detached))
    } else {
        let _ = std::io::copy(&mut guest, &mut s);
        Ok(None)
    }
}
fn image_info(i: &Vm) -> Value {
    json!({
        "kind":"image","state":"frozen", "id":i.id, "name":i.name, "digest":i.digest,
        "scope":i.scope, "public":i.scope == "global", "raw":i.fs.is_none(), "fs":i.fs,
        "memory_snapshot":i.resume, "memory":i.machine.memory, "cpus":i.machine.cpus
    })
}
fn inspect(v: &Vm, c: &Catalog) -> Result<Value> {
    let mut val = if v.frozen {
        let mut info = image_info(v);
        let m = &v.machine;
        let boot = &m.boot;
        info["restore"] = json!({
            "backend":m.backend, "cpus":m.cpus, "memory":m.memory, "max_memory":m.max,
            "initrd":boot.mode == BootMode::Initrd, "uefi":boot.mode.firmware(),
            "windows":boot.mode == BootMode::Windows, "systemd":boot.mode == BootMode::Systemd,
            "online":m.network.online, "relai_config":m.network.relai_config,
            "relai_settings":m.network.relai_settings, "balloon":m.balloon,
            "tty":boot.tty, "command":boot.args
        });
        info
    } else {
        let mut info = json!(v);
        info["kind"] = json!("vm");
        info["state"] = json!(v.state());
        let mut addresses = json!(network::addresses(v));
        if v.machine.boot.mode.firmware() {
            // The guest chooses its own SLAAC interface identifier.
            addresses[2] = Value::Null;
        }
        info["addresses"] = addresses;
        info["ipv6_prefix"] = json!(network::prefix(v.slot));
        info["scope_relai"] = json!(c.scopes[&v.scope].relai);
        info["effective_online"] =
            json!(v.live.running && v.machine.network.direct(c.scopes[&v.scope].relai));
        info
    };
    let disk = v.dir().join("disk").metadata()?;
    val["disk_bytes"] = json!(disk.blocks() * 512);
    val["disk_capacity_bytes"] = json!(disk.len());
    Ok(val)
}
impl Server {
    fn handle(&self, q: Request, local: bool, session: Session) -> Result<Reply> {
        if matches!(q.op, Op::Login) {
            if let Some(token) = &q.token {
                let (user, expiry) =
                    auth::oidc(token).map_err(|_| anyhow::anyhow!("invalid OIDC token"))?;
                return Ok(Reply::Json(json!({"user":user, "exp":expiry})));
            }
            let issuer = env::var("PASIV_ISSUER").context("OIDC login is disabled")?;
            let audience = env::var("PASIV_AUDIENCE")?;
            let client_id = env::var("PASIV_CLIENT_ID").unwrap_or_else(|_| audience.clone());
            return Ok(Reply::Json(
                json!({"issuer":issuer,"client_id":client_id,"audience":audience}),
            ));
        }
        let user = auth::user(&q, local)?;
        let a = self.db.lock().unwrap().access(&q, user)?;
        let sid = &a.scope;
        let value = match &q.op {
            Op::Login | Op::Logout => bail!(DENIED),
            Op::Delete { vm } | Op::Inspect { vm } => {
                let id = self.read(|c| Ok(a.resolve(c, vm)?.id.clone()))?;
                let _guard = self.lock(vec![id.clone()]);
                if matches!(q.op, Op::Delete { .. }) {
                    let ((), published) = self.publish(|c| a.delete(c, &id))?;
                    published.remove(root().join(id))?;
                    Value::Null
                } else {
                    self.read(|c| inspect(a.resolve(c, &id)?, c))?
                }
            }
            Op::Export { image, .. } => {
                return self.read(|c| {
                    let v = c
                        .find(sid, image, Some(InstanceKind::Image))?
                        .context(DENIED)?;
                    Ok(Reply::Export(Export::open(v)?))
                });
            }
            Op::Network { vm, mode, config } if vm == "scope" || vm.starts_with("scope/") => {
                a.human()?;
                let scope = vm.strip_prefix("scope/").unwrap_or(sid);
                self.read(|c| {
                    ensure!(scope != "global" && a.can_read(c, scope), DENIED);
                    Ok(())
                })?;
                self.connectivity(Change::Scope(scope, *mode, config.as_deref()))?
            }
            Op::Key(KeyOp::List) => self.read(|c| a.keys(c))?,
            Op::Key(_) | Op::Scope { .. } => self.transaction(|c| a.manage(c, &q.op))?,
            Op::List { .. } => self.read(|c| {
                let mut items = a.scopes(c);
                items.extend(
                    c.instances
                        .values()
                        .filter(|v| v.scope == *sid && (!v.pending || v.live.cleanup_required))
                        .map(|v| {
                            if v.frozen {
                                return image_info(v);
                            }
                            json!({
                                "kind":"vm", "scope":v.scope, "state":v.state(),
                                "memory":v.machine.memory, "cpus":v.machine.cpus,
                                "name":v.name, "id":v.id, "running":v.live.running, "trash":v.trash,
                                "backend":v.machine.backend, "memory_snapshot":v.resume
                            })
                        }),
                );
                Ok(Value::Array(items))
            })?,
            Op::Metrics { vm: None } => {
                a.human()?;
                metrics::sample(None)?
            }
            Op::Run { .. } => return self.launch(session, &q.op, &a),
            _ => return self.vm_op(session, q, a),
        };
        Ok(Reply::Json(value))
    }
    fn connectivity(&self, change: Change<'_>) -> Result<Value> {
        if let Change::Scope(_, mode, Some(policy)) | Change::Vm(_, mode, Some(policy)) = change {
            ensure!(mode == Mode::Relai, "config requires Relai");
            network::validate(policy)?;
        }
        let mut networks = self.networks.lock().unwrap();
        let mut current = self.db.lock().unwrap();
        let mut next = current.current.clone();
        let (scope, id, reply) = match change {
            Change::Scope(scope, mode, config) => {
                let s = next.scopes.get_mut(scope).context(DENIED)?;
                s.relai = mode == Mode::Relai;
                if let Some(policy) = config {
                    s.relai_config = policy.into();
                }
                (scope, None, json!({"relai":s.relai}))
            }
            Change::Vm(v, mode, config) => {
                let vm = next.instances.get_mut(&v.id).context(DENIED)?;
                let net = &mut vm.machine.network;
                net.online = mode == Mode::Online;
                if let Some(policy) = config {
                    net.relai_config = policy.into();
                }
                (v.scope.as_str(), Some(&v.id), json!({"relai":!net.online}))
            }
            Change::Settings(v, settings) => {
                let vm = next.instances.get_mut(&v.id).context(DENIED)?;
                vm.machine.network.relai_settings = settings.into();
                (v.scope.as_str(), Some(&v.id), Value::Null)
            }
        };
        let mode_changed = current.current.scopes[scope].relai != next.scopes[scope].relai;
        let apply = |c: &Catalog| {
            let settings = &c.scopes[scope];
            if let Some(id) = id {
                let v = &c.instances[id];
                if networks.contains_key(id)
                    && !(matches!(change, Change::Settings(..))
                        && v.machine.network.direct(settings.relai))
                {
                    network::Link::from(v).configure(v, settings.relai)?;
                }
            } else {
                network::publish_scope(scope, &settings.relai_config)?;
                if mode_changed {
                    for (id, link) in networks.iter() {
                        let v = &c.instances[id];
                        if v.scope == scope {
                            link.configure(v, settings.relai)?;
                        }
                    }
                }
            }
            Ok(())
        };
        match apply(&next).and_then(|_| current.commit(next)) {
            Ok(published) => {
                if let Some(id) = id
                    && let Some(link) = networks.get_mut(id)
                {
                    *link = network::Link::from(&current.current.instances[id]);
                }
                published.finish()?;
            }
            Err(e) => {
                apply(&current.current)
                    .with_context(|| format!("network rollback failed after {e:#}"))?;
                return Err(e);
            }
        }
        Ok(reply)
    }
    fn launch(&self, session: Session, op: &Op, a: &Access) -> Result<Reply> {
        ensure!(a.scope != "global", "global is reserved for images");
        let Op::Run {
            name: n,
            no_create,
            from,
            fresh,
            blank,
            initrd,
            ..
        } = op
        else {
            unreachable!()
        };
        let n = n.strip_prefix("vm/").unwrap_or(n);
        ensure!(!(*fresh && blank.is_some()), "conflicting run options");
        ensure!(
            !n.starts_with("image/"),
            "images cannot be started directly; use run NAME --from IMAGE"
        );
        if let Some(id) = self.read(|c| {
            Ok(c.find(&a.scope, n, Some(InstanceKind::Vm))?
                .map(|v| v.id.clone()))
        })? {
            let guard = self.lock(vec![id.clone()]);
            let mut v = self.read(|c| a.vm(c, &id))?;
            v.check_cleanup()?;
            // The exit monitor polls once a second. Reap an already exited
            // boot under the same lease before accepting an explicit restart.
            if let Some(watch) = &v.live.watch
                && watch.wait_exit(Duration::ZERO)?
            {
                self.guest_exit(&mut v)?;
            }
            ensure!(!v.live.running, "already running");
            ensure!(
                from.is_none() && blank.is_none() && !*fresh,
                "cannot replace an existing VM's disk"
            );
            let start = configure_run(&mut v, op)?;
            self.read(|c| c.free(&id))?;
            let stream = self.start(&mut v, start)?;
            drop(guard);
            return self.run_session(v, stream, session);
        }
        ensure!(!*no_create, "VM does not exist");
        name(n)?;
        self.read(|c| {
            ensure!(
                !c.instances
                    .values()
                    .any(|i| i.frozen && i.scope == a.scope && i.name == n),
                "image exists; use run NAME --from IMAGE"
            );
            Ok(())
        })?;
        let (source, mut v) = if let Some(size) = blank {
            ensure!(
                *initrd && from.is_none() && valid_size(*size),
                "blank disks require --initrd and a valid size without --from"
            );
            (
                Source::Blank(*size),
                Vm {
                    machine: boot_defaults()?,
                    ..Vm::default()
                },
            )
        } else {
            let original = self.read(|c| Ok(a.source(c, from.as_deref())?.clone()))?;
            if original.frozen {
                (Source::Image(original.id.clone()), original)
            } else {
                let _guard = self.lock(vec![original.id.clone()]);
                let v = self.read(|c| c.instances.get(&original.id).cloned().context(DENIED))?;
                let (stage, saved) = self.snapshot(v, n, *fresh)?;
                (Source::Capture(stage), saved)
            }
        };
        v.name = n.into();
        v.scope = a.scope.clone();
        v.frozen = false;
        v.resume &= !*fresh;
        let start = configure_run(&mut v, op)?;
        v.fs = None;
        self.create(v, source, start, session)
    }
    fn vm_op(&self, session: Session, q: Request, a: Access) -> Result<Reply> {
        let sid = &a.scope;
        let reference = match &q.op {
            Op::Disk(DiskOp::Trim { vm })
            | Op::Stop { vm, .. }
            | Op::Kill { vm }
            | Op::Relai(
                RelaiOp::Get { vm, .. }
                | RelaiOp::Set { vm, .. }
                | RelaiOp::Usage { vm }
                | RelaiOp::Logs { vm, .. }
                | RelaiOp::Pcap { vm, .. },
            )
            | Op::Network { vm, .. }
            | Op::Disk(DiskOp::Attach { vm, .. })
            | Op::Disk(DiskOp::Detach { vm })
            | Op::Tunnel { vm, .. }
            | Op::Attach { vm, .. }
            | Op::Exec { vm, .. }
            | Op::Copy { from: vm, .. }
            | Op::Metrics { vm: Some(vm) }
            | Op::Resize { vm, .. } => vm,
            _ => bail!(DENIED),
        };
        let id = self.read(|c| match &q.op {
            Op::Copy { public, .. } => {
                if *public || sid == "global" {
                    a.human()?;
                }
                Ok(a.source(c, Some(reference))?.id.clone())
            }
            _ => Ok(a.vm(c, reference)?.id),
        })?;
        let mut locks = vec![id.clone()];
        if let Op::Disk(DiskOp::Attach { donor, .. }) = &q.op {
            locks.push(self.read(|c| Ok(a.vm(c, donor)?.id))?)
        }
        let guard = self.lock(locks);
        let mut v = self.read(|c| c.instances.get(&id).cloned().context(DENIED))?;
        if !matches!(q.op, Op::Kill { .. } | Op::Stop { .. }) {
            v.check_cleanup()?;
        }
        if v.machine.boot.mode.firmware()
            && matches!(
                q.op,
                Op::Attach { .. } | Op::Exec { .. } | Op::Resize { .. }
            )
        {
            bail!("operation unsupported for UEFI guests");
        }
        let value = match &q.op {
            Op::Disk(DiskOp::Trim { .. }) => {
                if v.live.running {
                    ensure!(
                        v.machine.boot.mode != BootMode::Initrd && !v.machine.boot.mode.firmware(),
                        "stop the VM before trimming a UEFI or initrd disk"
                    );
                    runtime::verify(&v)?;
                    runtime::guest(&v, Guest::Trim)?;
                } else {
                    self.read(|c| c.free(&id))?;
                    let trimmed = runtime::trim_stopped(&v);
                    // The guest unmounts before acknowledging. Apply the same
                    // disk protection as a normal boot if teardown fails.
                    self.stop_runtime(&v)?;
                    trimmed?;
                }
                self.read(|c| inspect(&v, c))?
            }
            Op::Metrics { .. } => metrics::sample(Some(&v))?,
            Op::Stop { timeout, .. } if v.live.running => {
                let watch = v.live.watch.as_ref().context("missing VMM watch")?;
                let request = runtime::request_poweroff(&v, watch);
                // An exit racing the request is already a successful stop.
                if let Err(e) = &request
                    && !watch.wait_exit(Duration::ZERO)?
                {
                    bail!("cannot request shutdown: {e:#}. Use pasiv kill for immediate poweroff");
                }
                checkpoint!("stop.requested");
                // Do not block kill, inspect, or the exit monitor during shutdown.
                drop(guard);
                ensure!(
                    watch.wait_exit(Duration::from_secs(timeout.get().into()))?,
                    "shutdown timed out. Use pasiv kill for immediate poweroff"
                );
                self.with_boot(&id, watch, |v| self.finish_stop(v))?;
                Value::Null
            }
            Op::Kill { .. } | Op::Stop { .. } => {
                self.finish_stop(&mut v)?;
                Value::Null
            }
            Op::Tunnel {
                port, udp, stdio, ..
            } => {
                ensure!(v.live.running, "VM stopped");
                let scope_relai = self.read(|c| Ok(c.scopes[&v.scope].relai))?;
                let socket = network::tunnel(&v, scope_relai, port.get(), *udp)?;
                drop(guard);
                let s = http::open(session)?;
                let r = BufReader::new(&s);
                // After the handshake, a failure must never inject JSON into the payload.
                let result = if *udp {
                    tunnel::udp(r, socket.into(), *stdio)
                } else {
                    tunnel::tcp(r, socket.into())
                };
                if let Err(e) = result {
                    eprintln!("pasivd: tunnel: {}", diagnostic(&e));
                }
                return Ok(Reply::Done);
            }
            Op::Attach { resume, .. } => {
                ensure!(v.live.running, "VM stopped");
                if let Some(target) = resume {
                    ensure!(
                        target.vm == v.id && target.boot == v.boot_id,
                        "original VM boot has ended"
                    );
                }
                runtime::verify(&v)?;
                let exec = resume.as_ref().and_then(|target| target.exec.clone());
                let request = exec.clone().map_or(Guest::Attach, Guest::Resume);
                // Consume only the acknowledgement. The next frame may already
                // contain terminal output, which belongs to the relay.
                let mut stream = BufReader::with_capacity(1, runtime::stream(&v, &request)?);
                match recv(&mut stream)? {
                    Frame::Attached(_) => (),
                    Frame::Error(e) => bail!("{}", String::from_utf8_lossy(&e)),
                    _ => bail!("expected workload attachment"),
                }
                drop(guard);
                if exec.is_some() {
                    relay(
                        session,
                        stream.into_inner(),
                        Some(terminal(&v, exec)),
                        |_| Ok(()),
                    )?;
                    return Ok(Reply::Done);
                }
                return self.run_session(v, Some(stream.into_inner()), session);
            }
            Op::Exec { command, tty, .. } => {
                ensure!(v.live.running, "VM stopped");
                runtime::verify(&v)?;
                let job = Job {
                    args: command.clone(),
                    tty: *tty,
                    init: false,
                };
                let (request, handshake) = if *tty {
                    let id = random(16)?;
                    (
                        Guest::Terminal(job, id.clone()),
                        Some(terminal(&v, Some(id))),
                    )
                } else {
                    (Guest::Run(job), None)
                };
                let stream = runtime::stream(&v, &request)?;
                drop(guard);
                relay(session, stream, handshake, |_| Ok(()))?;
                return Ok(Reply::Done);
            }
            Op::Disk(DiskOp::Attach { donor, .. }) => self.transaction(|c| {
                let donor = a.vm(c, donor)?;
                ensure!(v.scope == *sid && donor.scope == *sid, DENIED);
                ensure!(
                    !donor.live.running
                        && !v.live.running
                        && v.id != donor.id
                        && v.attached.is_none(),
                    "attachment requires distinct stopped VMs"
                );
                c.free(&donor.id)?;
                c.instances.get_mut(&id).unwrap().attached = Some(donor.id);
                Ok(Value::Null)
            })?,
            Op::Disk(DiskOp::Detach { .. }) => self.transaction(|c| {
                ensure!(v.scope == *sid, DENIED);
                ensure!(!v.live.running, "stop VM first");
                c.instances.get_mut(&id).unwrap().attached = None;
                Ok(Value::Null)
            })?,
            Op::Network { mode, config, .. } => {
                self.connectivity(Change::Vm(&v, *mode, config.as_deref()))?
            }
            Op::Relai(RelaiOp::Get { .. }) => network::settings(&v.machine.network.relai_settings)?,
            Op::Relai(RelaiOp::Set { settings, .. }) => {
                let info = network::settings(settings)?;
                self.connectivity(Change::Settings(&v, settings))?;
                info
            }
            Op::Relai(RelaiOp::Usage { .. }) => {
                let stream = network::audit(&v, 2, false)?;
                drop(guard);
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                serde_json::from_reader(stream)?
            }
            Op::Relai(RelaiOp::Logs { follow, .. } | RelaiOp::Pcap { follow, .. }) => {
                let pcap = matches!(q.op, Op::Relai(RelaiOp::Pcap { .. }));
                let stream = network::audit(&v, u8::from(pcap), *follow)?;
                return Ok(Reply::Audit(stream, pcap));
            }
            Op::Resize { mib, balloon, .. } => {
                ensure!(v.live.running, "VM stopped");
                runtime::verify(&v)?;
                // A cold boot still needs to reapply a saved non-boot target.
                // Only deduplicate requests against a verified live VM here.
                if !balloon && v.machine.max > v.machine.memory && v.machine.target == *mib {
                    return Ok(Reply::Json(Value::Null));
                }
                runtime::resize(&v, *mib, *balloon)?;
                let result = self.publish(|c| {
                    let v = c.instances.get_mut(&id).unwrap();
                    if *balloon {
                        v.machine.balloon = Some(*mib)
                    } else {
                        v.machine.target = *mib
                    }
                    Ok(())
                });
                let published = match result {
                    Ok(((), published)) => published,
                    Err(e) => {
                        // The VMM accepted the change but storage rejected it.
                        let old = if *balloon {
                            v.machine.balloon.context("balloon disabled")?
                        } else {
                            v.machine.target
                        };
                        runtime::resize(&v, old, *balloon)
                            .with_context(|| format!("resize rollback failed after {e:#}"))?;
                        return Err(e);
                    }
                };
                published.finish()?;
                Value::Null
            }
            Op::Copy {
                name: n,
                fresh,
                public,
                replace,
                digest,
                filesystem,
                import_command,
                size,
                ..
            } => {
                let n = n.strip_prefix("image/").unwrap_or(n);
                name(n)?;
                let running = v.live.running;
                let frozen = v.frozen;
                let (mut d, mut v) = self.snapshot(v, n, *fresh)?;
                v.scope = if *public {
                    "global".into()
                } else {
                    sid.clone()
                };
                ensure!(
                    !v.resume || (digest.is_none() && filesystem.is_none() && size.is_none()),
                    "disk size and labels require --fresh"
                );
                if let Some(size) = size {
                    let file = File::options().write(true).open(d.0.join("disk"))?;
                    ensure!(
                        !running && valid_size(*size) && *size <= file.metadata()?.len(),
                        "invalid stopped disk size"
                    );
                    file.set_len(*size).context("setting disk capacity")?;
                    file.sync_all()?;
                }
                if let Some(label) = digest {
                    ensure!(
                        label
                            .strip_prefix("sha256:")
                            .is_some_and(|s| s.len() == 64 && hex::decode(s).is_ok()),
                        "invalid source digest"
                    );
                }
                // Imported disks should never inherit the temporary builder's settings.
                if let Some(args) = import_command {
                    ensure!(!running && *fresh, "import requires a stopped disk");
                    v.machine = boot_defaults()?;
                    v.machine.boot.args = args.clone();
                    v.digest.clear();
                    v.fs = None;
                }
                if !frozen || digest.is_some() {
                    v.digest = digest.clone().unwrap_or_default();
                }
                if !frozen || filesystem.is_some() {
                    v.fs = filesystem.clone();
                }
                v.frozen = true;
                File::open(&d.0)?.sync_all()?;
                let ((), published) = self.publish(|c| {
                    for old in c
                        .instances
                        .values_mut()
                        .filter(|x| x.name == *n && x.scope == v.scope)
                    {
                        ensure!(old.frozen && *replace, "image exists");
                        old.name.clear();
                    }
                    c.instances.insert(v.id.clone(), v.clone());
                    Ok(())
                })?;
                d.1 = true;
                published.finish()?;
                json!(v.id)
            }
            _ => bail!(DENIED),
        };
        Ok(Reply::Json(value))
    }
    // Caller holds the source VM lease.
    fn snapshot(&self, v: Vm, n: &str, fresh: bool) -> Result<(Stage, Vm)> {
        let d = Stage::new()?;
        let memory = (v.resume || v.live.running && !v.machine.boot.mode.firmware()) && !fresh;
        if v.live.running {
            runtime::snapshot(&v, &d.0, memory).context("capturing VM snapshot")?;
        } else {
            ensure!(v.attached.is_none(), "detach secondary disk before copying");
            self.read(|c| c.free(&v.id))?;
            runtime::clone_file(&v.dir().join("disk"), &d.0.join("disk"), 0o600)?;
            if memory {
                let state = d.0.join("state");
                fs::create_dir(&state)?;
                for entry in fs::read_dir(v.dir().join("state"))? {
                    let entry = entry?;
                    runtime::clone_file(&entry.path(), &state.join(entry.file_name()), 0o444)?;
                }
                fs::set_permissions(&state, fs::Permissions::from_mode(0o555))?;
                File::open(state)?.sync_all()?;
            }
        }
        let saved = Vm {
            id: d.id(),
            name: n.into(),
            scope: v.scope,
            digest: v.digest,
            fs: v.fs,
            machine: v.machine,
            resume: memory,
            ..Vm::default()
        };
        Ok((d, saved))
    }
    fn create(&self, mut v: Vm, source: Source, start: Start, session: Session) -> Result<Reply> {
        name(&v.name)?;
        let mut d = Stage::new()?;
        v.id = d.id();
        v.pending = true;
        let guard = self.lock(vec![v.id.clone()]);
        let disk = d.0.join("disk");
        // Keep the source locked until its disk is cloned and any RAM restored.
        let lease = match &source {
            Source::Blank(size) => {
                let file = File::create_new(&disk).context("creating blank VM disk")?;
                file.set_len(*size).context("setting disk capacity")?;
                file.sync_all()?;
                None
            }
            Source::Image(id) => {
                let lease = self.lock(vec![id.clone()]);
                runtime::clone_file(&root().join(id).join("disk"), &disk, 0o600)?;
                matches!(start, Start::Restore(_)).then_some(lease)
            }
            Source::Capture(stage) => {
                runtime::clone_file(&stage.0.join("disk"), &disk, 0o600)?;
                None
            }
        };
        File::open(&d.0)?.sync_all()?;
        let ((), published) = self.publish(|c| {
            ensure!(
                !c.instances
                    .values()
                    .any(|x| x.scope == v.scope && x.name == v.name),
                "VM exists"
            );
            v.slot = c.free_slot()?;
            c.instances.insert(v.id.clone(), v.clone());
            Ok(())
        })?;
        d.1 = true;
        let start = || {
            published.finish()?;
            checkpoint!("vm.pending");
            self.start(&mut v, start)
        };
        let stream = match start() {
            Ok(x) => x,
            Err(e) => {
                // A failed teardown can leave a VMM using this disk and slot.
                if self.read(|c| Ok(c.instances[&v.id].live.cleanup_required))? {
                    return Err(e);
                }
                let ((), removed) = self.publish(|c| {
                    c.instances.remove(&v.id);
                    Ok(())
                })?;
                removed.remove(v.dir())?;
                return Err(e);
            }
        };
        drop(lease);
        drop(source);
        drop(guard);
        self.run_session(v, stream, session)
    }
    fn run_session(&self, v: Vm, stream: Option<UnixStream>, session: Session) -> Result<Reply> {
        if let Some(io) = stream {
            let frame = if v.machine.boot.tty {
                terminal(&v, None)
            } else {
                Frame::Attached(false)
            };
            relay(session, io, Some(frame), |end| {
                let watch = v.live.watch.as_ref().context("missing VMM watch")?;
                self.with_boot(&v.id, watch, |current| {
                    if current.detached || watch.powering_off() {
                        return Ok(());
                    }
                    if matches!(end, Some(Frame::Exit(_) | Frame::ShellExit(_))) {
                        current.trash = matches!(end, Some(Frame::ShellExit(_)));
                        let _ = runtime::guest(current, Guest::Sync);
                        self.guest_exit(current)?;
                    } else {
                        self.transaction(|c| {
                            c.instances.get_mut(&v.id).unwrap().detached = true;
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })?;
            Ok(Reply::Done)
        } else if session.is_some() {
            // A saved systemd or firmware boot always runs detached.
            let socket = http::open(session)?;
            send(&socket, &Frame::Attached(false))?;
            send(&socket, &Frame::Data(format!("{}\n", v.id).into_bytes()))?;
            send(&socket, &Frame::Exit(0))?;
            Ok(Reply::Done)
        } else {
            Ok(Reply::Json(json!(v.id)))
        }
    }
    fn start(&self, v: &mut Vm, start: Start) -> Result<Option<UnixStream>> {
        let result = (|| {
            v.boot_id = random(16)?;
            v.detached = !matches!(start, Start::Cold { detach: false });
            v.trash = false;
            runtime::boot(v, &start, |v| {
                let mut networks = self.networks.lock().unwrap();
                let scope_relai = self.read(|c| Ok(c.scopes[&v.scope].relai))?;
                let link = network::tap(v, scope_relai).context("configuring VM networking")?;
                networks.insert(v.id.clone(), link);
                Ok(())
            })?;
            checkpoint!("vm.booted");
            let mut io = None;
            if let Start::Cold { detach } = start
                && !v.machine.boot.mode.firmware()
            {
                if v.machine.boot.mode == BootMode::Systemd {
                    runtime::guest(v, Guest::Systemd).context("checking guest systemd")?;
                } else if detach {
                    runtime::guest(v, Guest::Launch(v.machine.boot.job()))
                        .context("launching detached workload")?;
                } else {
                    io = Some(runtime::stream(
                        v,
                        &Guest::Foreground(v.machine.boot.job()),
                    )?)
                }
            }
            checkpoint!("vm.workload.started");
            v.resume = false;
            v.pending = false;
            self.transaction(|c| {
                ensure!(
                    !c.instances
                        .values()
                        .any(|x| x.id != v.id && x.live.running && x.live.uid == v.live.uid),
                    "duplicate VMM identity"
                );
                c.instances.insert(v.id.clone(), v.clone());
                Ok(())
            })?;
            Ok(io)
        })();
        if let Err(e) = &result {
            eprintln!(
                "pasivd: VM={} backend={} cpus={} memory_mib={} startup: {}",
                v.id,
                v.machine.backend.exe(),
                v.machine.cpus,
                v.machine.memory,
                diagnostic(e)
            );
            self.stop_runtime(v)
                .with_context(|| format!("cleanup failed after startup error: {e:#}"))?;
        }
        result.with_context(|| format!("starting {} VM {}", v.machine.backend.exe(), v.id))
    }
    fn stop_runtime(&self, v: &Vm) -> Result<()> {
        let mut networks = self.networks.lock().unwrap();
        if let Err(e) = runtime::stop(v) {
            let mut db = self.db.lock().unwrap();
            if let Some(entry) = db.current.instances.get_mut(&v.id)
                && !entry.live.running
            {
                entry.live.cleanup_required = true;
            }
            return Err(e.context(format!(
                "VM {} cleanup incomplete. Retry pasiv kill {}",
                v.id, v.id
            )));
        }
        networks.remove(&v.id);
        Ok(())
    }
    fn monitor(&self) -> Result<()> {
        let watches = self.read(|c| {
            Ok(c.instances
                .values()
                .filter_map(|v| Some((v.id.clone(), v.live.watch.clone()?)))
                .collect::<Vec<_>>())
        })?;
        let mut fds: Vec<_> = watches
            .iter()
            .map(|(_, watch)| tunnel::readable(&watch.pidfd))
            .collect();
        // Refresh the set periodically to include newly started VMs.
        tunnel::poll(&mut fds, Some(Duration::from_secs(1)))?;
        let mut result = Ok(());
        for ((id, watch), fd) in watches.iter().zip(fds) {
            if fd.revents().is_empty() {
                continue;
            }
            if let Err(e) = self.with_boot(id, watch, |v| self.guest_exit(v)) {
                // Retry next pass without blocking cleanup of other exits.
                result = Err(e.context(format!("cleaning up {id}")));
            }
        }
        result
    }
    fn guest_exit(&self, v: &mut Vm) -> Result<()> {
        if !v.live.watch.as_ref().is_some_and(|w| w.reboot_requested()) {
            return self.finish_stop(v);
        }
        // Keep the catalog entry running and the VM locked across the cold
        // boot. A foreground session ends with its guest, so resume detached.
        self.stop_runtime(v)?;
        if let Err(e) = self.start(v, Start::Cold { detach: true }) {
            self.finish_stop(v)?;
            return Err(e.context("guest reboot failed"));
        }
        Ok(())
    }
    fn finish_stop(&self, v: &mut Vm) -> Result<()> {
        self.stop_runtime(v)?;
        v.live = Runtime::default();
        v.pending = false;
        self.transaction(|c| {
            c.instances.insert(v.id.clone(), v.clone());
            Ok(())
        })
    }
}
fn listener(name: &str, uid: Option<u32>) -> Result<UnixListener> {
    let path = sockets().join(name);
    let _ = fs::remove_file(&path);
    let l = UnixListener::bind(&path)?;
    if let Some(id) = uid {
        std::os::unix::fs::chown(&path, Some(id), None)?;
    }
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if uid.is_some() { 0o600 } else { 0o666 }),
    )?;
    Ok(l)
}
pub fn serve(addresses: Vec<std::net::SocketAddr>) -> Result<()> {
    // Claim inherited descriptors before recovery can spawn child processes.
    let mut activation = listenfd::ListenFd::from_env();
    let mut listeners = Vec::new();
    for i in 0..activation.len() {
        let socket = Socket::from(
            activation
                .take_tcp_listener(i)?
                .context("missing TCP listener")?,
        );
        ensure!(socket.is_listener()?, "expected a listening TCP socket");
        listeners.push((socket, false));
    }
    for address in addresses {
        listeners.push((
            std::net::TcpListener::bind(address)
                .with_context(|| format!("binding API listener at {address}"))?
                .into(),
            false,
        ));
    }
    // The broker never reads stdin. Reuse fd 0 before starting threads so
    // we can still reject a client if the soft descriptor limit drops to 3.
    nix::unistd::close(libc::STDIN_FILENO)?;
    let reserve = Arc::new(Mutex::new(Some(File::open("/dev/null")?)));
    ensure!(
        kvm_ioctls::Kvm::new()
            .context("opening /dev/kvm")?
            .get_api_version()
            == 12,
        "KVM required"
    );
    #[cfg(feature = "fault-injection")]
    crate::faults::ready()?;
    fs::create_dir_all(root()).context("creating Pasiv store")?;
    fs::set_permissions(root(), fs::Permissions::from_mode(0o700))?;
    let lock = File::create(root().join("lock"))?;
    lock.try_lock()
        .context("locking Pasiv store (is another broker running?)")?;
    let ca_cert = network::prepare_ca().context("preparing Relai CA")?.into();
    let mut store = Store::open(&root()).context("opening Pasiv catalog")?;
    let mut db = store.current.clone();
    network::reload_firewall()?;
    checkpoint!("recovery.loaded");
    let mut changed = false;
    let mut identities = BTreeSet::new();
    for v in db.instances.values_mut().filter(|v| !v.frozen) {
        if v.live.running && (v.detached || v.machine.boot.tty) && !v.pending {
            match runtime::recover(v) {
                Ok(()) if identities.insert(v.live.uid) => {
                    checkpoint!("recovery.reconnected");
                    continue;
                }
                Ok(()) => eprintln!("pasiv: duplicate VMM identity for {}", v.id),
                Err(e) => eprintln!("pasivd: cannot recover {}: {}", v.id, diagnostic(&e)),
            }
        }
        checkpoint!("recovery.cleanup");
        if let Err(e) = runtime::stop(v) {
            // A broken resource belonging to a stopped VM must not prevent
            // recovery of unrelated sessions. Keep its disk and slot reserved.
            if v.live.running {
                if runtime::pid(v)? != 0 {
                    return Err(e.context(format!("stopping unrecovered VM {}", v.id)));
                }
                v.live = Runtime::default();
                changed = true;
            }
            eprintln!("pasivd: VM={} cleanup required: {}", v.id, diagnostic(&e));
            v.live.cleanup_required = true;
            continue;
        }
        changed |= v.live.running || v.live.uid != 0 || v.pending;
        v.live = Runtime::default();
    }
    db.instances
        .retain(|_, v| !v.pending || v.live.cleanup_required);
    // A crash can separate a network change from its catalog commit.
    for (name, scope) in &db.scopes {
        if scope.relai {
            network::publish_scope(name, &scope.relai_config)?;
        }
    }
    let mut networks = BTreeMap::new();
    for v in db.instances.values().filter(|v| v.live.running) {
        network::install_firewall(v)?;
        let link = network::Link::from(v);
        link.configure(v, db.scopes[&v.scope].relai)?;
        networks.insert(v.id.clone(), link);
    }
    checkpoint!("recovery.reconciled");
    // Make recovered removals durable before collecting abandoned disks.
    if changed {
        store.commit(db)?.finish()?;
    } else {
        store.current = db;
    }
    let db = &store.current;
    for e in fs::read_dir(root())? {
        let e = e?;
        let id = e.file_name().to_string_lossy().to_string();
        if is_id(&id) && !db.instances.contains_key(&id) {
            fs::remove_dir_all(e.path())?;
        }
    }
    checkpoint!("recovery.finished");
    let server = Arc::new(Server {
        ca_cert,
        networks: Mutex::new(networks),
        db: Mutex::new(store),
        busy: Mutex::default(),
        changed: Condvar::new(),
    });
    fs::create_dir_all(sockets())?;
    let _ = fs::remove_file(sockets().join("local"));
    listeners.push((listener("api", None)?.into(), false));
    if let Ok(uid) = env::var("PASIV_LOCAL_UID") {
        listeners.push((listener("local", Some(uid.parse()?))?.into(), true))
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    for (l, local) in listeners {
        let handle = runtime.handle().clone();
        let server = server.clone();
        let reserve = reserve.clone();
        l.set_nonblocking(true)?;
        thread::Builder::new().spawn(move || {
            let mut poll = [tunnel::readable(&l)];
            loop {
                if tunnel::poll(&mut poll, None).is_err() {
                    continue;
                }
                let s = match l.accept() {
                    Ok((s, _)) => Arc::new(s),
                    Err(e) if e.raw_os_error() == Some(libc::EMFILE) => {
                        let mut spare = reserve.lock().unwrap();
                        drop(spare.take());
                        if let Ok((s, _)) = l.accept() {
                            reject(&s, &e);
                        }
                        *spare = File::open("/dev/null").ok();
                        drop(spare);
                        thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(e) => {
                        eprintln!("pasiv: accept: {e}");
                        thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                };
                let server = server.clone();
                let conn = s.clone();
                let handle = handle.clone();
                if let Err(e) = thread::Builder::new().spawn(move || {
                    if let Err(e) = handle.block_on(http::serve(server, conn, local)) {
                        eprintln!("pasivd: connection: {}", diagnostic(&e));
                    }
                }) {
                    reject(&s, &e);
                }
            }
        })?;
    }
    loop {
        if let Err(e) = server.monitor() {
            eprintln!("pasivd: monitoring VMM exits: {}", diagnostic(&e));
            thread::sleep(Duration::from_secs(1));
        }
    }
}

fn reject(s: &Socket, error: &dyn std::fmt::Display) {
    // Let the client send its headers before rejecting it. Otherwise its first
    // write can fail before the HTTP client starts reading the 503 response.
    // Bound the wait because this runs on the accept thread under pressure.
    if s.set_read_timeout(Some(Duration::from_millis(50))).is_ok() {
        let _ = (&*s).read(&mut [0; 8192]);
    }
    let _ = s.shutdown(std::net::Shutdown::Read);
    let _ = std::io::copy(&mut &*s, &mut std::io::sink());
    http::unavailable(s, error);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_modes_keep_flat_catalog_and_inspect_fields() -> Result<()> {
        for (mode, initrd, systemd, uefi, windows) in [
            (BootMode::Linux, false, false, false, false),
            (BootMode::Initrd, true, false, false, false),
            (BootMode::Systemd, false, true, false, false),
            (BootMode::Uefi, false, false, true, false),
            (BootMode::Windows, false, false, true, true),
        ] {
            let mut v = Vm::default();
            v.machine.boot.mode = mode;
            v.live.running = true;
            v.machine.network.online = true;
            let saved = json!(v);
            assert_eq!(saved["job"]["init"], systemd);
            assert_eq!(saved["initrd"], initrd);
            assert_eq!(saved["uefi"], uefi);
            assert_eq!(saved["windows"], windows);
            assert_eq!(saved["running"], true);
            assert_eq!(saved["online"], true);
            let restored: Vm = serde_json::from_value(saved)?;
            assert_eq!(restored.machine.boot.mode, mode);
        }
        Ok(())
    }

    #[test]
    fn linux_workload_changes_preserve_hardware_and_resume_requires_fresh() -> Result<()> {
        let mut v = Vm {
            machine: boot_defaults()?,
            ..Vm::default()
        };
        v.machine.max = 768;
        v.machine.target = 640;
        v.machine.boot.args.push("custom".into());
        let systemd = serde_json::from_value(json!({"kind":"Run","name":"vm","systemd":true}))?;
        let linux = serde_json::from_value(json!({"kind":"Run","name":"vm","linux":true}))?;
        for op in [&systemd, &linux] {
            configure_run(&mut v, op)?;
            assert_eq!((v.machine.max, v.machine.target), (768, 640));
            assert!(v.machine.boot.args.is_empty());
        }
        v.resume = true;
        assert!(configure_run(&mut v, &linux).is_err());
        Ok(())
    }
}

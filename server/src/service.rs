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
    Clone { id: String, _capture: Option<Stage> },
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

fn select_network(v: &mut Vm, online: bool, relai: bool, config: &Option<String>) {
    if online || relai || config.is_some() {
        v.online = online;
    }
    if let Some(config) = config {
        v.relai_config.clone_from(config);
    }
}

fn boot_defaults() -> Result<Vm> {
    Ok(Vm {
        cpus: 1,
        memory: 512,
        target: 512,
        max: default_max(512)?,
        online: false,
        ..Vm::default()
    })
}

fn configure_run(v: &mut Vm, op: &Op) -> Result<bool> {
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
    if let Some(policy) = relai_config {
        network::validate(policy)?;
    }
    ensure!(
        [*linux, *initrd, *systemd, *uefi || *windows]
            .into_iter()
            .filter(|x| *x)
            .count()
            <= 1,
        "conflicting boot modes"
    );
    if let Some(text) = relai_settings {
        network::settings(text)?;
        v.relai_settings.clone_from(text);
    }
    select_network(v, *online, *relai, relai_config);
    let mode = *linux || *uefi || *windows || *initrd || *systemd;
    if v.resume {
        ensure!(
            !mode
                && backend.is_none()
                && cpus.is_none()
                && memory.is_none()
                && max_memory.is_none()
                && balloon.is_none()
                && tty.is_none()
                && command.is_empty(),
            "use --fresh to change settings when resuming execution"
        );
        return Ok(true);
    }
    let firmware = *uefi || *windows;
    let switching = mode && (v.uefi != firmware || v.initrd != *initrd || v.windows != *windows);
    // Explicit initrd and Linux boots discard the saved workload even when
    // the image already uses that mode. An ordinary restart keeps it.
    if switching || (mode && v.job.init != *systemd) || *linux || *initrd {
        v.uefi = firmware;
        v.windows = *windows;
        v.initrd = *initrd;
        v.job = Job {
            init: *systemd,
            ..Job::default()
        };
    }
    if switching {
        if v.uefi {
            v.backend = Backend::CloudHypervisor;
            v.balloon = None;
        }
        if v.windows {
            v.cpus = 2;
            v.memory = 4096;
        }
        if v.initrd {
            v.memory = 2048;
        }
    }
    if let Some(b) = backend {
        v.backend = *b;
    }
    if let Some(c) = cpus {
        v.cpus = *c;
    }
    if let Some(m) = memory {
        v.memory = *m;
    }
    if memory.is_some() || switching {
        v.target = v.memory;
        v.max = if v.uefi {
            v.memory
        } else {
            default_max(v.memory)?
        };
        if v.balloon.is_some() {
            v.balloon = Some(0);
        }
    }
    if let Some(m) = max_memory {
        v.max = *m;
        v.target = v.target.min(v.max);
    }
    if let Some(enabled) = balloon {
        v.balloon = enabled.then_some(0);
    }
    // systemd boots detached and has no main terminal. An explicit TTY
    // request on a later run selects the disk's normal workload again.
    if v.job.init && !*systemd && *tty == Some(true) {
        v.job = Job::default();
    }
    v.job.tty = !v.job.init && tty.unwrap_or(v.job.tty);
    if !command.is_empty() {
        ensure!(!*systemd, "systemd does not accept a workload");
        v.job.args = command.clone();
        v.job.init = false;
    } else if v.initrd && (!*detach || v.job.tty) && v.job.args.is_empty() {
        v.job.args = vec!["/bin/sh".into()];
    }
    ensure!(
        v.balloon.is_none_or(|amount| amount < v.target),
        "target must exceed balloon inflation"
    );
    ensure!(
        !v.windows || cfg!(target_arch = "x86_64"),
        "--windows requires an x86-64 host"
    );
    ensure!(
        (128..=MAX_MIB).contains(&v.memory)
            && (v.memory..=MAX_MIB).contains(&v.max)
            && (1..=128).contains(&v.cpus),
        "invalid machine size"
    );
    ensure!(
        (v.max - v.memory).is_multiple_of(SLOT_MIB),
        "max-memory minus memory must be a multiple of {SLOT_MIB} MiB"
    );
    if v.uefi {
        ensure!(
            v.fs.is_none() && v.backend == Backend::CloudHypervisor,
            "UEFI requires a raw image and Cloud Hypervisor"
        );
        ensure!(
            !v.job.init && !v.job.tty && v.job.args.is_empty(),
            "UEFI does not support --systemd, a terminal or a workload"
        );
        ensure!(
            v.balloon.is_none() && v.max == v.memory,
            "UEFI requires fixed memory"
        );
    }
    Ok(*detach || v.job.init || v.uefi)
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
    networks: Mutex<BTreeMap<String, Vm>>,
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
        "memory_snapshot":i.resume, "memory":i.memory, "cpus":i.cpus
    })
}
fn inspect(v: &Vm, c: &Catalog) -> Result<Value> {
    let mut val = if v.frozen {
        let mut info = image_info(v);
        info["restore"] = json!({
            "backend":v.backend, "cpus":v.cpus, "memory":v.memory,
            "max_memory":v.max, "initrd":v.initrd, "uefi":v.uefi,
            "online":v.online, "relai_config":v.relai_config, "relai_settings":v.relai_settings, "windows":v.windows, "systemd":v.job.init,
            "balloon":v.balloon, "tty":v.job.tty, "command":v.job.args
        });
        info
    } else {
        let mut info = json!(v);
        info["kind"] = json!("vm");
        info["state"] = json!(v.state());
        let mut addresses = json!(network::addresses(v));
        if v.uefi {
            // The guest chooses its own SLAAC interface identifier.
            addresses[2] = Value::Null;
        }
        info["addresses"] = addresses;
        info["ipv6_prefix"] = json!(network::prefix(v.slot));
        info["scope_relai"] = json!(c.scopes[&v.scope].relai);
        info["effective_online"] = json!(v.running && v.online && !c.scopes[&v.scope].relai);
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
                self.connectivity(scope, None, *mode, config.as_deref(), None)?
            }
            Op::Key(KeyOp::List) => self.read(|c| a.keys(c))?,
            Op::Key(_) | Op::Scope { .. } => self.transaction(|c| a.manage(c, &q.op))?,
            Op::List { .. } => self.read(|c| {
                let mut items = a.scopes(c);
                items.extend(
                    c.instances
                        .values()
                        .filter(|v| v.scope == *sid && (!v.pending || v.cleanup_required))
                        .map(|v| {
                            if v.frozen {
                                return image_info(v);
                            }
                            json!({
                                "kind":"vm", "scope":v.scope, "state":v.state(),
                                "memory":v.memory, "cpus":v.cpus,
                                "name":v.name, "id":v.id, "running":v.running, "trash":v.trash,
                                "backend":v.backend, "memory_snapshot":v.resume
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
    fn connectivity(
        &self,
        scope: &str,
        id: Option<&str>,
        mode: Mode,
        config: Option<&str>,
        overrides: Option<&str>,
    ) -> Result<Value> {
        if let Some(policy) = config {
            ensure!(mode == Mode::Relai, "config requires Relai");
            network::validate(policy)?;
        }
        let mut networks = self.networks.lock().unwrap();
        let mut current = self.db.lock().unwrap();
        let mut next = current.current.clone();
        let online = mode == Mode::Online;
        if let Some(id) = id {
            let v = next.instances.get_mut(id).context(DENIED)?;
            v.online = online;
            if let Some(settings) = overrides {
                v.relai_settings = settings.into();
            }
            if let Some(policy) = config {
                v.relai_config = policy.into();
            }
        } else {
            let s = next.scopes.get_mut(scope).context(DENIED)?;
            s.relai = !online;
            if let Some(policy) = config {
                s.relai_config = policy.into();
            }
        }
        let mode_changed = current.current.scopes[scope].relai != next.scopes[scope].relai;
        let apply = |c: &Catalog| {
            let settings = &c.scopes[scope];
            if let Some(id) = id {
                let v = &c.instances[id];
                if networks.contains_key(id) && (overrides.is_none() || !v.online || settings.relai)
                {
                    network::configure(v, settings.relai)?;
                }
            } else {
                network::publish_scope(scope, &settings.relai_config)?;
                if mode_changed {
                    for v in networks.values().filter(|v| v.scope == scope) {
                        network::configure(v, settings.relai)?;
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
                    link.clone_from(&current.current.instances[id]);
                }
                published.finish()?;
            }
            Err(e) => {
                apply(&current.current)
                    .with_context(|| format!("network rollback failed after {e:#}"))?;
                return Err(e);
            }
        }
        Ok(json!({"relai":!online}))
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
            if let Some(watch) = &v.watch
                && watch.wait_exit(Duration::ZERO)?
            {
                self.guest_exit(&mut v)?;
            }
            ensure!(!v.running, "already running");
            ensure!(
                from.is_none() && blank.is_none() && !*fresh,
                "cannot replace an existing VM's disk"
            );
            let detached = configure_run(&mut v, op)?;
            self.read(|c| c.free(&id))?;
            let stream = self.start(&mut v, None, detached)?;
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
            (Source::Blank(*size), boot_defaults()?)
        } else {
            let original = self.read(|c| Ok(a.source(c, from.as_deref())?.clone()))?;
            if original.frozen {
                (
                    Source::Clone {
                        id: original.id.clone(),
                        _capture: None,
                    },
                    original,
                )
            } else {
                let _guard = self.lock(vec![original.id.clone()]);
                let v = self.read(|c| c.instances.get(&original.id).cloned().context(DENIED))?;
                let (stage, saved) = self.snapshot(v, n, *fresh)?;
                (
                    Source::Clone {
                        id: stage.id(),
                        _capture: Some(stage),
                    },
                    saved,
                )
            }
        };
        v.name = n.into();
        v.scope = a.scope.clone();
        v.frozen = false;
        v.resume &= !*fresh;
        let detached = configure_run(&mut v, op)?;
        v.fs = None;
        self.create(v, source, detached, session)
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
        if v.uefi
            && matches!(
                q.op,
                Op::Attach { .. } | Op::Exec { .. } | Op::Resize { .. }
            )
        {
            bail!("operation unsupported for UEFI guests");
        }
        let value = match &q.op {
            Op::Disk(DiskOp::Trim { .. }) => {
                if v.running {
                    ensure!(
                        !v.initrd && !v.uefi,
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
            Op::Stop { timeout, .. } if v.running => {
                let watch = v.watch.as_ref().context("missing VMM watch")?;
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
                let _guard = self.lock(vec![id.clone()]);
                // The monitor or a concurrent kill may already have cleaned up
                // this VM. Never touch a subsequent boot with the same ID.
                if let Some(mut live) = self.read(|c| Ok(c.instances.get(&id).cloned()))?
                    && live.watch.as_ref().is_some_and(|w| Arc::ptr_eq(w, watch))
                {
                    self.finish_stop(&mut live)?;
                }
                Value::Null
            }
            Op::Kill { .. } | Op::Stop { .. } => {
                self.finish_stop(&mut v)?;
                Value::Null
            }
            Op::Tunnel {
                port, udp, stdio, ..
            } => {
                ensure!(v.running, "VM stopped");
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
                ensure!(v.running, "VM stopped");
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
                ensure!(v.running, "VM stopped");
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
                    !donor.running && !v.running && v.id != donor.id && v.attached.is_none(),
                    "attachment requires distinct stopped VMs"
                );
                c.free(&donor.id)?;
                c.instances.get_mut(&id).unwrap().attached = Some(donor.id);
                Ok(Value::Null)
            })?,
            Op::Disk(DiskOp::Detach { .. }) => self.transaction(|c| {
                ensure!(v.scope == *sid, DENIED);
                ensure!(!v.running, "stop VM first");
                c.instances.get_mut(&id).unwrap().attached = None;
                Ok(Value::Null)
            })?,
            Op::Network { mode, config, .. } => {
                self.connectivity(&v.scope, Some(&id), *mode, config.as_deref(), None)?
            }
            Op::Relai(RelaiOp::Get { .. }) => network::settings(&v.relai_settings)?,
            Op::Relai(RelaiOp::Set { settings, .. }) => {
                let info = network::settings(settings)?;
                let mode = if v.online { Mode::Online } else { Mode::Relai };
                self.connectivity(&v.scope, Some(&id), mode, None, Some(settings))?;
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
                ensure!(v.running, "VM stopped");
                runtime::verify(&v)?;
                // A cold boot still needs to reapply a saved non-boot target.
                // Only deduplicate requests against a verified live VM here.
                if !balloon && v.max > v.memory && v.target == *mib {
                    return Ok(Reply::Json(Value::Null));
                }
                runtime::resize(&v, *mib, *balloon)?;
                let result = self.publish(|c| {
                    let v = c.instances.get_mut(&id).unwrap();
                    if *balloon {
                        v.balloon = Some(*mib)
                    } else {
                        v.target = *mib
                    }
                    Ok(())
                });
                let published = match result {
                    Ok(((), published)) => published,
                    Err(e) => {
                        // The VMM accepted the change but storage rejected it.
                        let old = if *balloon {
                            v.balloon.context("balloon disabled")?
                        } else {
                            v.target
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
                let running = v.running;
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
                    v = Vm {
                        id: v.id,
                        name: v.name,
                        scope: v.scope,
                        job: Job {
                            args: args.clone(),
                            ..Job::default()
                        },
                        ..boot_defaults()?
                    };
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
    fn snapshot(&self, mut v: Vm, n: &str, fresh: bool) -> Result<(Stage, Vm)> {
        let d = Stage::new()?;
        let memory = (v.resume || v.running && !v.uefi) && !fresh;
        if v.running {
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
        v.id = d.id();
        v.name = n.into();
        v.resume = memory;
        v.mark_stopped();
        Ok((d, v))
    }
    fn create(&self, mut v: Vm, source: Source, detach: bool, session: Session) -> Result<Reply> {
        name(&v.name)?;
        let mut d = Stage::new()?;
        v.id = d.id();
        v.pending = true;
        let guard = self.lock(vec![v.id.clone()]);
        let disk = d.0.join("disk");
        // Keep the source locked until its disk is cloned and any RAM restored.
        let state_guard = match &source {
            Source::Blank(size) => {
                let file = File::create_new(&disk).context("creating blank VM disk")?;
                file.set_len(*size).context("setting disk capacity")?;
                file.sync_all()?;
                None
            }
            Source::Clone { id, .. } => {
                let src = root().join(id);
                let lease = self.lock(vec![id.clone()]);
                runtime::clone_file(&src.join("disk"), &disk, 0o600)?;
                v.resume.then(|| (lease, src.join("state")))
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
            self.start(
                &mut v,
                state_guard.as_ref().map(|(_, path)| path.as_path()),
                detach,
            )
        };
        let stream = match start() {
            Ok(x) => x,
            Err(e) => {
                // A failed teardown can leave a VMM using this disk and slot.
                if self.read(|c| Ok(c.instances[&v.id].cleanup_required))? {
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
        drop(state_guard);
        drop(source);
        drop(guard);
        self.run_session(v, stream, session)
    }
    fn run_session(&self, v: Vm, stream: Option<UnixStream>, session: Session) -> Result<Reply> {
        if let Some(io) = stream {
            let frame = if v.job.tty {
                terminal(&v, None)
            } else {
                Frame::Attached(false)
            };
            relay(session, io, Some(frame), |end| {
                let _guard = self.lock(vec![v.id.clone()]);
                if let Some(mut live) = self.read(|c| Ok(c.instances.get(&v.id).cloned()))?
                    && live.running
                    && live
                        .watch
                        .as_ref()
                        .zip(v.watch.as_ref())
                        .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
                    && !live.detached
                    && !live.watch.as_ref().is_some_and(|w| w.powering_off())
                {
                    if matches!(end, Some(Frame::Exit(_) | Frame::ShellExit(_))) {
                        live.trash = matches!(end, Some(Frame::ShellExit(_)));
                        let _ = runtime::guest(&live, Guest::Sync);
                        self.guest_exit(&mut live)?;
                    } else {
                        self.transaction(|c| {
                            c.instances.get_mut(&v.id).unwrap().detached = true;
                            Ok(())
                        })?;
                    }
                }
                Ok(())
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
    fn start(&self, v: &mut Vm, state: Option<&Path>, detach: bool) -> Result<Option<UnixStream>> {
        let result = (|| {
            v.boot_id = random(16)?;
            v.detached = detach;
            v.trash = false;
            runtime::boot(v, state, |v| {
                let mut networks = self.networks.lock().unwrap();
                let scope_relai = self.read(|c| Ok(c.scopes[&v.scope].relai))?;
                network::tap(v, scope_relai).context("configuring VM networking")?;
                networks.insert(v.id.clone(), v.clone());
                Ok(())
            })?;
            checkpoint!("vm.booted");
            let mut io = None;
            if state.is_none() && !v.uefi {
                if v.job.init {
                    runtime::guest(v, Guest::Systemd).context("checking guest systemd")?;
                } else if detach {
                    runtime::guest(v, Guest::Launch(v.job.clone()))
                        .context("launching detached workload")?;
                } else {
                    io = Some(runtime::stream(v, &Guest::Foreground(v.job.clone()))?)
                }
            }
            checkpoint!("vm.workload.started");
            v.resume = false;
            v.pending = false;
            self.transaction(|c| {
                ensure!(
                    !c.instances
                        .values()
                        .any(|x| x.id != v.id && x.running && x.uid == v.uid),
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
                v.backend.exe(),
                v.cpus,
                v.memory,
                diagnostic(e)
            );
            self.stop_runtime(v)
                .with_context(|| format!("cleanup failed after startup error: {e:#}"))?;
        }
        result.with_context(|| format!("starting {} VM {}", v.backend.exe(), v.id))
    }
    fn stop_runtime(&self, v: &Vm) -> Result<()> {
        let mut networks = self.networks.lock().unwrap();
        if let Err(e) = runtime::stop(v) {
            let mut db = self.db.lock().unwrap();
            if let Some(entry) = db.current.instances.get_mut(&v.id)
                && !entry.running
            {
                entry.cleanup_required = true;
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
                .filter_map(|v| Some((v.id.clone(), v.watch.clone()?)))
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
            let _guard = self.lock(vec![id.clone()]);
            // A concurrent stop/start can reuse both the unit name and UID.
            if let Some(mut v) = self.read(|c| Ok(c.instances.get(id).cloned()))?
                && v.watch.as_ref().is_some_and(|f| Arc::ptr_eq(f, watch))
                && let Err(e) = self.guest_exit(&mut v)
            {
                // Retry next pass without blocking cleanup of other exits.
                result = Err(e.context(format!("cleaning up {id}")));
            }
        }
        result
    }
    fn guest_exit(&self, v: &mut Vm) -> Result<()> {
        if !v.watch.as_ref().is_some_and(|w| w.reboot_requested()) {
            return self.finish_stop(v);
        }
        // Keep the catalog entry running and the VM locked across the cold
        // boot. A foreground session ends with its guest, so resume detached.
        self.stop_runtime(v)?;
        if let Err(e) = self.start(v, None, true) {
            self.finish_stop(v)?;
            return Err(e.context("guest reboot failed"));
        }
        Ok(())
    }
    fn finish_stop(&self, v: &mut Vm) -> Result<()> {
        self.stop_runtime(v)?;
        v.mark_stopped();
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
    checkpoint!("recovery.loaded");
    let mut changed = false;
    let mut identities = BTreeSet::new();
    for v in db.instances.values_mut().filter(|v| !v.frozen) {
        if v.running && (v.detached || v.job.tty) && !v.pending {
            match runtime::recover(v) {
                Ok(()) if identities.insert(v.uid) => {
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
            if v.running {
                if runtime::pid(v)? != 0 {
                    return Err(e.context(format!("stopping unrecovered VM {}", v.id)));
                }
                v.mark_stopped();
                changed = true;
            }
            eprintln!("pasivd: VM={} cleanup required: {}", v.id, diagnostic(&e));
            v.cleanup_required = true;
            continue;
        }
        changed |= v.running || v.uid != 0 || v.pending;
        v.mark_stopped();
    }
    db.instances.retain(|_, v| !v.pending || v.cleanup_required);
    // A crash can separate a network change from its catalog commit.
    for (name, scope) in &db.scopes {
        if scope.relai {
            network::publish_scope(name, &scope.relai_config)?;
        }
    }
    let mut networks = BTreeMap::new();
    for v in db.instances.values().filter(|v| v.running) {
        network::configure(v, db.scopes[&v.scope].relai)?;
        networks.insert(v.id.clone(), v.clone());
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

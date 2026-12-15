//! Each connection carries exactly one authorized operation. Guest streams are
//! passed through only after the broker has sent the initial guest request.
use super::*;
use crate::catalog::*;
use std::collections::BTreeSet;
use std::os::{
    fd::{AsRawFd, FromRawFd},
    unix::{fs::PermissionsExt, net::UnixListener},
};
use std::sync::{Arc, Condvar};

struct Server {
    db: Mutex<Catalog>,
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
        let mut next = db.clone();
        let value = f(&mut next)?;
        let published = next.commit()?;
        *db = next;
        Ok((value, published))
    }
    fn read<T>(&self, f: impl FnOnce(&Catalog) -> Result<T>) -> Result<T> {
        f(&self.db.lock().unwrap())
    }
}
struct Stage(PathBuf, bool);
impl Stage {
    fn new() -> Result<Self> {
        let path = root().join(random(12)?);
        fs::create_dir(&path)?;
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
fn reply(s: &UnixStream, value: Value) -> Result<()> {
    send(s, &json!({"ok":value}))
}
fn relay(s: &UnixStream, r: BufReader<&UnixStream>, mut guest: UnixStream) -> Result<()> {
    guest.set_read_timeout(None)?;
    guest.set_write_timeout(None)?;
    let mut input = guest.try_clone()?;
    let mut r = std::io::Cursor::new(r.buffer().to_vec()).chain(s.try_clone()?);
    thread::Builder::new().spawn(move || {
        let _ = std::io::copy(&mut r, &mut input);
        let _ = input.shutdown(std::net::Shutdown::Both);
    })?;
    send(s, &json!({"stream":true}))?;
    let _ = std::io::copy(&mut guest, &mut &*s);
    let _ = s.shutdown(std::net::Shutdown::Both);
    Ok(())
}
fn inspect(v: &Vm, c: &Catalog) -> Result<Value> {
    let mut val = json!(v);
    let mut addresses = json!(network::addresses(v));
    if v.uefi {
        // The guest chooses its own SLAAC interface identifier.
        addresses[2] = Value::Null;
    }
    val["addresses"] = addresses;
    val["ipv6_prefix"] = json!(network::prefix(v.slot));
    val["effective_online"] = json!(v.running && v.online && !c.scopes[&v.scope].offline);
    let disk = v.dir().join("disk").metadata()?;
    val["disk_bytes"] = json!(disk.blocks() * 512);
    val["disk_capacity_bytes"] = json!(disk.len());
    Ok(val)
}
impl Server {
    fn handle(&self, s: &UnixStream, local: bool) -> Result<()> {
        let mut r = BufReader::new(s);
        let q: Request = recv(&mut r)?;
        if matches!(q.op, Op::Login) {
            if let Some(token) = &q.token {
                let (user, expiry) =
                    auth::oidc(token).map_err(|_| anyhow::anyhow!("invalid OIDC token"))?;
                return reply(s, json!({"user":user, "exp":expiry}));
            }
            let issuer = env::var("PASIV_ISSUER").context("OIDC login is disabled")?;
            let audience = env::var("PASIV_AUDIENCE")?;
            let client_id = env::var("PASIV_CLIENT_ID").unwrap_or_else(|_| audience.clone());
            return reply(
                s,
                json!({"issuer":issuer,"client_id":client_id,"audience":audience}),
            );
        }
        let user = auth::user(&q, local)?;
        let a = self.db.lock().unwrap().access(&q, user)?;
        let sid = &a.scope;
        let value = match &q.op {
            Op::Login | Op::Logout => bail!(DENIED),
            Op::Image(ImageOp::Import { .. }) => self.import(r, &q.op, &a)?,
            Op::Image(ImageOp::Delete { image }) => {
                let (id, published) = self.publish(|c| a.delete_image(c, image))?;
                let _guard = self.lock(vec![id.clone()]);
                published.remove(root().join(id))?;
                Value::Null
            }
            Op::Image(ImageOp::Export { image, .. }) => {
                let (mut file, raw) = self.read(|c| {
                    let i = a.image(c, Some(image))?;
                    let path = root()
                        .join(&i.id)
                        .join(if i.raw { "disk" } else { "archive" });
                    Ok((File::open(path)?, i.raw))
                })?;
                send(s, &json!({"bytes":file.metadata()?.len(), "raw":raw}))?;
                std::io::copy(&mut file, &mut &*s)?;
                return Ok(());
            }
            Op::Image(ImageOp::List) => self.read(|c| {
                let items = c
                    .images
                    .values()
                    .filter(|i| a.visible(i))
                    .map(|i| {
                        json!({
                          "id":i.id,"name":i.name,
                          "digest":i.digest,"public":i.public,"raw":i.raw,
                          "fs":(!i.raw).then_some(i.fs)
                        })
                    })
                    .collect();
                Ok(Value::Array(items))
            })?,
            Op::Scope(ScopeOp::Network { mode }) => {
                a.human()?;
                self.connectivity(sid, None, *mode)?
            }
            Op::Key(KeyOp::List) | Op::Scope(ScopeOp::List) => self.read(|c| a.list(c, &q.op))?,
            Op::Key(_) | Op::Scope(_) | Op::Image(_) => self.transaction(|c| a.manage(c, &q.op))?,
            Op::List | Op::Snapshot(SnapOp::List) => self.read(|c| {
                let m = if matches!(q.op, Op::List) {
                    &c.vms
                } else {
                    &c.snaps
                };
                let items = m
                    .values()
                    .filter(|v| v.scope == *sid && !v.pending)
                    .map(|v| {
                        json!({
                        "name":v.name, "id":v.id, "running":v.running,
                        "backend":v.backend, "memory_snapshot":v.resume
                        })
                    })
                    .collect();
                Ok(Value::Array(items))
            })?,
            Op::Metrics { vm: None } => {
                a.human()?;
                metrics::sample(None)?
            }
            Op::Snapshot(SnapOp::Delete { snapshot }) => {
                let snap = self.read(|c| a.vm(&c.snaps, snapshot))?;
                let _guard = self.lock(vec![snap.id.clone()]);
                let ((), published) = self.publish(|c| {
                    c.snaps.remove(&snap.id).context(DENIED)?;
                    Ok(())
                })?;
                published.remove(snap.dir())?;
                Value::Null
            }
            Op::Run { .. } => return self.launch(s, r, &q.op, &a),
            Op::Restore { snapshot, name: n } => {
                let mut v = self.read(|c| a.vm(&c.snaps, snapshot))?;
                let src = v.id.clone();
                v.name = n.clone();
                return self.create(v, src, true, s, r);
            }
            _ => return self.vm_op(s, r, q, a),
        };
        reply(s, value)
    }
    fn import(&self, mut r: BufReader<&UnixStream>, op: &Op, a: &Access) -> Result<Value> {
        let Op::Image(ImageOp::Import {
            name: n,
            public,
            digest,
            source,
            raw,
            fs,
            client_pull,
        }) = op
        else {
            unreachable!()
        };
        let sid = &a.scope;

        name(n)?;
        let fetch = server_fetch(source, *raw, *client_pull)?;
        if *public || fetch {
            a.human()?;
        }
        ensure!(
            !*raw || fs.is_none(),
            "--fs is only available for OCI imports"
        );
        let root_fs = fs.unwrap_or_default();
        let mut d = Stage::new()?;
        if fetch {
            let slot = {
                let mut db = self.db.lock().unwrap();
                let slot = db.free_slot()?;
                db.downloads.insert(slot);
                slot
            };
            let result = images::fetch(&d.0, &d.id(), slot, source);
            self.db.lock().unwrap().downloads.remove(&slot);
            result?;
        }
        let (hash, job) = if *raw {
            if fetch {
                let path = d.0.join("archive");
                let input = File::open(&path)?;
                fs::remove_file(path)?;
                let size = input.metadata()?.len();
                images::import_raw(&d.0, input, size)?
            } else {
                let size = recv(&mut r)?;
                images::import_raw(&d.0, r, size)?
            }
        } else {
            if !fetch {
                // A local filename is meaningful only to the client.
                let mut archive = File::create_new(d.0.join("archive"))?;
                let size: u64 = recv(&mut r)?;
                ensure!(
                    std::io::copy(&mut r.take(size), &mut archive)? == size,
                    "short archive"
                );
                archive.sync_all()?;
            }
            images::import(&d.0, root_fs)?
        };
        File::open(d.0.join("disk"))?.sync_all()?;
        File::open(&d.0)?.sync_all()?;
        ensure!(
            digest.as_ref().is_none_or(|x| x == &hash),
            "digest mismatch"
        );
        let i = Image {
            id: d.id(),
            name: n.clone(),
            scope: sid.clone(),
            public: *public,
            raw: *raw,
            fs: root_fs,
            shares: vec![],
            digest: hash,
            job,
        };
        let ((), published) = self.publish(|c| {
            for old in c
                .images
                .values_mut()
                .filter(|x| x.name == *n && x.public == *public && (*public || x.scope == *sid))
            {
                old.name.clear()
            }
            if *public && c.public.is_none() {
                c.public = Some(i.id.clone())
            }
            c.images.insert(i.id.clone(), i.clone());
            Ok(())
        })?;
        d.1 = true;
        published.finish()?;
        Ok(json!({"digest":i.digest,"id":i.id}))
    }
    fn connectivity(&self, scope: &str, id: Option<&str>, mode: Mode) -> Result<Value> {
        let mut current = self.db.lock().unwrap();
        let mut next = current.clone();
        let online = mode == Mode::Online;
        if let Some(id) = id {
            next.vms.get_mut(id).context(DENIED)?.online = online;
        } else {
            next.scopes.get_mut(scope).context(DENIED)?.offline = !online;
        }
        let apply = |c: &Catalog| {
            let links = c
                .vms
                .values()
                .filter(|v| v.scope == scope && v.running && id.is_none_or(|id| id == v.id));
            network::gates(links.map(|v| (v, v.online && !c.scopes[scope].offline)))
        };
        apply(&next)?;
        let published = match next.commit() {
            Ok(published) => published,
            Err(e) => {
                apply(&current)?;
                return Err(e);
            }
        };
        let affected: Vec<_> = next
            .vms
            .values()
            .filter(|v| v.scope == scope && v.running && id.is_none_or(|id| id == v.id))
            .map(|v| v.id.clone())
            .collect();
        *current = next;
        drop(current);
        // Enforce the policy even if a guest is unresponsive. Never wait for
        // guest I/O with the catalog locked. Re-read after concurrent toggles.
        let mut result = Ok(());
        for vm in affected {
            // Single-VM operations already hold this lease in vm_op.
            let _guard = id.is_none().then(|| self.lock(vec![vm.clone()]));
            if let Some((v, up)) = self.read(|c| {
                Ok(c.vms
                    .get(&vm)
                    .filter(|v| v.running)
                    .map(|v| (v.clone(), v.online && !c.scopes[scope].offline)))
            })? {
                result = result.and(network::routes(&v, up));
            }
        }
        result.context("network policy applied but route update failed")?;
        published.finish()?;
        Ok(json!({"offline":!online}))
    }
    fn launch(&self, s: &UnixStream, r: BufReader<&UnixStream>, op: &Op, a: &Access) -> Result<()> {
        let Op::Run {
            name: n,
            image,
            backend,
            uefi,
            initrd,
            cpus,
            memory,
            max_memory,
            balloon,
            offline,
            systemd,
            detach,
            tty,
            command,
        } = op
        else {
            unreachable!()
        };
        const MAX_MIB: u64 = 1 << 20;
        const SLOT_MIB: u64 = 128;
        let max = match max_memory {
            Some(mib) => *mib,
            None if *uefi => *memory,
            None => {
                let total = fs::read_to_string("/proc/meminfo")?
                    .lines()
                    .find_map(|line| line.strip_prefix("MemTotal:"))
                    .and_then(|value| value.split_whitespace().next())
                    .context("missing host MemTotal")?
                    .parse::<u64>()?
                    / 1024;
                let growth = total.min(MAX_MIB).saturating_sub(*memory);
                memory + growth / SLOT_MIB * SLOT_MIB
            }
        };
        ensure!(
            (128..=MAX_MIB).contains(memory)
                && (*memory..=MAX_MIB).contains(&max)
                && *cpus > 0
                && *cpus <= 128,
            "invalid machine size"
        );
        ensure!(
            (max - *memory).is_multiple_of(SLOT_MIB),
            "max-memory minus memory must be a multiple of {SLOT_MIB} MiB"
        );
        let i = self.read(|c| Ok(a.image(c, image.as_deref())?.clone()))?;
        if *uefi {
            ensure!(
                i.raw && *backend == Backend::CloudHypervisor,
                "UEFI requires a raw image and Cloud Hypervisor"
            );
            ensure!(
                !*systemd && !*tty && command.is_empty(),
                "UEFI does not support --systemd, a terminal or a workload"
            );
            ensure!(!*balloon && max == *memory, "UEFI requires fixed memory");
        }
        let mut job = if *initrd {
            ensure!(
                !*uefi && !*systemd,
                "--initrd conflicts with --uefi and --systemd"
            );
            Job {
                args: if *detach {
                    vec![]
                } else {
                    vec!["/bin/sh".into()]
                },
                env: vec!["PATH=/bin".into(), "HOME=/".into()],
                ..Job::default()
            }
        } else {
            i.job
        };
        if !command.is_empty() {
            job.args = command.clone()
        }
        job.tty = *tty;
        job.init = *systemd;
        let v = Vm {
            scope: a.scope.clone(),
            name: n.clone(),
            digest: i.digest,
            backend: *backend,
            uefi: *uefi,
            initrd: *initrd,
            cpus: *cpus,
            memory: *memory,
            target: *memory,
            max,
            balloon: balloon.then_some(0),
            online: !*offline,
            job,
            ..Vm::default()
        };
        self.create(v, i.id, *detach || *systemd || *uefi, s, r)
    }
    fn vm_op(
        &self,
        s: &UnixStream,
        r: BufReader<&UnixStream>,
        q: Request,
        a: Access,
    ) -> Result<()> {
        let sid = &a.scope;
        let reference = match &q.op {
            Op::Trim { vm }
            | Op::Inspect { vm }
            | Op::Start { vm }
            | Op::Stop { vm, .. }
            | Op::Kill { vm }
            | Op::Delete { vm }
            | Op::Network { vm, .. }
            | Op::Attach { vm, .. }
            | Op::Detach { vm }
            | Op::Tunnel { vm, .. }
            | Op::Exec { vm, .. }
            | Op::Fork { vm, .. }
            | Op::Snapshot(SnapOp::Create { vm, .. })
            | Op::Metrics { vm: Some(vm) }
            | Op::Resize { vm, .. } => vm,
            _ => bail!(DENIED),
        };
        let id = self.read(|c| Ok(a.vm(&c.vms, reference)?.id))?;
        let mut locks = vec![id.clone()];
        if let Op::Attach { disk, .. } = &q.op {
            locks.push(self.read(|c| Ok(a.vm(&c.vms, disk)?.id))?)
        }
        let guard = self.lock(locks);
        let mut v = self.read(|c| a.vm(&c.vms, &id))?;
        if v.uefi
            && matches!(
                q.op,
                Op::Exec { .. }
                    | Op::Trim { .. }
                    | Op::Resize { .. }
                    | Op::Fork { .. }
                    | Op::Snapshot(_)
            )
        {
            bail!("operation unsupported for UEFI guests");
        }
        let value = match &q.op {
            Op::Trim { .. } => {
                ensure!(v.running, "VM stopped");
                runtime::verify(&v)?;
                runtime::guest(&v, Guest::Trim)?;
                self.read(|c| inspect(&v, c))?
            }
            Op::Inspect { .. } => self.read(|c| inspect(&v, c))?,
            Op::Metrics { .. } => metrics::sample(Some(&v))?,
            Op::Start { .. } => {
                ensure!(!v.running, "already running");
                self.read(|c| c.free(&id))?;
                self.start(&mut v, None, true)?;
                json!(v.id)
            }
            Op::Stop { timeout, .. } if v.running => {
                let watch = v.watch.as_ref().context("missing VMM watch")?;
                let request = runtime::request_poweroff(&v, watch);
                // An exit racing the request is already a successful stop.
                if let Err(e) = &request
                    && !watch.wait_exit(Duration::ZERO)?
                {
                    bail!("cannot request shutdown: {e:#}. Use pasiv kill for immediate poweroff");
                }
                // Do not block kill, inspect, or the exit monitor during shutdown.
                drop(guard);
                ensure!(
                    watch.wait_exit(Duration::from_secs(timeout.get().into()))?,
                    "shutdown timed out. Use pasiv kill for immediate poweroff"
                );
                let _guard = self.lock(vec![id.clone()]);
                // The monitor or a concurrent kill may already have cleaned up
                // this VM. Never touch a subsequent boot with the same ID.
                if let Some(mut live) = self.read(|c| Ok(c.vms.get(&id).cloned()))?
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
            Op::Delete { .. } => {
                ensure!(!v.running, "stop VM first");
                let ((), published) = self.publish(|c| {
                    c.free(&id)?;
                    c.vms.remove(&id);
                    Ok(())
                })?;
                published.remove(v.dir())?;
                Value::Null
            }
            Op::Tunnel {
                port, udp, stdio, ..
            } => {
                ensure!(v.running, "VM stopped");
                let socket = network::tunnel(&v, port.get(), *udp)?;
                drop(guard);
                send(s, &json!({"tunnel":true}))?;
                // After the handshake, a failure must never inject JSON into the payload.
                let result = if *udp {
                    tunnel::udp(r, socket.into(), *stdio)
                } else {
                    tunnel::tcp(r, socket.into())
                };
                if let Err(e) = result {
                    eprintln!("pasivd: tunnel: {e}");
                }
                return Ok(());
            }
            Op::Exec { command, tty, .. } => {
                ensure!(v.running, "VM stopped");
                runtime::verify(&v)?;
                let mut job = v.job.clone();
                job.args = command.clone();
                job.tty = *tty;
                job.init = false;
                let stream = runtime::stream(&v, &Guest::Run(job))?;
                drop(guard);
                return relay(s, r, stream);
            }
            Op::Attach { disk, .. } => self.transaction(|c| {
                let donor = a.vm(&c.vms, disk)?;
                ensure!(
                    !donor.running && !v.running && v.id != donor.id && v.attached.is_none(),
                    "attachment requires distinct stopped VMs"
                );
                c.free(&donor.id)?;
                c.vms.get_mut(&id).unwrap().attached = Some(donor.id);
                Ok(Value::Null)
            })?,
            Op::Detach { .. } => self.transaction(|c| {
                ensure!(!v.running, "stop VM first");
                c.vms.get_mut(&id).unwrap().attached = None;
                Ok(Value::Null)
            })?,
            Op::Network { mode, .. } => self.connectivity(sid, Some(&id), *mode)?,
            Op::Resize { mib, balloon, .. } => {
                ensure!(v.running, "VM stopped");
                runtime::verify(&v)?;
                // A cold boot still needs to reapply a saved non-boot target.
                // Only deduplicate requests against a verified live VM here.
                if !balloon && v.max > v.memory && v.target == *mib {
                    return reply(s, Value::Null);
                }
                runtime::resize(&v, *mib, *balloon)?;
                let result = self.publish(|c| {
                    let v = c.vms.get_mut(&id).unwrap();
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
            Op::Fork { name: n, disk, .. } | Op::Snapshot(SnapOp::Create { name: n, disk, .. }) => {
                name(n)?;
                ensure!(v.running, "VM stopped");
                let mut d = Stage::new()?;
                runtime::snapshot(&v, &d.0, !disk)?;
                v.id = d.id();
                v.name = n.clone();
                v.resume = !*disk;
                v.mark_stopped();
                if matches!(q.op, Op::Fork { .. }) {
                    drop(guard);
                    return self.create(v, d.id(), true, s, r);
                }
                let ((), published) = self.publish(|c| {
                    ensure!(
                        !c.snaps.values().any(|x| x.scope == *sid && x.name == *n),
                        "snapshot exists"
                    );
                    c.snaps.insert(v.id.clone(), v.clone());
                    Ok(())
                })?;
                d.1 = true;
                published.finish()?;
                json!(v.id)
            }
            _ => bail!(DENIED),
        };
        reply(s, value)
    }
    fn create(
        &self,
        mut v: Vm,
        source_id: String,
        detach: bool,
        s: &UnixStream,
        r: BufReader<&UnixStream>,
    ) -> Result<()> {
        name(&v.name)?;
        let mut d = Stage::new()?;
        v.id = d.id();
        v.pending = true;
        let guard = self.lock(vec![v.id.clone()]);
        // Keep the source alive through disk cloning and any state restore.
        let src = root().join(&source_id);
        let source = self.lock(vec![source_id]);
        runtime::clone_file(&src.join("disk"), &d.0.join("disk"), 0o600)?;
        let _state_guard = v.resume.then_some(source);
        let ((), published) = self.publish(|c| {
            ensure!(
                !c.vms
                    .values()
                    .any(|x| x.scope == v.scope && x.name == v.name),
                "VM exists"
            );
            v.slot = c.free_slot()?;
            c.vms.insert(v.id.clone(), v.clone());
            Ok(())
        })?;
        d.1 = true;
        let start = || {
            published.finish()?;
            checkpoint!("vm.pending");
            let state = src.join("state");
            let resume = v.resume;
            self.start(&mut v, resume.then_some(state.as_path()), detach)
        };
        let stream = match start() {
            Ok(x) => x,
            Err(e) => {
                let ((), removed) = self.publish(|c| {
                    c.vms.remove(&v.id);
                    Ok(())
                })?;
                removed.remove(v.dir())?;
                return Err(e);
            }
        };
        drop(guard);
        if let Some(io) = stream {
            let res = relay(s, r, io);
            let _guard = self.lock(vec![v.id.clone()]);
            if let Some(mut live) = self.read(|c| Ok(c.vms.get(&v.id).cloned()))?
                && live.running
                && !live.detached
                && !live.watch.as_ref().is_some_and(|w| w.powering_off())
            {
                let _ = runtime::guest(&live, Guest::Sync);
                self.guest_exit(&mut live)?;
            }
            res
        } else {
            reply(s, json!(v.id))
        }
    }
    fn start(&self, v: &mut Vm, state: Option<&Path>, detach: bool) -> Result<Option<UnixStream>> {
        let result = (|| {
            v.detached = detach;
            let online = self.read(|c| Ok(v.online && !c.scopes[&v.scope].offline))?;
            runtime::boot(v, state, online)?;
            checkpoint!("vm.booted");
            let mut io = None;
            if state.is_none() && !v.uefi {
                if v.job.init {
                    runtime::guest(v, Guest::Systemd)?;
                } else if !v.job.args.is_empty() {
                    if detach {
                        runtime::guest(v, Guest::Launch(v.job.clone()))?;
                    } else {
                        io = Some(runtime::stream(v, &Guest::Run(v.job.clone()))?)
                    }
                } else {
                    ensure!(detach, "no workload specified")
                }
            }
            v.resume = false;
            v.pending = false;
            self.transaction(|c| {
                ensure!(
                    !c.vms
                        .values()
                        .any(|x| x.id != v.id && x.running && x.uid == v.uid),
                    "duplicate VMM identity"
                );
                let up = v.online && !c.scopes[&v.scope].offline;
                if up != online {
                    network::routes(v, up)?;
                }
                network::gates([(&*v, up)])?;
                c.vms.insert(v.id.clone(), v.clone());
                Ok(())
            })?;
            Ok(io)
        })();
        if result.is_err() {
            runtime::stop(v)?;
        }
        result
    }
    fn monitor(&self) -> Result<()> {
        let watches = self.read(|c| {
            Ok(c.vms
                .values()
                .filter_map(|v| Some((v.id.clone(), v.watch.clone()?)))
                .collect::<Vec<_>>())
        })?;
        let mut fds: Vec<_> = watches
            .iter()
            .map(|(_, watch)| libc::pollfd {
                fd: watch.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // Refresh the set periodically to include newly started VMs.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 1000) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut result = Ok(());
        for ((id, watch), fd) in watches.into_iter().zip(fds) {
            if fd.revents == 0 {
                continue;
            }
            let _guard = self.lock(vec![id.clone()]);
            // A concurrent stop/start can reuse both the unit name and UID.
            if let Some(mut v) = self.read(|c| Ok(c.vms.get(&id).cloned()))?
                && v.watch.as_ref().is_some_and(|f| Arc::ptr_eq(f, &watch))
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
        runtime::stop(v)?;
        if let Err(e) = self.start(v, None, true) {
            self.finish_stop(v)?;
            return Err(e.context("guest reboot failed"));
        }
        Ok(())
    }
    fn finish_stop(&self, v: &mut Vm) -> Result<()> {
        runtime::stop(v)?;
        v.mark_stopped();
        self.transaction(|c| {
            c.vms.insert(v.id.clone(), v.clone());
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
pub fn serve() -> Result<()> {
    let kvm = File::open("/dev/kvm")?;
    ensure!(
        unsafe { libc::ioctl(kvm.as_raw_fd(), 0xae00) } == 12,
        "KVM required"
    );
    #[cfg(feature = "fault-injection")]
    crate::faults::ready()?;
    fs::create_dir_all(root())?;
    fs::set_permissions(root(), fs::Permissions::from_mode(0o700))?;
    let lock = File::create(root().join("lock"))?;
    unsafe {
        cvt(libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB))?;
    }
    let path = root().join("catalog");
    let mut changed = !path.try_exists()?;
    let mut db: Catalog = if !changed {
        serde_json::from_slice(&fs::read(path)?)?
    } else {
        Catalog::default()
    };
    let mut identities = BTreeSet::new();
    for v in db.vms.values_mut() {
        if v.running && v.detached && !v.pending {
            match runtime::recover(v) {
                Ok(()) if identities.insert(v.uid) => continue,
                Ok(()) => eprintln!("pasiv: duplicate VMM identity for {}", v.id),
                Err(e) => eprintln!("pasiv: cannot recover {}: {e:#}", v.id),
            }
        }
        runtime::stop(v)?;
        changed |= v.running || v.uid != 0 || v.pending;
        v.mark_stopped();
    }
    db.vms.retain(|_, v| !v.pending);
    // A crash can separate a network change from its catalog commit.
    network::gates(
        db.vms
            .values()
            .filter(|v| v.running)
            .map(|v| (v, v.online && !db.scopes[&v.scope].offline)),
    )?;
    for v in db.vms.values().filter(|v| v.running) {
        if let Err(e) = network::routes(v, v.online && !db.scopes[&v.scope].offline) {
            eprintln!("pasivd: restoring routes for {}: {e}", v.id);
        }
    }
    // Make recovered removals durable before collecting abandoned disks.
    if changed {
        db.commit()?.finish()?;
    } else {
        File::open(root())?.sync_all()?;
    }
    for e in fs::read_dir(root())? {
        let e = e?;
        let id = e.file_name().to_string_lossy().to_string();
        if id.len() == 24
            && id.bytes().all(|b| b.is_ascii_hexdigit())
            && !db.images.contains_key(&id)
            && !db.vms.contains_key(&id)
            && !db.snaps.contains_key(&id)
        {
            if e.path().join("fetch").exists() {
                network::remove_fetch(&id)?;
            }
            fs::remove_dir_all(e.path())?;
        }
    }
    let server = Arc::new(Server {
        db: Mutex::new(db),
        busy: Mutex::default(),
        changed: Condvar::new(),
    });
    fs::create_dir_all(sockets())?;
    let _ = fs::remove_file(sockets().join("local"));
    let mut listeners = vec![(listener("api", None)?, false)];
    if let Ok(uid) = env::var("PASIV_LOCAL_UID") {
        listeners.push((listener("local", Some(uid.parse()?))?, true))
    }
    // The daemon never reads stdin. Reserve its low descriptor so even a
    // reduced soft limit can leave room to accept and reject one client.
    let reserve = Arc::new(Mutex::new(Some(unsafe {
        File::from_raw_fd(libc::STDIN_FILENO)
    })));
    for (l, local) in listeners {
        let server = server.clone();
        let reserve = reserve.clone();
        l.set_nonblocking(true)?;
        thread::Builder::new().spawn(move || {
            let mut poll = libc::pollfd {
                fd: l.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            loop {
                if unsafe { libc::poll(&mut poll, 1, -1) } < 0 {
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
                if let Err(e) = thread::Builder::new().spawn(move || {
                    if let Err(e) = server.handle(&conn, local) {
                        eprintln!("pasiv: {e:#}");
                        reject(&conn, &e);
                    }
                }) {
                    reject(&s, &e);
                }
            }
        })?;
    }
    loop {
        if let Err(e) = server.monitor() {
            eprintln!("pasiv: monitoring VMM exits: {e:#}");
            thread::sleep(Duration::from_secs(1));
        }
    }
}

fn reject(s: &UnixStream, error: &dyn std::fmt::Display) {
    // Closing a Unix stream with unread upload bytes resets the peer. Stop
    // new writes, drain queued bytes, and leave the error readable.
    let _ = s.shutdown(std::net::Shutdown::Read);
    let _ = std::io::copy(&mut &*s, &mut std::io::sink());
    let _ = send(s, &json!({"error":error.to_string()}));
}

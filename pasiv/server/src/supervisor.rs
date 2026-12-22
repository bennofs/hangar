//! One serialized command loop per VM, independent of the API listener.
use super::*;
use coordination::Request;
use runtime::pmem;
mod reconcile;
mod serial;

#[derive(Serialize)]
struct SerialData {
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
}

pub fn serve(id: &str) -> Result<()> {
    const IDLE: Duration = Duration::from_secs(5);
    let Some(mut vm): Option<Vm> = coordination::call(Request::Recover(id.into()))? else {
        return Ok(());
    };
    let startup_lock = if vm.state == "stopped" {
        let lock = File::open(vm.dir())?;
        lock.lock()?;
        fault_point!("lock.vm.startup");
        Some(lock)
    } else {
        None
    };
    if vm.dir().join("changes").try_exists()? && vm.state != "restoring" {
        let _guard = volumes::lock()?;
        volumes::recover(&mut vm)?;
    }
    capacity(&mut vm)?;
    vm.prune_checkpoints();
    if let Err(e) = vm.recover() {
        if vm.state == "restoring" {
            return Err(e);
        }
        eprintln!("recovery: {e:#}");
        if !vm.graceful {
            vm.shutdown()?;
        }
    }
    drop(startup_lock);
    let path = root().join(format!("{id}.sock"));
    let mut listener = bind(&path)?;
    let mut stopping = None;
    let mut pending: Option<Pending> = None;
    let mut exports: Vec<Worker<()>> = Vec::new();
    let mut idle = Instant::now();
    let mut config = None;
    let mut dirty = true;
    loop {
        if vm.state == "deleted" {
            break;
        }
        if config.is_none() {
            match coordination::watch(id) {
                Ok((watch, current)) => {
                    config = Some(watch);
                    vm.desired(current)?;
                    dirty = true;
                }
                Err(e) => eprintln!("watching {id}: {e:#}"),
            }
        }
        if dirty && config.is_some() && !vm.graceful {
            let busy = pending.is_some();
            blocking(&listener, &mut vm, |v| v.reconcile(busy, config.as_ref()))?;
            dirty = false;
        }
        if vm.state == "stopped"
            && let Some(s) = stopping.take()
        {
            let _ = reply(&s, Ok(vm.resource()));
        }
        let idle_ok = vm.is_idle()
            && exports.is_empty()
            && vm.live.owned == vm.machine.volumes
            && !vm.live.errors.contains_key("volumes");
        if !idle_ok {
            idle = Instant::now();
        }
        if idle_ok && idle.elapsed() >= IDLE {
            let _ = fs::remove_file(&path);
            drain_pending_commands(
                &listener,
                &mut vm,
                &mut stopping,
                &mut pending,
                &mut exports,
            )?;
            let current = global_vm(&db()?, id)?;
            if current.is_none_or(|v| {
                v.state == "stopped"
                    && v.live.owned == v.machine.volumes
                    && v.generation == vm.generation
            }) {
                break;
            }
            listener = bind(&path)?;
            config = None;
            idle = Instant::now();
            continue;
        }
        let active = vm.live.observed.running
            && vm.cpu_weight != 0
            && vm.state != "paused"
            && pending.is_none();
        let retry = config.is_none()
            || active && !vm.live.errors.is_empty()
            || vm.live.errors.contains_key("volumes");
        let mut timeout = idle_ok.then(|| IDLE.saturating_sub(idle.elapsed()));
        if retry
            || (active
                && !vm.graceful
                && (vm.live.report.is_some()
                    || vm.live.observed.plugged_mib != Some(runtime::memory::target_mib(&vm))
                    || vm.live.balloon_pending
                    || vm.live.observed.balloon_mib != Some(vm.machine.balloon_mib)))
        {
            timeout = Some(Duration::from_secs(1));
        }
        let mut fds = vec![poll::readable(&listener)];
        let config_fd = config.as_ref().map(|watch| {
            fds.push(poll::readable(&watch.socket));
            fds.len() - 1
        });
        let mut exit = None;
        let mut gate = None;
        if pending.is_none()
            && let Some(w) = &vm.live.watch
        {
            fds.push(poll::readable(&w.pidfd));
            if active {
                if !vm.graceful
                    && let Some(s) = &w.oom
                {
                    fds.push(poll::readable(s));
                }
                if !vm.graceful
                    && vm.live.observed.exit.is_none()
                    && let Some(s) = &w.exit
                {
                    exit = Some(fds.len());
                    fds.push(if let Some(report) = &vm.live.report {
                        poll::readable(&report.peer)
                    } else {
                        poll::readable(s)
                    });
                }
                if vm.live.gate.is_none() {
                    vm.live.gate = Some(pmem::watch(&vm)?);
                }
                gate = Some(fds.len());
                fds.push(poll::readable(vm.live.gate.as_ref().unwrap()));
            }
        }
        let snapshot = pending.as_ref().map(|p| {
            if let Some(w) = &p.worker {
                fds.push(poll::readable(&w.signal));
                Some(fds.len() - 1)
            } else {
                timeout = Some(Duration::ZERO);
                None
            }
        });
        let first_export = fds.len();
        for w in &exports {
            fds.push(poll::readable(&w.signal));
        }
        if vm.graceful && !vm.live.observed.running
            || vm.live.observed.exit.is_some() && active && !vm.graceful
        {
            timeout = Some(Duration::ZERO);
        }
        let timed_out = poll::poll(&mut fds, timeout)? == 0;
        let ready = |i: usize| !fds[i].revents().is_empty();
        let command = ready(0);
        let changed = config_fd.is_some_and(ready);
        let reported = exit.is_some_and(ready);
        let requested = gate.is_some_and(ready);
        let captured = snapshot.is_some_and(|i| i.is_none_or(ready));
        let done = (first_export..fds.len()).map(ready).collect::<Vec<_>>();
        drop(fds);
        for (i, _) in done.iter().enumerate().rev().filter(|(_, done)| **done) {
            exports.swap_remove(i).join()?;
        }
        if captured {
            pending.take().unwrap().finish(&mut vm);
            dirty = true;
        }
        if changed || (timed_out && retry) {
            config = None;
        }
        if requested {
            vm.live.gate = None;
        }
        if reported {
            vm.receive_exit()?;
        } else if vm
            .live
            .report
            .as_ref()
            .is_some_and(runtime::ExitReport::expired)
        {
            vm.live.report = None;
        }
        let incoming = if command {
            let (s, _) = listener.accept()?;
            receive(&s, &vm)?.map(|req| (s, req))
        } else {
            None
        };
        if incoming.is_some() {
            idle = Instant::now();
            config = None;
        }
        if incoming.is_some() || (pending.is_none() && vm.state != "stopped") {
            blocking(&listener, &mut vm, |vm| {
                if let Some((s, req)) = incoming {
                    handle_connection(s, req, vm, &mut stopping, &mut pending, &mut exports)?;
                }
                if pending.is_none()
                    && vm.state != "deleted"
                    && let Err(e) = vm.tick(&mut pending)
                {
                    eprintln!("monitor: {e:#}");
                    if !vm.graceful {
                        vm.shutdown()?;
                    }
                }
                Ok(())
            })?;
        }
    }
    if vm.state == "stopped" {
        let _ = coordination::call::<()>(Request::Idle(id.into()));
    }
    let _ = fs::remove_file(path);
    for worker in exports {
        worker.join()?;
    }
    Ok(())
}

// A single worker owns mutations. Serve serial reads from the shared ring
// while it waits on guest I/O. Reject conflicts without blocking later reads.
fn blocking(
    listener: &UnixListener,
    vm: &mut Vm,
    job: impl FnOnce(&mut Vm) -> Result<()> + Send,
) -> Result<()> {
    let console = vm.clone();
    let (signal, sender) = UnixStream::pair()?;
    thread::scope(|scope| {
        let worker = thread::Builder::new().spawn_scoped(scope, move || {
            let _notify = sender;
            job(vm)
        })?;
        // Let short jobs (including startup reconciliation) finish before
        // accepting a connection. Pay this grace period only once, so probes
        // and conflicts cannot delay each subsequent serial read.
        let mut fds = [poll::readable(&signal), poll::readable(listener)];
        poll::poll(&mut fds[..1], Some(Duration::from_millis(20)))?;
        while fds[0].revents().is_empty() {
            poll::poll(&mut fds, None)?;
            if !fds[0].revents().is_empty() {
                break;
            }
            let (s, _) = listener.accept()?;
            if receive(&s, &console)?.is_some() {
                let _ = reply(&s, Err(anyhow::anyhow!("VM is busy")));
            }
        }
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("VM worker failed"))?
    })
}

struct Worker<T> {
    signal: UnixStream,
    handle: thread::JoinHandle<T>,
}
impl<T: Send + 'static> Worker<T> {
    fn spawn(work: impl FnOnce() -> T + Send + 'static) -> Result<Self> {
        let (signal, sender) = UnixStream::pair()?;
        let handle = thread::Builder::new().spawn(move || {
            let _notify = sender;
            work()
        })?;
        Ok(Self { signal, handle })
    }
    fn join(self) -> Result<T> {
        self.handle
            .join()
            .map_err(|_| anyhow::anyhow!("worker failed"))
    }
}

fn receive(s: &UnixStream, v: &Vm) -> Result<Option<VmCommand>> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let Ok(req) = recv_limited::<VmRequest>(&mut BufReader::new(s), 64 << 20) else {
        return Ok(None);
    };
    if req.vm != v.id || req.namespace != v.namespace {
        let _ = reply(s, Err(anyhow::anyhow!("unknown VM")));
    } else if matches!(req.command, VmCommand::Control(SupervisorOp::Serial {})) {
        match serial::read(v) {
            Ok(data) => {
                let _ = send(s, &SerialData { data });
            }
            Err(e) => {
                let _ = reply(s, Err(e));
            }
        }
    } else {
        return Ok(Some(req.command));
    }
    Ok(None)
}

fn drain_pending_commands(
    listener: &UnixListener,
    vm: &mut Vm,
    stopping: &mut Option<UnixStream>,
    pending: &mut Option<Pending>,
    exports: &mut Vec<Worker<()>>,
) -> Result<()> {
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false)?;
                if let Some(req) = receive(&s, vm)? {
                    handle_connection(s, req, vm, stopping, pending, exports)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn handle_connection(
    s: UnixStream,
    r: VmCommand,
    vm: &mut Vm,
    stopping: &mut Option<UnixStream>,
    pending: &mut Option<Pending>,
    exports: &mut Vec<Worker<()>>,
) -> Result<()> {
    match vm.handle(r, pending.is_some()) {
        Ok(Response::Immediate(value)) => {
            let _ = reply(&s, Ok(value));
        }
        Ok(Response::Stopping) => *stopping = Some(s),
        Ok(Response::Captured(worker)) => {
            let _ = send(&s, &json!({"type":"captured"}));
            *pending = Some(Pending {
                worker,
                client: Some(s),
            });
        }
        Ok(Response::Export(snapshot)) => match start_export(&s, snapshot) {
            Ok(worker) => exports.push(worker),
            Err(e) => {
                let _ = reply(&s, Err(e));
            }
        },
        Err(e) => {
            if !vm.graceful
                && !matches!(
                    vm.state.as_str(),
                    "stopped" | "running" | "paused" | "deleted"
                )
            {
                vm.recover()?;
            }
            let _ = reply(&s, Err(e));
        }
    }
    Ok(())
}

enum Response {
    Immediate(Value),
    Stopping,
    Captured(Option<SnapshotWorker>),
    Export(export::Snapshot),
}

fn start_export(s: &UnixStream, snapshot: export::Snapshot) -> Result<Worker<()>> {
    let output = s.try_clone()?;
    output.set_write_timeout(Some(Duration::from_secs(60)))?;
    Worker::spawn(move || {
        if let Err(e) = snapshot.stream(&output) {
            let _ = reply(&output, Err(e));
        }
    })
}

pub fn host_capacity() -> Result<(u16, u64)> {
    let cpus = thread::available_parallelism()?.get().try_into()?;
    let memory = fs::read_to_string("/proc/meminfo")?
        .split_whitespace()
        .nth(1)
        .context("MemTotal")?
        .parse::<u64>()?
        / 2048
        * 2;
    // Bound the size of each full RAM image in the repeated fault sweep.
    #[cfg(feature = "fault-injection")]
    let memory = match env::var("PASIV_TEST_MEMORY_MIB") {
        Ok(limit) => memory.min(limit.parse()?),
        Err(_) => memory,
    };
    Ok((cpus, memory))
}
pub(super) fn capacity(v: &mut Vm) -> Result<()> {
    (v.live.cpus, v.live.memory) = host_capacity()?;
    if v.mode() != BootMode::Initrd
        && v.machine.boot.backend == Backend::CloudHypervisor
        && v.machine.memory_mib != 0
    {
        v.live.memory = v.machine.memory_mib;
    }
    Ok(())
}
fn boot(v: &mut Vm, mode: BootMode, restore: bool) -> Result<()> {
    v.live.observed.active = Some(mode);
    // A temporary tools boot and the next disk boot can have different RAM.
    capacity(v)?;

    let start = if restore {
        Start::Restore(v.checkpoint.context("no checkpoint")?.dir(v).join("state"))
    } else {
        Start::Cold
    };
    v.live.observed.exit = None;
    let _ = fs::remove_file(v.dir().join("serial.log"));
    v.live.log.lock().unwrap().clear();
    serial::start(v)?;
    runtime::boot(v, &start)?;

    Ok(())
}

fn guest_link(v: &Vm, links: &BTreeMap<String, Link>) -> Result<()> {
    if v.machine.boot.interfaces == 0 || v.mode().firmware() {
        return Ok(());
    }
    let link = if v.machine.uplink != Access::None {
        Uplink::Host
    } else if links.contains_key("0") {
        Uplink::Peer
    } else if links.keys().any(|key| key.starts_with("0.")) {
        Uplink::Trunk
    } else {
        Uplink::Offline
    };
    runtime::guest(v, Guest::Uplink(link))?;
    Ok(())
}

fn launch(v: &Vm) -> Result<()> {
    if matches!(v.mode(), BootMode::Linux | BootMode::Exec) {
        runtime::guest(v, Guest::Ready)?;
    }
    Ok(())
}
impl Vm {
    // Publish the disk-only copy through the inactive slot. A failure leaves
    // the full checkpoint reachable until the slot commits.
    fn downgrade(&mut self) -> Result<()> {
        self.live.observed.saved_mode = None;
        self.live.observed.saved_devices.clear();
        self.checkpoint = if self.checkpoint.is_some() {
            let slot = self.next_slot();
            let dst = slot.dir(self);
            fs::create_dir(&dst)?;
            runtime::clone_storage(
                &self.checkpoint.context("missing checkpoint")?.dir(self),
                &dst,
            )?;
            fs::create_dir(dst.join("state"))?;
            Some(slot)
        } else {
            None
        };
        Ok(())
    }
}
// Only the command loop publishes a finished slot. The worker never saves
// its cloned VM, which would overwrite a concurrent resume or resize.
type SnapshotWorker = Worker<Result<()>>;
struct Pending {
    worker: Option<SnapshotWorker>,
    client: Option<UnixStream>,
}
impl Pending {
    fn finish(self, v: &mut Vm) {
        let full = self.worker.is_some();
        let result = self
            .worker
            .map_or(Ok(()), |worker| {
                worker
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("snapshot worker failed")))
            })
            .and_then(|_| v.publish_checkpoint(full))
            .map(|_| json!({"type":"done","vm":v.resource()}));
        if result.is_err() {
            v.prune_checkpoints();
        }
        if let Some(client) = self.client {
            let _ = reply(&client, result);
        } else if let Err(e) = result {
            eprintln!("guest checkpoint: {e:#}");
        }
    }
}
impl Vm {
    fn is_idle(&self) -> bool {
        self.state == "stopped" && !self.graceful
    }
    fn state(&mut self, state: &str) -> Result<()> {
        self.state = state.into();
        save(self)
    }
    fn stop(&mut self) -> Result<()> {
        self.graceful = true;
        self.state("stopping")?;
        self.request_poweroff()
    }
    fn request_poweroff(&mut self) -> Result<()> {
        if self.live.observed.running {
            if self
                .live
                .watch
                .as_ref()
                .is_some_and(|w| matches!(w.wait_exit(Duration::ZERO), Ok(true)))
            {
                self.live.observed.running = false;
            } else {
                self.live.poweroff = runtime::request_poweroff(self)?.map(Arc::new);
            }
        }
        Ok(())
    }
    pub fn shutdown(&mut self) -> Result<()> {
        self.graceful = false;
        self.state("stopping")?;
        self.cleanup()?;
        self.state("stopped")
    }
    fn cleanup(&mut self) -> Result<()> {
        runtime::stop(self)?;
        runtime::devices::clear(self)?;
        self.live.devices.clear();
        self.live.gate = None;
        self.live.settings = None;
        self.live.network = None;
        self.live.deferred_recovery = false;
        if self.live.transition.is_none() {
            self.live.errors.clear();
        } else {
            self.live
                .errors
                .entry("devices".into())
                .or_insert_with(|| "stopped after an interrupted device operation".into());
        }
        self.live.transition = None;
        serial::flush(self);
        self.live.observed.running = false;
        self.live.observed.active = None;
        self.live.watch = None;
        self.live.report = None;
        self.live.poweroff = None;
        Ok(())
    }
    fn rollback_start(&mut self) -> Result<()> {
        self.cleanup()?;
        if self.state == "restoring" {
            let _guard = volumes::lock()?;
            volumes::recover(self)?;
        }
        self.state("stopped")
    }
    fn start(&mut self, restore: bool, temporary: Option<BootMode>) -> Result<()> {
        coordination::report(
            self,
            if restore {
                Report::Restore
            } else {
                Report::Start
            },
        )?;
        let mut next = self.clone();
        if restore && let Some(slot) = next.checkpoint {
            let src = slot.dir(&next);
            volumes::restore(&mut next, &src)?;
        }
        let saved = next.live.observed.saved_mode.filter(|_| restore);
        let mode = saved.or(temporary).unwrap_or(next.machine.boot.mode);
        boot(&mut next, mode, saved.is_some())?;
        next.reconcile(false, None)?;
        launch(&next)?;
        next.state = "running".into();
        let pci = next
            .live
            .devices
            .iter()
            .filter_map(|(slot, a)| Some((slot.clone(), a.pci.clone()?)))
            .collect();
        let status = next.status();
        coordination::report(&mut next, Report::BootComplete(status, pci))?;
        *self = next;
        if restore {
            volumes::finish(self)?;
        }
        Ok(())
    }
    fn restart(&mut self) -> Result<()> {
        // Never advertise stopped storage while another boot is imminent.
        self.state("restarting")?;
        self.cleanup()?;
        self.start(false, None)
    }
    fn set_paused(&mut self, paused: bool) -> Result<()> {
        let (before, after) = if paused {
            ("running", "paused")
        } else {
            ("paused", "running")
        };
        ensure!(self.state == before, "VM must be {before}");
        runtime::pause(self, paused)?;
        if let Err(e) = self.state(after) {
            self.state = before.into();
            if runtime::pause(self, !paused).is_err() {
                self.shutdown()?;
            }
            return Err(e);
        }
        Ok(())
    }
    fn prune_checkpoints(&self) {
        if let Err(e) = runtime::clear_snapshot_files(self) {
            eprintln!("removing staged snapshot: {e}");
        }
        for slot in [Slot::A, Slot::B] {
            if Some(slot) != self.checkpoint
                && let Err(e) = fs::remove_dir_all(slot.dir(self))
                && e.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("removing unused checkpoint: {e}");
            }
        }
    }
    fn publish_checkpoint(&mut self, full: bool) -> Result<()> {
        let mut next = self.clone();
        next.checkpoint = Some(self.next_slot());
        next.live.observed.saved_mode = full.then(|| self.mode());
        next.live.observed.saved_devices = if next.live.observed.saved_mode.is_some() {
            self.live.devices.clone()
        } else {
            Default::default()
        };
        save(&mut next)?;
        *self = next;
        self.prune_checkpoints();
        Ok(())
    }
    fn copy(&mut self, ns: &str) -> Result<Value> {
        if self.state == "stopped" {
            return coordination::call(Request::Copy(self.version(), ns.into()));
        }
        runtime::verify(self)?;
        let running = self.state == "running";
        if running {
            if !self.mode().firmware() {
                runtime::guest(self, Guest::Sync)?;
            }
            runtime::pause(self, true)?;
        }
        let result = (|| {
            fault_point!("snapshot.paused");
            coordination::call(Request::Copy(self.version(), ns.into()))
        })();
        if running
            && result.is_err()
            && let Err(e) = runtime::ensure_running(self)
        {
            self.shutdown()?;
            return Err(e);
        }
        result
    }
    fn capture(&mut self, guest: bool, kind: Capture) -> Result<Option<SnapshotWorker>> {
        let running = self.state == "running";
        ensure!(running || self.state == "paused", "not running");
        let mut pending = guest;
        let result = (|| {
            runtime::verify(self)?;
            if guest {
                fault_point!("pmem.request");
            }
            if running {
                runtime::pause(self, true)?;
            }
            fault_point!("snapshot.paused");
            let dir = self.next_slot().dir(self);
            fs::create_dir(&dir)?;
            let gate = if kind == Capture::Full {
                let _pins = runtime::devices::checkpoint(self)?;
                let gate = pmem::snapshot(self, guest)?;
                runtime::snapshot(self, &dir)?;
                Some(gate)
            } else {
                runtime::clone_storage(&self.dir(), &dir)?;
                fs::create_dir(dir.join("state"))?;
                None
            };
            if guest {
                fault_point!("pmem.captured");
                pmem::complete(self, true)?;
                pending = false;
                fault_point!("pmem.completed");
            }
            if running {
                runtime::ensure_running(self)?;
            }
            // Disk capture is complete. Only memory snapshots need a worker.
            let Some(gate) = gate else { return Ok(None) };
            let v = self.clone();
            Ok(Some(Worker::spawn(move || {
                runtime::finish_snapshot(&v, &dir, gate)
            })?))
        })();
        if result.is_err() {
            self.prune_checkpoints();
            let mut failure = if pending {
                pmem::complete(self, false).err()
            } else {
                None
            };
            if running && let Err(e) = runtime::ensure_running(self) {
                failure = Some(e);
            }
            if let Some(e) = failure {
                self.shutdown()?;
                return Err(e.context("recovering after capture"));
            }
        }
        result
    }
    fn handle(&mut self, r: VmCommand, busy: bool) -> Result<Response> {
        use SupervisorOp::*;
        ensure!(
            !busy || matches!(r, VmCommand::Control(Resume {} | Metrics {})),
            "checkpoint in progress"
        );
        ensure!(!self.graceful, "VM is stopping");
        self.desired(load(&db()?, &self.namespace, &self.id)?)?;
        ensure!(
            !self.live.observed.running || self.cpu_weight != 0,
            "CPU frozen"
        );
        // Another VM may be reading our stopped storage for a replacement.
        // Starting a guest also goes through this lock before publishing starting.
        let _guard = if self.state == "stopped" {
            let dir = File::open(self.dir())?;
            dir.lock()?;
            fault_point!("lock.vm.command");
            Some(dir)
        } else {
            None
        };
        let op = match r {
            VmCommand::Control(op) => op,
            VmCommand::Remove => {
                ensure!(self.state == "stopped", "stop first");
                coordination::call::<()>(Request::Delete(self.version()))?;
                self.state = "deleted".into();
                return Ok(Response::Immediate(json!({"deleted":true})));
            }
        };
        ensure!(
            self.live.owned == self.machine.volumes
                || matches!(
                    op,
                    Metrics {} | Resume {} | Stop {} | Sync {} | Pause {} | Discard { .. }
                ),
            "storage changes pending"
        );
        match op {
            Export {} => {
                ensure!(self.state == "stopped", "stop first");
                return export::Snapshot::capture(self).map(Response::Export);
            }
            Serial {} => unreachable!("serial reads are served at admission"),
            Sync {} => {
                ensure!(
                    self.state == "running" && !self.mode().firmware(),
                    "sync requires a running managed guest"
                );
                runtime::guest(self, Guest::Sync)?;
                return Ok(Response::Immediate(json!({})));
            }
            Metrics {} => {
                let v = &*self;
                let mut m = if v.live.observed.running {
                    metrics::sample(v)?
                } else {
                    json!({})
                };
                m["disk_bytes"] = json!(metrics::disk_usage(&v.dir())?);
                m["capacity_bytes"] = json!(volumes::capacity(v)?);
                return Ok(Response::Immediate(m));
            }
            Start { initrd, exec } => {
                let mode = match (initrd, exec) {
                    (true, true) => bail!("choose initrd or exec"),
                    (true, false) => Some(BootMode::Initrd),
                    (false, true) => {
                        ensure!(
                            self.machine.boot.mode == BootMode::Linux,
                            "exec requires Linux"
                        );
                        Some(BootMode::Exec)
                    }
                    _ => None,
                };
                self.start(false, mode)?
            }
            Restore {} => self.start(true, None)?,
            Pause {} => self.set_paused(true)?,
            Resume {} => self.set_paused(false)?,
            Restart {} | Stop {} => {
                ensure!(self.live.observed.running, "not running");
                match op {
                    Restart {} => self.restart()?,
                    _ => {
                        if self.state == "paused" {
                            self.set_paused(false)?;
                        }
                        self.stop()?;
                        return Ok(Response::Stopping);
                    }
                }
            }
            CloneRange {
                source,
                destination,
                source_offset,
                destination_offset,
                length,
                ..
            } => {
                volumes::clone_range(
                    self,
                    &source.volume,
                    &destination.volume,
                    source_offset,
                    destination_offset,
                    length,
                )?;
                return Ok(Response::Immediate(json!({})));
            }
            Hash {} => return Ok(Response::Immediate(json!({"hash":export::vm_hash(self)?}))),
            Replace {
                from,
                if_hash,
                allowed_extensions,
                ..
            } => {
                *self = coordination::call(Request::Replace(
                    self.version(),
                    from,
                    if_hash,
                    allowed_extensions,
                ))?;
                capacity(self)?;
            }
            Copy { to_namespace } => {
                return self
                    .copy(&to_namespace.unwrap_or_else(|| self.namespace.clone()))
                    .map(Response::Immediate);
            }
            Checkpoint { kind } => return self.capture(false, kind).map(Response::Captured),
            Discard { kind } => {
                if kind == DiscardKind::All || self.saved() == crate::Checkpoint::Full {
                    let mut next = self.clone();
                    if kind == DiscardKind::All {
                        next.checkpoint = None;
                    }
                    let result = next.downgrade().and_then(|_| save(&mut next));
                    if result.is_ok() {
                        *self = next;
                    }
                    self.prune_checkpoints();
                    result?;
                }
            }
        }
        Ok(Response::Immediate(self.resource()))
    }
    fn recover(&mut self) -> Result<()> {
        match self.state.as_str() {
            "running" | "paused" => {
                // After emergency kill the pmem helper may itself be wedged.
                // Tear it down before trying to negotiate another round.
                if self.live.transition.is_some() || runtime::pid(self)? == 0 {
                    return self.shutdown();
                }
                serial::start(self)?;
                if pmem::pending(self)? {
                    pmem::complete(self, false)?;
                }
                runtime::recover(self)?;
            }
            "stopping" if self.graceful => {
                let pid = runtime::pid(self)?;
                self.live.observed.running = pid != 0;
                if self.live.observed.running {
                    if let Err(e) = runtime::watch(self, pid) {
                        if e.downcast_ref::<rustix::io::Errno>() != Some(&rustix::io::Errno::SRCH) {
                            return Err(e);
                        }
                        self.live.observed.running = false;
                        self.live.watch = None;
                    } else {
                        serial::start(self)?;
                    }
                }
                self.request_poweroff()?;
            }
            "stopped" => (),
            "starting" | "restoring" => self.rollback_start()?,
            _ => self.shutdown()?,
        }
        Ok(())
    }
    fn receive_exit(&mut self) -> Result<()> {
        let w = self.live.watch.as_ref().context("missing VMM watch")?;
        if let Some((code, peer)) = w.exit_report(&mut self.live.report) {
            fault_point!("exit.received", return Ok(()));
            self.live.observed.exit = Some((
                code,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs(),
            ));
            // The guest stops retrying once we acknowledge the exit.
            save(self)?;
            let _ = (&*peer).write_all(&[1]);
        }
        Ok(())
    }
    fn tick(&mut self, pending: &mut Option<Pending>) -> Result<()> {
        if self.graceful {
            if !self.live.observed.running
                || self
                    .live
                    .watch
                    .as_ref()
                    .context("missing pidfd")?
                    .wait_exit(Duration::ZERO)?
            {
                self.cleanup()?;
                self.graceful = false;
                return self.state("stopped");
            }
            if pmem::pending(self)? {
                pmem::complete(self, false)?;
            }
            return Ok(());
        }
        if !self.live.observed.running {
            return Ok(());
        }
        let w = self.live.watch.as_ref().context("missing pidfd")?;
        if w.wait_exit(Duration::ZERO)? {
            if w.reboot_requested() {
                return self.restart();
            }
            return self.shutdown();
        }
        if control::frozen(self)? {
            return Ok(());
        }
        if self.live.deferred_recovery {
            return runtime::recover_settings(self);
        }
        if self.state == "paused" {
            return Ok(());
        }
        if self.live.observed.exit.is_some() {
            return self.stop();
        }
        let reported = w.oom_reported();
        if reported {
            self.live.balloon_poll = None;
        }
        let oom = reported && !self.live.observed.oom;
        self.live.observed.oom |= oom;
        let changed = runtime::memory::poll(self);
        if runtime::memory::poll_balloon(self) || changed || oom {
            save(self)?;
        }
        if pmem::pending(self)? {
            if !load(&db()?, &self.namespace, &self.id)?
                .machine
                .guest_checkpoint
            {
                pmem::complete(self, false)?;
            } else {
                match self.capture(true, Capture::Full) {
                    Ok(worker) => {
                        *pending = Some(Pending {
                            worker,
                            client: None,
                        })
                    }
                    Err(e) => eprintln!("guest checkpoint: {e:#}"),
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{linux::net::SocketAddrExt, unix::net::SocketAddr};

    #[test]
    fn busy_worker_rejects_conflicts_and_keeps_serving_serial() -> Result<()> {
        let address = SocketAddr::from_abstract_name(random(12)?.as_bytes())?;
        let listener = UnixListener::bind_addr(&address)?;
        let mut vm = Vm {
            namespace: "test".into(),
            id: "vm".into(),
            state: "stopped".into(),
            graceful: false,
            cpu_weight: 100,
            generation: 1,
            machine: Machine::default(),
            live: Runtime::default(),
            lease: None,
            checkpoint: None,
        };
        let request = |op| -> Result<_> {
            let client = UnixStream::connect_addr(&address)?;
            client.set_read_timeout(Some(Duration::from_secs(2)))?;
            send(
                &client,
                &VmRequest {
                    namespace: "test".into(),
                    vm: "vm".into(),
                    command: VmCommand::Control(op),
                },
            )?;
            Ok(BufReader::new(client))
        };

        // A short reconciliation leaves the next command for normal dispatch.
        let _client = request(SupervisorOp::Hash {})?;
        blocking(&listener, &mut vm, |_| Ok(()))?;
        listener.set_nonblocking(true)?;
        let (next, _) = listener.accept()?;
        assert!(receive(&next, &vm)?.is_some());
        listener.set_nonblocking(false)?;

        // Keep the worker occupied until both replies arrive. A disconnected
        // broker probe and a conflicting command must not hide a serial read.
        blocking(&listener, &mut vm, |vm| {
            drop(UnixStream::connect_addr(&address)?);
            let busy: Value = recv(&mut request(SupervisorOp::Hash {})?)?;
            assert_eq!(busy["error"], "VM is busy");
            vm.live.log.lock().unwrap().extend(b"ready");
            let serial: BTreeMap<String, serde_bytes::ByteBuf> =
                recv(&mut request(SupervisorOp::Serial {})?)?;
            assert_eq!(&serial["data"][..], b"ready");
            Ok(())
        })
    }
}

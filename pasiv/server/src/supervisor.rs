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
    let startup_lock = if vm.state == State::Stopped {
        let lock = File::open(vm.dir())?;
        lock.lock()?;
        fault_point!("lock.vm.startup");
        Some(lock)
    } else {
        None
    };
    storage::recover_pending(&db()?, &vm)?;
    capacity(&mut vm)?;
    vm.prune_checkpoints();
    if let Err(e) = vm.recover() {
        if vm.state == State::Restoring {
            return Err(e);
        }
        eprintln!("recovery: {e:#}");
        if vm.state != State::Poweroff {
            vm.shutdown()?;
        }
    }
    drop(startup_lock);
    let path = root().join(format!("{id}.sock"));
    let admission = Admission::start()?;
    let mut listener = Arc::new(bind(&path)?);
    let mut stopping = None;
    let mut pending: Option<Pending> = None;
    let mut exports: Vec<Worker<()>> = Vec::new();
    let mut idle = Instant::now();
    let mut config = None;
    let mut dirty = true;
    loop {
        if config.is_none() {
            match coordination::watch(id) {
                Ok(None) => break,
                Ok(Some((watch, current))) => {
                    config = Some(watch);
                    vm.desired(current)?;
                    dirty = true;
                }
                Err(e) => eprintln!("watching {id}: {e:#}"),
            }
        }
        if dirty && config.is_some() && vm.state != State::Poweroff {
            let busy = pending.is_some();
            admission.run(&listener, &mut vm, |v| v.reconcile(busy, config.as_ref()))?;
            dirty = false;
        }
        if vm.state == State::Stopped
            && let Some(s) = stopping.take()
        {
            let _ = reply(&s, Ok(vm.resource()));
        }
        let idle_ok = vm.state == State::Stopped && exports.is_empty();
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
            if current.is_none_or(|v| v.state == State::Stopped && v.generation == vm.generation) {
                break;
            }
            listener = Arc::new(bind(&path)?);
            config = None;
            idle = Instant::now();
            continue;
        }
        let active = matches!(vm.state, State::Running | State::Poweroff)
            && vm.cpu_weight != 0
            && pending.is_none();
        let retry = config.is_none() || active && !vm.live.errors.is_empty();
        let mut timeout = idle_ok.then(|| IDLE.saturating_sub(idle.elapsed()));
        if retry
            || (active
                && vm.state != State::Poweroff
                && (vm.runtime.report.is_some()
                    || vm.live.observed.plugged_mib != Some(runtime::memory::target_mib(&vm))
                    || vm.runtime.balloon_pending
                    || vm.live.observed.balloon_mib != Some(vm.machine.targets.balloon_mib)))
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
            && let Some(w) = &vm.runtime.watch
        {
            fds.push(poll::readable(&w.pidfd));
            if active {
                if vm.state != State::Poweroff
                    && let Some(s) = &w.oom
                {
                    fds.push(poll::readable(s));
                }
                if vm.state != State::Poweroff
                    && vm.live.observed.exit.is_none()
                    && let Some(s) = &w.exit
                {
                    exit = Some(fds.len());
                    fds.push(if let Some(report) = &vm.runtime.report {
                        poll::readable(&report.peer)
                    } else {
                        poll::readable(s)
                    });
                }
                if vm.runtime.gate.is_none() {
                    vm.runtime.gate = Some(pmem::watch(&vm)?);
                }
                gate = Some(fds.len());
                fds.push(poll::readable(vm.runtime.gate.as_ref().unwrap()));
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
        if vm.state == State::Poweroff && vm.runtime.watch.is_none()
            || vm.live.observed.exit.is_some() && active && vm.state != State::Poweroff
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
            vm.runtime.gate = None;
        }
        if reported {
            vm.receive_exit()?;
        } else if vm
            .runtime
            .report
            .as_ref()
            .is_some_and(runtime::ExitReport::expired)
        {
            vm.runtime.report = None;
        }
        let incoming = if command {
            let (s, _) = listener.accept()?;
            receive(&s, &Console::from(&vm))?.map(|req| (s, req))
        } else {
            None
        };
        if incoming.is_some() {
            idle = Instant::now();
            config = None;
        }
        if incoming.is_some() || (pending.is_none() && vm.state != State::Stopped) {
            admission.run(&listener, &mut vm, |vm| {
                if let Some((s, req)) = incoming {
                    handle_connection(s, req, vm, &mut stopping, &mut pending, &mut exports)?;
                }
                if pending.is_none()
                    && let Err(e) = vm.tick(&mut pending)
                {
                    eprintln!("monitor: {e:#}");
                    if vm.state != State::Poweroff {
                        vm.shutdown()?;
                    }
                }
                Ok(())
            })?;
        }
    }
    if vm.state == State::Stopped {
        let _ = coordination::call::<()>(Request::Idle(id.into()));
    }
    let _ = fs::remove_file(path);
    for worker in exports {
        worker.join()?;
    }
    Ok(())
}

// The supervisor owns all mutations. During a blocking call only the admission
// thread accepts clients. The rendezvous cannot queue commands.
struct Admission {
    start: std::sync::mpsc::SyncSender<(Arc<UnixListener>, Console)>,
    signal: UnixStream,
}

impl Admission {
    fn start() -> Result<Self> {
        let (start, jobs) = std::sync::mpsc::sync_channel::<(Arc<UnixListener>, Console)>(0);
        let (signal, mut done) = UnixStream::pair()?;
        thread::Builder::new().spawn(move || -> Result<()> {
            for (listener, console) in jobs {
                // Short jobs leave the next connection for normal dispatch.
                let mut fds = [poll::readable(&done), poll::readable(&listener)];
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
                done.read_exact(&mut [0])?;
                done.write_all(&[1])?;
            }
            Ok(())
        })?;
        Ok(Self { start, signal })
    }

    fn run(
        &self,
        listener: &Arc<UnixListener>,
        vm: &mut Vm,
        job: impl FnOnce(&mut Vm) -> Result<()>,
    ) -> Result<()> {
        self.start
            .send((listener.clone(), Console::from(&*vm)))
            .context("admission thread exited")?;
        let result = job(vm);
        (&self.signal).write_all(&[1])?;
        (&self.signal).read_exact(&mut [0])?;
        result
    }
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

// Admission must not keep the VMM watch or serial FIFO open through a restart.
struct Console {
    id: String,
    namespace: String,
    log: Arc<Mutex<VecDeque<u8>>>,
    saved: Option<PathBuf>,
}

impl From<&Vm> for Console {
    fn from(v: &Vm) -> Self {
        Self {
            id: v.id.clone(),
            namespace: v.namespace.clone(),
            log: v.runtime.log.clone(),
            saved: (!v.state.running()).then(|| v.dir().join("serial.log")),
        }
    }
}

fn receive(s: &UnixStream, v: &Console) -> Result<Option<SupervisorOp>> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let Ok(req) = recv_limited::<VmRequest>(&mut BufReader::new(s), 64 << 20) else {
        return Ok(None);
    };
    if req.vm != v.id || req.namespace != v.namespace {
        let _ = reply(s, Err(anyhow::anyhow!("unknown VM")));
    } else if matches!(req.command, SupervisorOp::Serial {}) {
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
                if let Some(req) = receive(&s, &Console::from(&*vm))? {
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
    r: SupervisorOp,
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
        Ok(Response::Captured(mut capture)) => {
            let _ = send(&s, &json!({"type":"captured"}));
            capture.client = Some(s);
            *pending = Some(capture);
        }
        Ok(Response::Export(snapshot)) => match start_export(&s, snapshot) {
            Ok(worker) => exports.push(worker),
            Err(e) => {
                let _ = reply(&s, Err(e));
            }
        },
        Err(e) => {
            if vm.booting() || matches!(vm.state, State::Restarting | State::Stopping) {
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
    Captured(Pending),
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
    (v.runtime.cpus, v.runtime.memory) = host_capacity()?;
    if v.mode() != BootMode::Initrd
        && v.machine.boot.backend == Backend::CloudHypervisor
        && v.machine.targets.memory_mib != 0
    {
        v.runtime.memory = v.machine.targets.memory_mib;
    }
    Ok(())
}
fn boot(v: &mut Vm, mode: BootMode, restore: Option<Saved>) -> Result<()> {
    v.live.observed.active = Some(mode);
    // A temporary tools boot and the next disk boot can have different RAM.
    capacity(v)?;

    let start = match restore {
        Some(saved) if saved.mode.is_some() => Start::Restore(saved.dir(v).join("state"), saved),
        _ => Start::Cold,
    };
    v.live.observed.exit = None;
    let _ = fs::remove_file(v.dir().join("serial.log"));
    v.runtime.log.lock().unwrap().clear();
    serial::start(v)?;
    runtime::boot(v, &start)?;

    Ok(())
}

fn guest_link(v: &Vm, links: &BTreeMap<String, Link>) -> Result<()> {
    if v.machine.boot.interfaces == 0 || v.mode().firmware() {
        return Ok(());
    }
    let link = if v.machine.targets.uplink != Access::None {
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
// Only the command loop publishes completed captures.
type SnapshotWorker = Worker<Result<()>>;
struct Pending {
    saved: Saved,
    worker: Option<SnapshotWorker>,
    client: Option<UnixStream>,
}
impl Pending {
    fn finish(self, v: &mut Vm) {
        let id = self.saved.id.clone();
        let result = self
            .worker
            .map_or(Ok(()), |worker| {
                worker
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("snapshot worker failed")))
            })
            .and_then(|_| coordination::report(v, Report::Captured(self.saved)))
            .map(|_| json!({"type":"done","checkpoint":id,"vm":v.resource()}));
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
    fn state(&mut self, state: State) -> Result<()> {
        self.state = state;
        save(self)
    }
    fn stop(&mut self) -> Result<()> {
        self.state(State::Poweroff)?;
        self.request_poweroff()
    }
    fn request_poweroff(&mut self) -> Result<()> {
        if let Some(w) = &self.runtime.watch
            && !w.wait_exit(Duration::ZERO)?
        {
            self.runtime.poweroff = runtime::request_poweroff(self)?.map(Arc::new);
        }
        Ok(())
    }
    pub fn shutdown(&mut self) -> Result<()> {
        self.state(State::Stopping)?;
        self.cleanup()?;
        self.state(State::Stopped)
    }
    fn cleanup(&mut self) -> Result<()> {
        runtime::stop(self)?;
        volumes::unpin_all(self)?;
        self.live.devices.clear();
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
        self.live.observed.active = None;
        self.runtime = Runtime {
            log: self.runtime.log.clone(),
            ..Default::default()
        };
        Ok(())
    }
    fn rollback_start(&mut self) -> Result<()> {
        self.cleanup()?;
        if self.state == State::Restoring {
            storage::rollback_restore(self)?;
        }
        self.state(State::Stopped)
    }
    fn start(&mut self, saved: Option<Saved>, temporary: Option<BootMode>) -> Result<()> {
        let restore = saved.is_some();
        let request = saved
            .as_ref()
            .map_or(Report::Start, |c| Report::Restore(c.id.clone()));
        coordination::report(self, request)?;
        let mut next = self.clone();
        if let Some(c) = &saved {
            let src = c.dir(&next);
            storage::restore(&mut next, &src)?;
        }
        let mode = saved
            .as_ref()
            .and_then(|c| c.mode)
            .or(temporary)
            .unwrap_or(next.machine.boot.mode);
        boot(&mut next, mode, saved)?;
        next.reconcile(false, None)?;
        launch(&next)?;
        next.state = State::Running;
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
            storage::finish(self)?;
        }
        Ok(())
    }
    fn restart(&mut self) -> Result<()> {
        // Never advertise stopped storage while another boot is imminent.
        self.state(State::Restarting)?;
        self.cleanup()?;
        self.start(None, None)
    }
    fn set_paused(&mut self, paused: bool) -> Result<()> {
        let (before, after) = if paused {
            (State::Running, State::Paused)
        } else {
            (State::Paused, State::Running)
        };
        ensure!(
            self.state == before,
            "VM must be {}",
            if paused { "running" } else { "paused" }
        );
        runtime::pause(self, paused)?;
        if let Err(e) = self.state(after) {
            self.state = before;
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
        // Metadata commits first. Recovery can repeat any interrupted unlink.
        let Ok(entries) = fs::read_dir(self.dir()) else {
            return;
        };
        let committed: BTreeMap<_, _> = self
            .checkpoints
            .iter()
            .map(|c| (c.id.as_str(), c))
            .collect();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|n| n.strip_prefix("checkpoint-")) else {
                continue;
            };
            let path = match committed.get(id) {
                Some(c) if c.mode.is_some() => continue,
                Some(_) => entry.path().join("state"),
                None => entry.path(),
            };
            if let Err(e) = fs::remove_dir_all(path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("removing checkpoint files: {e}");
            }
        }
    }

    fn capture(&mut self, guest: bool, kind: Capture) -> Result<Pending> {
        let saved = Saved {
            id: random(12)?,
            mode: (kind == Capture::Full).then(|| self.mode()),
            devices: if kind == Capture::Full {
                self.live.devices.clone()
            } else {
                Default::default()
            },
        };
        let running = self.state == State::Running;
        ensure!(running || self.state == State::Paused, "not running");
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
            let dir = saved.dir(self);
            fs::create_dir(&dir)?;
            let gate = if kind == Capture::Full {
                let _pins = runtime::devices::checkpoint(self)?;
                let gate = pmem::snapshot(self, guest)?;
                runtime::snapshot(self, &dir)?;
                Some(gate)
            } else {
                let _guard = volumes::lock()?;
                runtime::clone_storage(&self.dir(), &dir)?;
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
        result.map(|worker| Pending {
            saved,
            worker,
            client: None,
        })
    }
    fn handle(&mut self, op: SupervisorOp, busy: bool) -> Result<Response> {
        use SupervisorOp::*;
        ensure!(
            !busy || matches!(op, Resume {} | Metrics {}),
            "checkpoint in progress"
        );
        ensure!(self.state != State::Poweroff, "VM is stopping");
        self.desired(load(&db()?, &self.namespace, &self.id)?)?;
        ensure!(!self.state.running() || self.cpu_weight != 0, "CPU frozen");
        // Another VM may be reading our stopped storage for a replacement.
        // Starting a guest also goes through this lock before publishing starting.
        let _guard = if self.state == State::Stopped {
            let dir = File::open(self.dir())?;
            dir.lock()?;
            fault_point!("lock.vm.command");
            let current = load(&db()?, &self.namespace, &self.id)?;
            ensure!(current.storage() == self.storage(), "storage replaced");
            self.desired(current)?;
            Some(dir)
        } else {
            None
        };
        match op {
            Export {} => {
                ensure!(self.state == State::Stopped, "stop first");
                return export::Snapshot::capture(self).map(Response::Export);
            }
            Serial {} => unreachable!("serial reads are served at admission"),
            Sync {} => {
                ensure!(
                    self.state == State::Running && !self.mode().firmware(),
                    "sync requires a running managed guest"
                );
                runtime::guest(self, Guest::Sync)?;
                return Ok(Response::Immediate(json!({})));
            }
            Metrics {} => {
                let v = &*self;
                let mut m = if v.state.running() {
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
                self.start(None, mode)?
            }
            Restore { checkpoint } => {
                self.start(Some(self.saved(checkpoint.as_deref())?.clone()), None)?
            }
            Pause {} => self.set_paused(true)?,
            Resume {} => self.set_paused(false)?,
            Restart {} | Stop {} => {
                ensure!(self.state.running(), "not running");
                match op {
                    Restart {} => self.restart()?,
                    _ => {
                        if self.state == State::Paused {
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
            Checkpoint { kind } => return self.capture(false, kind).map(Response::Captured),
            Discard { kind, checkpoint } => {
                let _lock = if self.state != State::Stopped {
                    let lock = File::open(self.dir())?;
                    lock.lock()?;
                    Some(lock)
                } else {
                    None
                };
                coordination::report(self, Report::Discard(checkpoint, kind))?;
                self.prune_checkpoints();
            }
        }
        Ok(Response::Immediate(self.resource()))
    }
    fn recover(&mut self) -> Result<()> {
        match self.state {
            State::Running | State::Paused => {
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
            State::Poweroff => {
                let pid = runtime::pid(self)?;
                if pid != 0 {
                    match runtime::watch(self, pid) {
                        Ok(()) => serial::start(self)?,
                        Err(e)
                            if e.downcast_ref::<rustix::io::Errno>()
                                == Some(&rustix::io::Errno::SRCH) => {}
                        Err(e) => return Err(e),
                    }
                }
                self.request_poweroff()?;
            }
            State::Stopped => (),
            State::Starting | State::Restoring => self.rollback_start()?,
            State::Restarting | State::Stopping => self.shutdown()?,
        }
        Ok(())
    }
    fn receive_exit(&mut self) -> Result<()> {
        let w = self.runtime.watch.as_ref().context("missing VMM watch")?;
        if let Some((code, peer)) = w.exit_report(&mut self.runtime.report) {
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
        if self.state == State::Poweroff {
            let exited = match &self.runtime.watch {
                Some(w) => w.wait_exit(Duration::ZERO)?,
                None => true,
            };
            if exited {
                self.cleanup()?;
                return self.state(State::Stopped);
            }
            if pmem::pending(self)? {
                pmem::complete(self, false)?;
            }
            return Ok(());
        }
        if !self.state.running() {
            return Ok(());
        }
        let w = self.runtime.watch.as_ref().context("missing pidfd")?;
        if w.wait_exit(Duration::ZERO)? {
            if w.reboot_requested() {
                return self.restart();
            }
            return self.shutdown();
        }
        if control::frozen(self)? {
            return Ok(());
        }
        if self.runtime.deferred_recovery {
            return runtime::recover_settings(self);
        }
        if self.state == State::Paused {
            return Ok(());
        }
        if self.live.observed.exit.is_some() {
            return self.stop();
        }
        let reported = w.oom_reported();
        if reported {
            self.runtime.balloon_poll = None;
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
                    Ok(capture) => *pending = Some(capture),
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
    fn admission_survives_failed_jobs_and_serves_serial_while_busy() -> Result<()> {
        let address = SocketAddr::from_abstract_name(random(12)?.as_bytes())?;
        let listener = Arc::new(UnixListener::bind_addr(&address)?);
        let admission = Admission::start()?;
        let mut vm = Vm {
            id_width: 1,
            namespace: "test".into(),
            id: "vm".into(),
            state: State::Stopped,
            cpu_weight: 100,
            generation: 1,
            machine: Machine::default(),
            live: VmStatus::default(),
            runtime: Runtime::default(),
            lease: None,
            checkpoints: vec![],
        };
        let request = |op| -> Result<_> {
            let client = UnixStream::connect_addr(&address)?;
            client.set_read_timeout(Some(Duration::from_secs(2)))?;
            send(
                &client,
                &VmRequest {
                    namespace: "test".into(),
                    vm: "vm".into(),
                    command: op,
                },
            )?;
            Ok(BufReader::new(client))
        };

        let owner = thread::current().id();
        assert!(
            admission
                .run(&listener, &mut vm, |_| bail!("failed command"))
                .is_err()
        );
        // A short reconciliation leaves the next command for normal dispatch.
        let _client = request(SupervisorOp::Hash {})?;
        admission.run(&listener, &mut vm, |_| Ok(()))?;
        listener.set_nonblocking(true)?;
        let (next, _) = listener.accept()?;
        assert!(receive(&next, &Console::from(&vm))?.is_some());
        listener.set_nonblocking(false)?;

        // Keep the worker occupied until both replies arrive. A disconnected
        // broker probe and a conflicting command must not hide a serial read.
        admission.run(&listener, &mut vm, |vm| {
            assert_eq!(thread::current().id(), owner);
            drop(UnixStream::connect_addr(&address)?);
            let busy: Value = recv(&mut request(SupervisorOp::Hash {})?)?;
            assert_eq!(busy["error"], "VM is busy");
            vm.runtime.log.lock().unwrap().extend(b"ready");
            let serial: BTreeMap<String, serde_bytes::ByteBuf> =
                recv(&mut request(SupervisorOp::Serial {})?)?;
            assert_eq!(&serial["data"][..], b"ready");
            Ok(())
        })
    }
}

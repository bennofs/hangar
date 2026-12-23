//! One serialized command loop per VM, independent of the API listener.
use super::*;
use coordination::Request;
use std::os::unix::fs::OpenOptionsExt;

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
    volumes::recover_pending(&db()?, &vm)?;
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
                    || vm.live.observed.plugged_mib != Some(devices::target_mib(&vm))
                    || vm.runtime.balloon_pending
                    || vm.live.observed.balloon_mib != Some(vm.machine.targets.balloon_mib)))
        {
            timeout = Some(Duration::from_secs(1));
        }
        let mut fds = vec![readable(&listener)];
        let config_fd = config.as_ref().map(|watch| {
            fds.push(readable(&watch.socket));
            fds.len() - 1
        });
        let mut exit = None;
        let mut gate = None;
        if pending.is_none()
            && let Some(w) = &vm.runtime.watch
        {
            fds.push(readable(&w.pidfd));
            if active {
                if vm.state != State::Poweroff
                    && let Some(s) = &w.oom
                {
                    fds.push(readable(s));
                }
                if vm.state != State::Poweroff
                    && vm.live.observed.exit.is_none()
                    && let Some(s) = &w.exit
                {
                    exit = Some(fds.len());
                    fds.push(if let Some(report) = &vm.runtime.report {
                        readable(&report.peer)
                    } else {
                        readable(s)
                    });
                }
                if vm.runtime.gate.is_none() {
                    vm.runtime.gate = Some(devices::pmem_watch(&vm)?);
                }
                gate = Some(fds.len());
                fds.push(readable(vm.runtime.gate.as_ref().unwrap()));
            }
        }
        let snapshot = pending.as_ref().map(|p| {
            if let Some(w) = &p.worker {
                fds.push(readable(&w.signal));
                Some(fds.len() - 1)
            } else {
                timeout = Some(Duration::ZERO);
                None
            }
        });
        let first_export = fds.len();
        for w in &exports {
            fds.push(readable(&w.signal));
        }
        if vm.state == State::Poweroff && vm.runtime.watch.is_none()
            || vm.live.observed.exit.is_some() && active && vm.state != State::Poweroff
        {
            timeout = Some(Duration::ZERO);
        }
        let timed_out = poll(&mut fds, timeout)? == 0;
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
                let mut fds = [readable(&done), readable(&listener)];
                poll(&mut fds[..1], Some(Duration::from_millis(20)))?;
                while fds[0].revents().is_empty() {
                    poll(&mut fds, None)?;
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
        match read_serial(v) {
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
    Export(volumes::Snapshot),
}

fn start_export(s: &UnixStream, snapshot: volumes::Snapshot) -> Result<Worker<()>> {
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
    let memory = faults::memory_limit(memory)?;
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
    start_serial(v)?;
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
        flush_serial(self);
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
            volumes::rollback_restore(self)?;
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
            volumes::restore(&mut next, &src)?;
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
            volumes::finish(self)?;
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
                let _pins = devices::checkpoint(self)?;
                let gate = devices::pmem_snapshot(self, guest)?;
                runtime::snapshot(self, &dir)?;
                Some(gate)
            } else {
                let _guard = volumes::lock()?;
                volumes::clone_storage(&self.dir(), &dir)?;
                None
            };
            if guest {
                fault_point!("pmem.captured");
                devices::pmem_complete(self, true)?;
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
                devices::pmem_complete(self, false).err()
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
                return volumes::Snapshot::capture(self).map(Response::Export);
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
                    sample(v)?
                } else {
                    json!({})
                };
                m["disk_bytes"] = json!(disk_usage(&v.dir())?);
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
            Hash {} => return Ok(Response::Immediate(json!({"hash":volumes::vm_hash(self)?}))),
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
                start_serial(self)?;
                if devices::pmem_pending(self)? {
                    devices::pmem_complete(self, false)?;
                }
                runtime::recover(self)?;
            }
            State::Poweroff => {
                let pid = runtime::pid(self)?;
                if pid != 0 {
                    match runtime::watch(self, pid) {
                        Ok(()) => start_serial(self)?,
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
            if devices::pmem_pending(self)? {
                devices::pmem_complete(self, false)?;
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
        if broker::frozen(self)? {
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
        let changed = devices::poll_memory(self);
        if devices::poll_balloon(self) || changed || oom {
            save(self)?;
        }
        if devices::pmem_pending(self)? {
            if !load(&db()?, &self.namespace, &self.id)?
                .machine
                .guest_checkpoint
            {
                devices::pmem_complete(self, false)?;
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

impl Vm {
    fn desired(&mut self, current: Vm) -> Result<()> {
        if self.state == State::Stopped
            && current.state == State::Stopped
            && self.storage() != current.storage()
        {
            *self = current;
            return capacity(self);
        }
        ensure!(
            self.live.boot_id == current.live.boot_id && self.storage() == current.storage(),
            "stale supervisor"
        );
        self.id_width = current.id_width;
        self.machine = current.machine;
        self.generation = current.generation;
        self.lease = current.lease;
        self.cpu_weight = current.cpu_weight;
        self.live.errors = current.live.errors;
        self.live.applied_generation = current.live.applied_generation;
        self.live.storage_revision = current.live.storage_revision;
        capacity(self)
    }

    fn settings(&mut self) -> Result<()> {
        let target = (
            self.machine.targets.memory_mib,
            self.machine.targets.balloon_mib,
        );
        if self.runtime.settings == Some(target) {
            return Ok(());
        }
        if let Some((memory_mib, balloon_mib)) = self.runtime.settings.take() {
            if balloon_mib != target.1 {
                self.live.observed.oom = false;
                if let Some(w) = &self.runtime.watch {
                    w.oom_reported();
                }
            }
            devices::update_memory(self, memory_mib, balloon_mib)?;
        } else {
            devices::apply_memory(self)?;
            devices::set_balloon(self)?;
            devices::read_balloon(self);
        }
        self.runtime.settings = Some(target);
        Ok(())
    }

    fn network(&mut self, watch: Option<&coordination::Watch>) -> Result<()> {
        let boot = self.booting();
        let uplink = self.machine.targets.uplink;
        let old = self.runtime.network.clone();
        let links;
        {
            let _guard = network::lock()?;
            // A peer may have changed its offer while we waited for the network lock.
            links = if let Some(watch) = watch
                && let Some(links) = watch.current_links()?
            {
                links.clone()
            } else {
                let (snapshot, current) = coordination::watch(&self.id)?.context("VM deleted")?;
                check_generation(self.generation, current.generation)?;
                snapshot.links
            };
            if !boot
                && !(uplink == Access::None && self.lease.is_some())
                && old
                    .as_ref()
                    .is_some_and(|(a, l)| *a == uplink && *l == links)
            {
                return Ok(());
            }
            // A partial host or guest update invalidates the cached topology,
            // even if the next request cancels back to the old configuration.
            self.runtime.network = None;
            let was = old.as_ref().map(|(access, _)| *access != Access::None);
            let host = uplink != Access::None;
            // Resetting a peer TAP would discard the ingress selector even
            // when its existing veth pair is already correct after recovery.
            let reset = was.map_or(host || self.lease.is_some(), |attached| attached != host);
            if self.machine.boot.interfaces > 0 && reset {
                network::disconnect(self)?;
                if host {
                    network::configure_tap(self, self.lease.context("missing lease")?)?;
                    network::attach(self)?;
                }
            } else if host && !boot {
                network::policy(self)?;
            }
            network::wire(self, &links)?;
        }
        if uplink == Access::None && self.lease.is_some() {
            coordination::report(self, Report::ReleaseLease)?;
        }
        if boot
            || old.as_ref().is_none_or(|(a, l)| {
                (*a == Access::None) != (uplink == Access::None)
                    || l.get("0") != links.get("0")
                    || l.keys().any(|k| k.starts_with("0."))
                        != links.keys().any(|k| k.starts_with("0."))
            })
        {
            guest_link(self, &links)?;
        }
        self.runtime.network = Some((uplink, links));
        Ok(())
    }

    fn subsystem(&mut self, key: &str, apply: impl FnOnce(&mut Self) -> Result<()>) {
        match apply(self) {
            Ok(()) => {
                self.live.errors.remove(key);
            }
            Err(e) => {
                self.live.errors.insert(key.into(), diagnostic(&e));
            }
        }
    }

    fn reconcile(&mut self, busy: bool, watch: Option<&coordination::Watch>) -> Result<()> {
        let boot = self.booting();
        let before = self.status();
        let running = boot || (self.cpu_weight != 0 && self.state == State::Running);
        if running {
            if self.runtime.deferred_recovery {
                runtime::recover_settings(self)?;
            }
            self.subsystem("memory", Self::settings);
            self.subsystem("network", |v| v.network(watch));
        }
        if !busy && !boot && running {
            self.subsystem("disk", devices::disk);
            if self.live.transition.is_none() {
                self.subsystem("pmem_links", devices::pmems);
            }
            if self.live.transition.is_some() {
                // A lost VMM reply leaves the active mapping uncertain.
                self.shutdown()?;
                return Ok(());
            }
        }
        if self.live.errors.is_empty()
            && (running || self.state == State::Stopped)
            && (!busy || self.devices_match())
        {
            self.live.applied_generation = self.generation;
        }
        let after = self.status();
        if !boot && after != before {
            coordination::report(self, Report::Status(after))?;
        }
        Ok(())
    }
}

// Drain the serial FIFO while the VM runs and retain its last 64 KiB.
const CAPACITY: usize = 64 * 1024;

fn start_serial(v: &mut Vm) -> Result<()> {
    let path = v.dir().join("serial");
    if !path.try_exists()? {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )?;
    }
    // Closing the last writer releases the reader after a failed boot.
    v.runtime.serial_writer = Some(Arc::new(
        File::options().read(true).write(true).open(&path)?,
    ));
    let mut pipe = File::open(path)?;
    let ring = v.runtime.log.clone();
    thread::Builder::new().spawn(move || {
        let mut buf = [0; 8192];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            let mut log = ring.lock().unwrap();
            fault_point!("lock.serial.write", continue);
            log.extend(&buf[..n]);
            let discard = log.len().saturating_sub(CAPACITY);
            log.drain(..discard);
        }
    })?;
    Ok(())
}

fn flush_serial(v: &mut Vm) {
    let path = v.dir().join("serial.log");
    if let Ok(log) = v.runtime.log.lock()
        && !log.is_empty()
    {
        let tmp = v.dir().join("serial.log.tmp");
        let bytes: Vec<_> = log.iter().copied().collect();
        drop(log);
        if let Ok(mut f) = File::options()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            && f.write_all(&bytes).is_ok()
        {
            let _ = fs::rename(&tmp, &path);
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
    v.runtime.serial_writer = None;
}

fn read_serial(v: &Console) -> Result<Vec<u8>> {
    let log = v.log.lock().unwrap();
    fault_point!("lock.serial.read");
    if log.is_empty()
        && let Some(path) = &v.saved
    {
        drop(log);
        Ok(match File::open(path) {
            Ok(f) => {
                let mut bytes = Vec::new();
                f.take(CAPACITY as u64).read_to_end(&mut bytes)?;
                bytes
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        })
    } else {
        Ok(log.iter().copied().collect())
    }
}

fn disk_usage(dir: &Path) -> Result<u64> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    let mut total = 0u64;
    for entry in entries {
        let entry = entry?;
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if meta.is_file() && name != "block" {
            total += meta.blocks() * 512;
        } else if meta.is_dir() && (name.starts_with("checkpoint-") || name == "state") {
            total += disk_usage(&entry.path())?;
        }
    }
    Ok(total)
}
pub fn namespace_metrics(machines: &[Vm]) -> Result<Value> {
    let mut running = 0;
    let mut disk_bytes = 0;
    for v in machines {
        running += usize::from(v.state.running());
        disk_bytes += disk_usage(&v.dir())?;
    }
    Ok(json!({"vms": machines.len(), "running_vms": running, "disk_bytes": disk_bytes}))
}
fn sample(v: &Vm) -> Result<Value> {
    let start = Instant::now();
    let mut data = json!({"timestamp":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs_f64()});
    let mut missing = Vec::new();
    let mut read = |k: &str, path: PathBuf, fields: &str| {
        let text = fs::read_to_string(path).unwrap_or_default();
        let lines: Vec<_> = text
            .lines()
            .filter(|l| fields.is_empty() || fields.split_whitespace().any(|f| l.starts_with(f)))
            .collect();
        if lines.is_empty() {
            missing.push(k.to_owned())
        } else {
            data[k] = json!(lines)
        }
    };

    let p = runtime::verify(v)?;
    let cg = fs::read_to_string(p.join("cgroup"))?;
    let group = Path::new("/sys/fs/cgroup").join(
        cg.trim()
            .strip_prefix("0::/")
            .context("unified cgroup hierarchy required")?,
    );
    read(
        "smaps_kib",
        p.join("smaps_rollup"),
        "Pss: Shared_Clean: Private_Dirty: Swap:",
    );
    for key in [
        "memory.current",
        "memory.swap.current",
        "memory.zswap.current",
        "memory.events",
        "memory.pressure",
        "io.pressure",
        "memory.stat",
    ] {
        read(
            key,
            group.join(key),
            if key == "memory.stat" {
                "pgmajfault"
            } else {
                ""
            },
        );
    }
    if v.state == State::Paused && !v.mode().firmware() {
        missing.push("untrusted_guest".into());
    } else if !v.mode().firmware() {
        match runtime::guest(v, Guest::Metrics) {
            Ok(s) => data["untrusted_guest"] = json!(s),
            Err(_) => missing.push("untrusted_guest".into()),
        }
    }
    data["actual_bytes"] = json!(devices::actual_mib(v)? << 20);
    data["missing"] = json!(missing);
    data["stale"] = json!(start.elapsed() > Duration::from_secs(2));
    Ok(data)
}

#[cfg(test)]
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

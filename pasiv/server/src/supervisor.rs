//! One serialized command loop per VM, independent of the API listener.
use super::*;
use runtime::pmem;
use std::os::unix::fs::OpenOptionsExt;

#[derive(Serialize)]
struct SerialData {
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
}

pub fn serve(id: &str) -> Result<()> {
    const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
    let mut catalog = db()?;
    recover_provisioning(&mut catalog, Some(id))?;
    let Some(mut vm) = global_vm(&catalog, id)? else {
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
    // Defer the stop reply until the VMM exits.
    let mut stopping = None;
    let mut pending: Option<Pending> = None;
    let mut exports: Vec<thread::JoinHandle<()>> = Vec::new();
    let mut idle_since = vm.is_idle().then(Instant::now);

    loop {
        if pending.as_ref().is_some_and(|job| job.worker.is_finished()) {
            pending.take().unwrap().finish(&mut vm);
        }
        if vm.is_idle() {
            idle_since.get_or_insert_with(Instant::now);
        } else {
            idle_since = None;
        }
        exports.retain(|worker| !worker.is_finished());
        let timeout = match idle_since {
            Some(since) if exports.is_empty() => IDLE_TIMEOUT.saturating_sub(since.elapsed()),
            _ => Duration::from_millis(300),
        };
        let mut fd = vec![poll::readable(&listener)];
        if pending.is_none()
            && let Some(watch) = &vm.live.watch
        {
            fd.push(poll::readable(&watch.pidfd));
        }
        poll::poll(&mut fd, Some(timeout))?;
        let handled_command = !fd[0].revents().is_empty();
        drop(fd);
        if handled_command {
            let (s, _) = listener.accept()?;
            handle_connection(s, &mut vm, &mut stopping, &mut pending, &mut exports)?;
            idle_since = vm.is_idle().then(Instant::now);
        }
        exports.retain(|worker| !worker.is_finished());
        let idle_expired = vm.is_idle()
            && idle_since.is_some_and(|s| s.elapsed() >= IDLE_TIMEOUT)
            && exports.is_empty();
        if vm.state == "deleted" || idle_expired {
            let _ = fs::remove_file(&path);
            if vm.is_idle() {
                drain_pending_commands(
                    &listener,
                    &mut vm,
                    &mut stopping,
                    &mut pending,
                    &mut exports,
                )?;
                if vm.state != "stopped" && vm.state != "deleted" {
                    listener = bind(&path)?;
                    idle_since = None;
                    continue;
                }
            }
            for worker in exports {
                let _ = worker.join();
            }
            return Ok(());
        }
        if pending.is_some() {
            continue;
        }
        if let Err(e) = vm.tick(&mut pending) {
            eprintln!("monitor: {e:#}");
            if !vm.graceful {
                vm.shutdown()?;
            }
        }
        if vm.state == "stopped"
            && let Some(s) = stopping.take()
        {
            let _ = reply(&s, Ok(vm.resource()));
        }
    }
}

fn drain_pending_commands(
    listener: &UnixListener,
    vm: &mut Vm,
    stopping: &mut Option<UnixStream>,
    pending: &mut Option<Pending>,
    exports: &mut Vec<thread::JoinHandle<()>>,
) -> Result<()> {
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false)?;
                handle_connection(s, vm, stopping, pending, exports)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn handle_connection(
    s: UnixStream,
    vm: &mut Vm,
    stopping: &mut Option<UnixStream>,
    pending: &mut Option<Pending>,
    exports: &mut Vec<thread::JoinHandle<()>>,
) -> Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let Ok(r) = recv_limited::<VmRequest>(&mut BufReader::new(&s), 64 << 20) else {
        return Ok(());
    };
    let stop = matches!(r.command, VmCommand::Control(SupervisorOp::Stop { .. }));
    exports.retain(|worker| !worker.is_finished());
    let streaming = std::cell::Cell::new(false);
    let checkpoint = matches!(
        r.command,
        VmCommand::Control(SupervisorOp::Checkpoint { .. })
    );
    let result = vm.handle(
        r,
        pending,
        &s,
        |snapshot| {
            let output = s.try_clone()?;
            output.set_write_timeout(Some(Duration::from_secs(60)))?;
            exports.push(thread::Builder::new().spawn(move || {
                if let Err(e) = snapshot.stream(&output) {
                    let _ = reply(&output, Err(e));
                }
            })?);
            streaming.set(true);
            Ok(())
        },
        |data| {
            streaming.set(true);
            send(&s, &SerialData { data })
        },
    );
    if checkpoint && result.is_ok() {
        return Ok(());
    }
    if result.is_err()
        && !vm.graceful
        && !matches!(
            vm.state.as_str(),
            "stopped" | "running" | "paused" | "deleted"
        )
    {
        vm.recover()?;
    }
    if stop && result.is_ok() {
        *stopping = Some(s);
    } else if !streaming.get() {
        let _ = reply(&s, result);
    }
    Ok(())
}

fn serial(v: &mut Vm) -> Result<()> {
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
    v.live.serial_writer = Some(Arc::new(
        File::options().read(true).write(true).open(&path)?,
    ));
    let mut pipe = File::open(path)?;
    let ring = v.live.log.clone();
    thread::spawn(move || {
        let mut buf = [0; 8192];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            let mut log = ring.lock().unwrap();
            fault_point!("lock.serial.write", continue);
            log.extend(&buf[..n]);
            let discard = log.len().saturating_sub(65536);
            log.drain(..discard);
        }
    });
    Ok(())
}
fn flush_serial(v: &mut Vm) {
    let path = v.dir().join("serial.log");
    if let Ok(log) = v.live.log.lock()
        && !log.is_empty()
    {
        let tmp = v.dir().join("serial.log.tmp");
        let mut bytes = Vec::with_capacity(log.len());
        let (a, b) = log.as_slices();
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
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
    v.live.serial_writer = None;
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
        && v.machine.backend == Backend::CloudHypervisor
        && v.machine.memory_mib != 0
    {
        v.live.memory = v.machine.memory_mib;
    }
    Ok(())
}
// Keep guest-controlled reads off the lifecycle command loop. A report
// belongs to one boot only, even when the VM is killed and restarted.
fn monitor(v: &mut Vm) {
    if !matches!(
        v.mode(),
        BootMode::Initrd | BootMode::Exec | BootMode::Container | BootMode::Linux
    ) || v.live.exit.is_some()
    {
        return;
    }
    v.live.report = Default::default();
    let vm = v.clone();
    thread::spawn(move || {
        let Some(w) = &vm.live.watch else { return };
        while matches!(w.wait_exit(Duration::from_millis(300)), Ok(false)) {
            if let Ok(status) = runtime::guest(&vm, Guest::Status)
                && let Ok(Some(code)) = serde_json::from_str::<Option<i32>>(&status)
            {
                let mut report = vm.live.report.lock().unwrap();
                fault_point!("lock.report.write", continue);
                *report = Some(code);
                break;
            }
        }
    });
}
fn boot(v: &mut Vm, mode: BootMode, restore: bool) -> Result<()> {
    v.live.active = Some(mode);
    // A temporary tools boot and the next disk boot can have different RAM.
    capacity(v)?;

    let start = if restore {
        Start::Restore(v.checkpoint.context("no checkpoint")?.dir(v).join("state"))
    } else {
        Start::Cold
    };
    v.live.exit = None;
    let _ = fs::remove_file(v.dir().join("serial.log"));
    v.live.log.lock().unwrap().clear();
    serial(v)?;
    runtime::boot(v, &start)?;

    Ok(())
}

fn guest_link(v: &Vm) -> Result<()> {
    if v.machine.interfaces == 0 || v.mode().firmware() {
        return Ok(());
    }
    let link = if v.machine.uplink != Access::None {
        Uplink::Host
    } else if v.machine.links.contains_key("0") {
        Uplink::Peer
    } else if v.machine.eth0_trunk() {
        Uplink::Trunk
    } else {
        Uplink::Offline
    };
    runtime::guest(v, Guest::Uplink(link))?;
    Ok(())
}

fn launch(v: &mut Vm, restore: bool) -> Result<()> {
    guest_link(v)?;
    if v.linux_init() {
        runtime::guest(v, Guest::Ready)?;
    } else if !restore {
        match v.mode() {
            BootMode::Container => {
                runtime::guest(v, Guest::Launch { tty: v.machine.tty })?;
            }
            BootMode::Systemd => {
                runtime::guest(v, Guest::Systemd)?;
            }
            _ => (),
        }
    }
    monitor(v);
    Ok(())
}
impl Vm {
    // Publish the disk-only copy through the inactive slot. A failure leaves
    // the full checkpoint reachable until the spec and slot commit together.
    fn downgrade(&mut self) -> Result<()> {
        self.live.saved_mode = None;
        self.live.saved_devices.clear();
        self.checkpoint = if self.machine.checkpoint == Checkpoint::Disk {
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
struct Pending {
    worker: thread::JoinHandle<Result<()>>,
    client: Option<UnixStream>,
}
impl Pending {
    fn finish(self, v: &mut Vm) {
        let result = self
            .worker
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("snapshot worker failed")))
            .and_then(|_| v.publish_checkpoint(true))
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
        if self.live.running {
            if self
                .live
                .watch
                .as_ref()
                .is_some_and(|w| matches!(w.wait_exit(Duration::ZERO), Ok(true)))
            {
                self.live.running = false;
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
        flush_serial(self);
        self.live.running = false;
        self.live.active = None;
        self.live.watch = None;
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
        ensure!(!self.machine.frozen, "frozen VM");
        ensure!(
            matches!(self.state.as_str(), "stopped" | "restarting"),
            "stop first"
        );
        if restore {
            ensure!(self.checkpoint.is_some(), "no checkpoint");
        }
        self.state(if restore { "restoring" } else { "starting" })?;
        let mut next = self.clone();
        if restore && let Some(slot) = next.checkpoint {
            let src = slot.dir(&next);
            volumes::restore(&mut next, &src)?;
        }
        let saved = next.live.saved_mode.filter(|_| restore);
        let mode = saved.or(temporary).unwrap_or(next.machine.mode);
        boot(&mut next, mode, saved.is_some())?;
        // Wire available peers before guest DHCP, then reconcile again at
        // publication in case both endpoints started concurrently.
        if !next.machine.links.is_empty() {
            let _guard = network::lock()?;
            network::wire(&next)?;
        }
        launch(&mut next, saved.is_some())?;
        next.live.publishing_boot = true;
        let _lock = network::lock()?;
        network::wire(&next)?;
        if next.machine != self.machine {
            next.state = "running".into();
            next.generation += 1;
            stage_publish(&mut db()?, &mut next)?.commit()?;
        } else {
            next.state("running")?;
        }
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
    fn publish_checkpoint(&mut self, capture: bool) -> Result<()> {
        let mut next = self.clone();
        next.checkpoint = capture.then(|| self.next_slot());
        next.live.saved_mode =
            (capture && self.machine.checkpoint == Checkpoint::Full).then(|| self.mode());
        next.live.saved_devices = if next.live.saved_mode.is_some() {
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
            return create_vm(&mut db()?, ns, NewVm::Copy(self));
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
            create_vm(&mut db()?, ns, NewVm::Copy(self))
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
    fn capture(&mut self, client: Option<UnixStream>) -> Result<Pending> {
        let guest = client.is_none();
        let running = self.state == "running";
        ensure!(running || self.state == "paused", "not running");
        ensure!(
            self.machine.checkpoint != Checkpoint::None,
            "checkpoints disabled"
        );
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
            let gate = if self.machine.checkpoint == Checkpoint::Full {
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
            let v = self.clone();
            let worker = thread::Builder::new().spawn(move || {
                if let Some(gate) = gate {
                    runtime::finish_snapshot(&v, &dir, gate)?;
                }
                Ok(())
            })?;
            if let Some(s) = &client {
                let _ = send(s, &json!({"type":"captured"}));
            }
            Ok(Pending { worker, client })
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
    fn update_network(&mut self, next: &mut Vm) -> Result<()> {
        let mut c = db()?;
        let change_host = self.lease.is_some() != (next.machine.uplink != Access::None);
        let change_guest = change_host
            || self.machine.eth0_trunk() != next.machine.eth0_trunk()
            || self.machine.links.get("0") != next.machine.links.get("0");
        let candidate = if change_host && self.lease.is_none() {
            Some(free_lease(&c)?)
        } else {
            None
        };
        let mut touched = false;
        let result = (|| -> Result<()> {
            if change_guest {
                // Detach the old DHCP server before asking eth0 for a new
                // lease. Recheck reciprocity after waiting for the guest.
                {
                    let _guard = network::lock()?;
                    if change_host {
                        touched = true;
                        if let Some(lease) = candidate {
                            network::configure_tap(self, lease)?;
                        } else {
                            network::disconnect(self)?;
                        }
                    }
                    network::wire(next)?;
                }
                guest_link(next)?;
            }
            let _guard = network::lock()?;
            let t = stage_publish(&mut c, next)?;
            if change_host {
                ensure!(
                    next.lease == candidate,
                    "uplink allocation changed, retry update"
                );
                if next.lease.is_some() {
                    network::attach(next)?;
                }
            } else if self.machine.uplink != next.machine.uplink {
                network::policy(next)?;
            }
            network::wire(next)?;
            t.commit()?;
            Ok(())
        })();
        if let Err(e) = result {
            let rollback = (|| -> Result<()> {
                let _guard = network::lock()?;
                if touched {
                    network::disconnect(self)?;
                    if let Some(lease) = self.lease {
                        network::attach(self)?;
                        network::configure_tap(self, lease)?;
                    }
                } else if self.lease.is_some() {
                    network::policy(self)?;
                }
                network::wire(self)
            })();
            if let Err(failure) = rollback {
                self.shutdown()?;
                return Err(e).context(format!("restoring network failed: {failure}"));
            }
            if change_guest {
                guest_link(self)?;
            }
            return Err(e);
        }
        Ok(())
    }
    fn update(&mut self, update: SpecUpdate, busy: bool) -> Result<Value> {
        let mut next = self.apply_update(&update)?;
        let mut original = self.machine.clone();
        let balloon = original.balloon_mib != next.machine.balloon_mib;
        let memory = original.memory_mib != next.machine.memory_mib;
        if balloon {
            next.live.oom = false;
        }
        if memory {
            ensure!(
                next.machine.backend == Backend::Firecracker
                    || (self.is_idle() && self.saved() != Checkpoint::Full),
                "Cloud Hypervisor memory changes require a stopped VM without a full checkpoint"
            );
        }
        original.balloon_mib = next.machine.balloon_mib;
        original.memory_mib = next.machine.memory_mib;
        ensure!(!busy || original == next.machine, "checkpoint in progress");
        ensure!(!next.machine.frozen || self.is_idle(), "running VM");
        let devices =
            original.disk != next.machine.disk || original.pmem_links != next.machine.pmem_links;
        let storage = original.volumes != next.machine.volumes || devices;
        original.volumes.clone_from(&next.machine.volumes);
        original.disk.clone_from(&next.machine.disk);
        original.pmem_links.clone_from(&next.machine.pmem_links);
        original.pmems = next.machine.pmems;
        original.frozen = next.machine.frozen;
        original.extensions.clone_from(&next.machine.extensions);
        original.checkpoint = next.machine.checkpoint;
        original.guest_checkpoint = next.machine.guest_checkpoint;
        original.exportable = next.machine.exportable;
        let network =
            original.uplink != next.machine.uplink || original.links != next.machine.links;
        original.uplink = next.machine.uplink;
        original.links.clone_from(&next.machine.links);
        ensure!(
            original == next.machine || (self.is_idle() && self.checkpoint.is_none()),
            "configuration requires cold stopped VM"
        );
        ensure!(
            self.state != "paused" || !(memory || balloon || network || devices),
            "resume first"
        );
        if self.is_idle() {
            capacity(&mut next)?;
        }
        let resize = self.live.running && (balloon || memory);
        let downgrade = next.saved() > next.machine.checkpoint;
        let _guard = storage.then(volumes::lock).transpose()?;
        let mut touched = false;
        if storage {
            volumes::begin(self, false, self.live.running && devices)?;
        }
        let result = (|| -> Result<()> {
            if storage {
                volumes::edit(self, &next)?;
                if devices && self.live.running {
                    runtime::devices::update(self, &mut next, &mut touched)?;
                }
            }
            if downgrade {
                next.downgrade()?;
            }
            if resize {
                if balloon && let Some(w) = &self.live.watch {
                    w.oom_reported();
                }
                runtime::memory::update(&mut next, &self.machine)?;
            }
            if network && self.live.running {
                self.update_network(&mut next)?;
            } else {
                stage_publish(&mut db()?, &mut next)?.commit()?;
            }
            Ok(())
        })();
        if storage {
            if result.is_ok() {
                if let Err(e) = volumes::finish(&next) {
                    eprintln!("volume cleanup: {e:#}");
                }
            } else {
                if touched {
                    self.shutdown()?;
                }
                volumes::rollback(self)?;
            }
        }
        if result.is_ok() {
            *self = next;
        } else if resize && self.live.running {
            let previous = (self.live.plugged_mib, self.live.balloon_mib);
            runtime::memory::update(self, &next.machine)
                .context("restoring previous memory and balloon targets")?;
            if previous != (self.live.plugged_mib, self.live.balloon_mib) {
                save(self)?;
            }
        }
        if downgrade {
            self.prune_checkpoints();
        }
        result?;
        Ok(self.resource())
    }
    fn replace(&mut self, from: &str, expected: &str, allowed: &[String]) -> Result<Value> {
        ensure!(from != self.id, "cannot replace a VM from itself");
        ensure!(export::vm_hash(self)? == expected, "VM hash mismatch");
        let mut c = db()?;
        // Never wait on another supervisor while holding our own lock.
        // Re-read after locking in case a replacement switched directories.
        let source = load(&c, &self.namespace, from)?;
        let dir = source.dir();
        let lock = File::open(&dir)?;
        lock.try_lock_shared().context("source VM busy")?;
        fault_point!("lock.replace.source");
        let source = load(&c, &self.namespace, from)?;
        ensure!(source.dir() == dir, "source VM changed");
        ensure!(source.state == "stopped", "stop source first");
        *self = replace_contents(&mut c, self, &source, allowed, capacity)?;
        Ok(self.resource())
    }
    fn handle(
        &mut self,
        r: VmRequest,
        pending: &mut Option<Pending>,
        socket: &UnixStream,
        export: impl FnOnce(export::Snapshot) -> Result<()>,
        send_serial: impl FnOnce(Vec<u8>) -> Result<()>,
    ) -> Result<Value> {
        use SupervisorOp::*;
        ensure!(
            r.namespace == self.namespace && r.vm == self.id,
            "unknown VM"
        );
        ensure!(
            pending.is_none()
                || matches!(
                    r.command,
                    VmCommand::Update(_)
                        | VmCommand::Control(Resume { .. } | Metrics { .. } | Serial { .. })
                ),
            "checkpoint in progress"
        );
        ensure!(!self.graceful, "VM is stopping");
        self.cpu_weight = cpu_weight(&db()?, &self.id)?;
        ensure!(
            !self.live.running
                || self.cpu_weight != 0
                || matches!(r.command, VmCommand::Control(Serial { .. })),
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
        let op = match r.command {
            VmCommand::Control(op) => op,
            VmCommand::Update(update) => return self.update(update, pending.is_some()),
            VmCommand::Remove => {
                ensure!(self.state == "stopped", "stop first");
                delete(self)?;
                self.state = "deleted".into();
                return Ok(json!({"deleted":true}));
            }
        };
        ensure!(op.target() == self.id, "unknown VM");
        match op {
            Export { .. } => {
                ensure!(self.state == "stopped", "stop first");
                export(export::Snapshot::capture(&*self)?)?;
                return Ok(Value::Null);
            }
            Serial { .. } => {
                let data = {
                    let v = &*self;
                    let log = v.live.log.lock().unwrap();
                    fault_point!("lock.serial.read");
                    if log.is_empty() && !v.live.running {
                        drop(log);
                        match File::open(v.dir().join("serial.log")) {
                            Ok(f) => {
                                let mut bytes = Vec::new();
                                f.take(65536).read_to_end(&mut bytes)?;
                                bytes
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                            Err(e) => return Err(e.into()),
                        }
                    } else {
                        log.iter().copied().collect::<Vec<_>>()
                    }
                };
                send_serial(data)?;
                return Ok(Value::Null);
            }
            Sync { .. } => {
                let v = &*self;
                ensure!(
                    v.state == "running" && !v.mode().firmware(),
                    "sync requires a running managed guest"
                );
                runtime::guest(v, Guest::Sync)?;
                return Ok(json!({}));
            }
            Metrics { .. } => {
                let v = &*self;
                let mut m = if v.live.running {
                    metrics::sample(v)?
                } else {
                    json!({})
                };
                m["disk_bytes"] = json!(metrics::disk_usage(&v.dir())?);
                m["capacity_bytes"] = json!(volumes::capacity(v)?);
                return Ok(m);
            }
            Start { initrd, exec, .. } => {
                let mode = match (initrd, exec) {
                    (true, true) => bail!("choose initrd or exec"),
                    (true, false) => Some(BootMode::Initrd),
                    (false, true) => Some(BootMode::Exec),
                    _ => None,
                };
                self.start(false, mode)?
            }
            Restore { .. } => self.start(true, None)?,
            Pause { .. } => self.set_paused(true)?,
            Resume { .. } => self.set_paused(false)?,
            Restart { .. } | Stop { .. } => {
                ensure!(self.live.running, "not running");
                match op {
                    Restart { .. } => self.restart()?,
                    _ => {
                        if self.state == "paused" {
                            self.set_paused(false)?;
                        }
                        self.stop()?;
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
                return Ok(json!({}));
            }
            Hash { .. } => return Ok(json!({"hash":export::vm_hash(self)?})),
            Replace {
                from,
                if_hash,
                allowed_extensions,
                ..
            } => return self.replace(&from, &if_hash, &allowed_extensions),
            Copy { to_namespace, .. } => {
                return self.copy(&to_namespace.unwrap_or_else(|| self.namespace.clone()));
            }
            Checkpoint { .. } => {
                *pending = Some(self.capture(Some(socket.try_clone()?))?);
                return Ok(Value::Null);
            }
            Discard { .. } => self.publish_checkpoint(false)?,
        }
        Ok(self.resource())
    }
    fn recover(&mut self) -> Result<()> {
        match self.state.as_str() {
            "running" | "paused" => {
                // After emergency kill the pmem helper may itself be wedged.
                // Tear it down before trying to negotiate another round.
                if runtime::pid(self)? == 0 {
                    return self.shutdown();
                }
                serial(self)?;
                if pmem::pending(self)? {
                    pmem::complete(self, false)?;
                }
                runtime::recover(self)?;
                monitor(self);
                let _guard = network::lock()?;
                if self.lease.is_some() {
                    network::policy(self)?;
                }
                network::wire(self)?;
                save(self)?;
            }
            "stopping" if self.graceful => {
                let pid = runtime::pid(self)?;
                self.live.running = pid != 0;
                if self.live.running {
                    if let Err(e) = runtime::watch(self, pid) {
                        if e.downcast_ref::<rustix::io::Errno>() != Some(&rustix::io::Errno::SRCH) {
                            return Err(e);
                        }
                        self.live.running = false;
                        self.live.watch = None;
                    } else {
                        serial(self)?;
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
    fn tick(&mut self, pending: &mut Option<Pending>) -> Result<()> {
        if self.graceful {
            if !self.live.running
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
        if !self.live.running {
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
        if self.live.exit.is_some() {
            return self.stop();
        }
        let report = {
            let mut report = self.live.report.lock().unwrap();
            fault_point!("lock.report.read", return Ok(()));
            report.take()
        };
        if let Some(code) = report {
            self.live.exit = Some((
                code,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs(),
            ));
            save(self)?;
            return self.stop();
        }
        let oom = w.oom_reported() && !self.live.oom;
        self.live.oom |= oom;
        let changed = runtime::memory::poll(self);
        if runtime::memory::poll_balloon(self) || changed || oom {
            save(self)?;
        }
        if pmem::pending(self)? {
            if !self.machine.guest_checkpoint {
                pmem::complete(self, false)?;
            } else {
                match self.capture(None) {
                    Ok(job) => *pending = Some(job),
                    Err(e) => eprintln!("guest checkpoint: {e:#}"),
                }
            }
        }
        Ok(())
    }
}

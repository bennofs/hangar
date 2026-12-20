//! One serialized command loop per pod, independent of the API listener.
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
    // A move commits in the destination supervisor. Keep the ownership
    // check cheap for idle sources and retire after any in-flight exports.
    let mut exists = catalog.prepare("SELECT EXISTS(SELECT 1 FROM pods WHERE id=?)")?;
    let mut owns_pod = || exists.query_row([id], |r| r.get::<_, bool>(0));
    if !owns_pod()? {
        return Ok(());
    }
    let mut p = supervisor_pod(&catalog, id)?;
    let startup_lock = if p.state == "stopped" {
        let lock = File::open(p.vms[0].dir())?;
        lock.lock()?;
        fault_point!("lock.pod.startup");
        if !owns_pod()? {
            return Ok(());
        }
        Some(lock)
    } else {
        None
    };
    for v in &mut p.vms {
        capacity(v)?;
    }
    p.prune_checkpoints();
    if let Err(e) = p.recover() {
        if p.state == "restoring" {
            return Err(e);
        }
        eprintln!("recovery: {e:#}");
        if !p.graceful {
            p.shutdown()?;
        }
    }
    drop(startup_lock);
    let path = root().join(format!("{id}.sock"));
    let mut listener = bind(&path)?;
    // Defer the stop reply while continuing to accept a client-directed kill.
    let mut stopping = None;
    let mut exports: Vec<thread::JoinHandle<()>> = Vec::new();
    let mut idle_since = p.is_idle().then(Instant::now);

    loop {
        if p.is_idle() {
            idle_since.get_or_insert_with(Instant::now);
        } else {
            idle_since = None;
        }
        exports.retain(|worker| !worker.is_finished());
        let timeout = match idle_since {
            Some(since) if exports.is_empty() => IDLE_TIMEOUT.saturating_sub(since.elapsed()),
            _ => Duration::from_millis(300),
        };
        let mut fd = [poll::readable(&listener)];
        let handled_command = poll::poll(&mut fd, Some(timeout))? != 0;
        if handled_command {
            let (s, _) = listener.accept()?;
            handle_connection(s, &mut p, &mut stopping, &mut exports)?;
            idle_since = p.is_idle().then(Instant::now);
        }
        exports.retain(|worker| !worker.is_finished());
        let idle_expired = p.is_idle()
            && idle_since.is_some_and(|s| s.elapsed() >= IDLE_TIMEOUT)
            && exports.is_empty();
        if p.state == "deleted" || idle_expired || (handled_command && p.is_idle() && !owns_pod()?)
        {
            let _ = fs::remove_file(&path);
            if p.is_idle() {
                drain_pending_commands(&listener, &mut p, &mut stopping, &mut exports)?;
                if p.state != "stopped" && p.state != "deleted" {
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
        if let Err(e) = p.tick() {
            eprintln!("monitor: {e:#}");
            if !p.graceful {
                p.shutdown()?;
            }
        }
        if p.state == "stopped"
            && let Some(s) = stopping.take()
        {
            let _ = reply(&s, Ok(p.resource()));
        }
    }
}

fn drain_pending_commands(
    listener: &UnixListener,
    p: &mut Pod,
    stopping: &mut Option<UnixStream>,
    exports: &mut Vec<thread::JoinHandle<()>>,
) -> Result<()> {
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false)?;
                handle_connection(s, p, stopping, exports)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn handle_connection(
    s: UnixStream,
    p: &mut Pod,
    stopping: &mut Option<UnixStream>,
    exports: &mut Vec<thread::JoinHandle<()>>,
) -> Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    let Ok(r) = recv_limited::<PodRequest>(&mut BufReader::new(&s), 64 << 20) else {
        return Ok(());
    };
    let stop = matches!(r.command, PodCommand::Control(SupervisorOp::Stop { .. }));
    exports.retain(|worker| !worker.is_finished());
    let streaming = std::cell::Cell::new(false);
    let result = p.handle(
        r,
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
    if result.is_err() && !p.graceful && !matches!(p.state.as_str(), "stopped" | "running") {
        p.recover()?;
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
    // Closing the last VM handle also releases the reader after a failed addition.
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
fn capacity(v: &mut Vm) -> Result<()> {
    (v.live.cpus, v.live.memory) = host_capacity()?;
    if v.machine.backend == Backend::CloudHypervisor && v.machine.memory_mib != 0 {
        v.live.memory = v.machine.memory_mib;
    }
    Ok(())
}
// Keep guest-controlled reads off the lifecycle command loop. A report
// belongs to one boot only, even when the VM is killed and restarted.
fn monitor(v: &mut Vm) {
    if !matches!(
        v.mode(),
        BootMode::Initrd | BootMode::Exec | BootMode::Container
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
    ensure!(
        mode != BootMode::Initrd || v.live.memory >= 512,
        "initrd requires 512 MiB"
    );
    v.live.active = Some(mode);
    v.live.retry = None;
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
    v.live.booted = Some(Instant::now());
    if !restore {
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
impl Pod {
    fn is_idle(&self) -> bool {
        self.state == "stopped" && !self.graceful
    }

    fn state(&mut self, state: &str) -> Result<()> {
        self.state = state.into();
        save(self, None)
    }
    fn stop(&mut self) -> Result<()> {
        self.graceful = true;
        self.state("stopping")?;
        self.request_poweroff()
    }
    fn request_poweroff(&mut self) -> Result<()> {
        let mut failure = None;
        for v in &mut self.vms {
            if v.live.running {
                if v.live
                    .watch
                    .as_ref()
                    .is_some_and(|w| matches!(w.wait_exit(Duration::ZERO), Ok(true)))
                {
                    v.live.running = false;
                    continue;
                }
                match runtime::request_poweroff(v) {
                    Ok(stream) => v.live.poweroff = stream.map(Arc::new),
                    Err(e) => failure = Some(e),
                }
            }
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
    fn shutdown(&mut self) -> Result<()> {
        self.graceful = false;
        self.state("stopping")?;
        self.cleanup()?;
        self.state("stopped")
    }
    fn cleanup(&mut self) -> Result<()> {
        for v in &mut self.vms {
            runtime::stop(v)?;
            flush_serial(v);
            v.live.running = false;
            v.live.active = None;
            v.live.watch = None;
            v.live.poweroff = None;
        }
        Ok(())
    }
    // A restored guest may write its disk before another VM in the pod
    // fails to boot. Keep the previous files until the entire start commits.
    fn rollback_start(&mut self) -> Result<()> {
        self.cleanup()?;
        if self.state == "restoring" {
            for v in &self.vms {
                for name in ["disk", "tpm-state"] {
                    let old = v.dir().join(format!("{name}.before"));
                    if old.try_exists()? {
                        fs::rename(old, v.dir().join(name))?;
                    }
                }
            }
        }
        self.state("stopped")
    }
    fn remove_restore_backups(&self) {
        for v in &self.vms {
            for name in ["disk.before", "tpm-state.before"] {
                let _ = fs::remove_file(v.dir().join(name));
            }
        }
    }
    fn start(&mut self, restore: bool, temporary: Option<BootMode>) -> Result<()> {
        ensure!(!self.spec.frozen, "frozen pod");
        ensure!(self.state == "stopped", "stop first");
        if restore {
            ensure!(
                self.vms.iter().any(|v| v.checkpoint.is_some()),
                "no checkpoint"
            );
            for v in &self.vms {
                for name in ["disk.before", "tpm-state.before"] {
                    let path = v.dir().join(name);
                    if path.try_exists()? {
                        fs::remove_file(path)?;
                    }
                }
            }
        }
        self.state(if restore { "restoring" } else { "starting" })?;
        let mut next = self.clone();
        for v in next.vms.iter_mut().rev() {
            if restore && let Some(slot) = v.checkpoint {
                let src = slot.dir(v);
                for name in ["disk", "tpm-state"] {
                    let path = v.dir().join(name);
                    if path.try_exists()? {
                        fs::rename(path, v.dir().join(format!("{name}.before")))?;
                    }
                }
                runtime::clone_storage(&src, &v.dir())?;
            }
            let saved = v.live.saved_mode.filter(|_| restore);
            let mode = saved
                .or(temporary.filter(|_| v.index == 0))
                .unwrap_or(v.machine.mode);
            v.live.failures = 0;
            boot(v, mode, saved.is_some())?;
        }
        network::wire(&next.vms, &next.spec.links)?;
        next.state("running")?;
        *self = next;
        self.remove_restore_backups();
        Ok(())
    }
    fn restart(&mut self, i: usize) -> Result<()> {
        if i == 0 {
            self.state("restarting")?;
        }
        let result = (|| -> Result<()> {
            let v = &mut self.vms[i];
            runtime::stop(v)?;
            flush_serial(v);
            v.live.running = false;
            v.live.watch = None;
            boot(v, v.machine.mode, false)?;
            network::wire(&self.vms, &self.spec.links)
        })();
        if let Err(e) = result {
            if i != 0 {
                self.vms[i].live.running = false;
                self.vms[i].live.watch = None;
                self.schedule_restart(i);
            }
            return Err(e);
        }
        if i == 0 {
            self.state("running")?;
        }
        Ok(())
    }
    // The catalog selects a slot per VM. Abandoned writes and
    // superseded slots can be reclaimed after a crash without guessing.
    fn prune_checkpoints(&self) {
        for v in &self.vms {
            if let Err(e) = runtime::clear_snapshot_files(v) {
                eprintln!("removing staged snapshot for {}: {e}", v.id);
            }
            for slot in [Slot::A, Slot::B] {
                if Some(slot) != v.checkpoint
                    && let Err(e) = fs::remove_dir_all(slot.dir(v))
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    eprintln!("removing unused checkpoint for {}: {e}", v.id);
                }
            }
        }
    }
    fn publish_checkpoint(&mut self, capture: bool) -> Result<()> {
        let mut next = self.clone();
        for v in &mut next.vms {
            let kind = if capture {
                v.machine.checkpoint
            } else {
                Checkpoint::None
            };
            v.checkpoint = (kind != Checkpoint::None).then(|| v.next_slot());
            v.live.saved_mode = (kind == Checkpoint::Full).then(|| v.mode());
        }
        save(&next, None)?;
        *self = next;
        self.prune_checkpoints();
        Ok(())
    }
    fn capture(&mut self, copy_to: Option<String>, guest: Option<usize>) -> Result<Value> {
        if self.state != "running" {
            ensure!(self.state == "stopped", "not running");
            let ns = copy_to.context("not running")?;
            return create_pod(&mut db()?, &ns, NewPod::Copy(self));
        }
        let mut pending = guest;
        ensure!(
            copy_to.is_some()
                || self
                    .vms
                    .iter()
                    .any(|v| v.machine.checkpoint != Checkpoint::None),
            "no VM permits checkpoints"
        );
        let result = (|| -> Result<Value> {
            for v in &self.vms {
                runtime::verify(v)?;
                if copy_to.is_some() && !v.mode().firmware() {
                    runtime::guest(v, Guest::Sync)?;
                }
            }
            if guest.is_some() {
                fault_point!("pmem.request");
            }
            for v in &self.vms {
                runtime::pause(v, true)?;
            }
            fault_point!("snapshot.paused");
            if let Some(ns) = copy_to {
                return create_pod(&mut db()?, &ns, NewPod::Copy(self));
            }
            let mut gates = Vec::new();
            for v in &self.vms {
                if v.machine.checkpoint == Checkpoint::None {
                    continue;
                }
                let dir = v.next_slot().dir(v);
                fs::create_dir(&dir)?;
                if v.machine.checkpoint == Checkpoint::Full {
                    gates.push((v.index, pmem::snapshot(v, guest == Some(v.index))?));
                    runtime::snapshot(v, &dir)?;
                } else {
                    runtime::clone_storage(&v.dir(), &dir)?;
                    fs::create_dir(dir.join("state"))?;
                }
            }
            // Acknowledge capture before resuming. Publication and RAM
            // sparsification can still fail after the guest sees success.
            if let Some(i) = guest {
                fault_point!("pmem.captured");
                pmem::complete(&self.vms[i], true)?;
                pending = None;
                fault_point!("pmem.completed");
            }
            for v in &self.vms {
                runtime::ensure_running(v)?;
            }
            for (i, gate) in gates {
                let v = &self.vms[i];
                runtime::finish_snapshot(v, &v.next_slot().dir(v), gate)?;
            }
            self.publish_checkpoint(true)?;
            Ok(self.resource())
        })();
        if result.is_ok() {
            return result;
        }
        self.prune_checkpoints();
        // A broken helper must not strand the other members paused.
        let mut failure = pending.and_then(|i| pmem::complete(&self.vms[i], false).err());
        for v in &self.vms {
            if let Err(e) = runtime::ensure_running(v) {
                failure = Some(e);
            }
        }
        if let Some(e) = failure {
            self.shutdown()?;
            return Err(e.context("resuming source after capture"));
        }
        result
    }
    fn receive_vm(
        &mut self,
        source: &str,
        id: &str,
        generation: u64,
        spec: Machine,
    ) -> Result<Value> {
        ensure!(
            source != self.id && !self.spec.frozen,
            "invalid or frozen destination"
        );
        let mut c = db()?;
        let dir = load(&c, &self.namespace, source)?.vms[0].dir();
        let lock = File::open(&dir)?;
        lock.try_lock().context("source pod busy")?;
        fault_point!("lock.move.source");
        check_source(&c, source)?;
        let src = load(&c, &self.namespace, source)?;
        ensure!(
            src.state == "stopped" && !src.spec.frozen,
            "source must be stopped and unfrozen"
        );
        ensure!(
            src.vms.len() == 1 && src.vms[0].dir() == dir,
            "only a standalone main VM can move"
        );
        let mut v = src.vm(id)?.clone();
        check_generation(generation, v.generation)?;
        capacity(&mut v)?;
        ensure!(
            spec == v.machine,
            "move and configuration changes must be separate"
        );
        v.pod = self.id.clone();
        v.index = self.vms.len();
        v.generation += 1;
        let mut next = self.clone();
        next.vms.push(v);
        next.validate()?;
        move_vm(&mut c, &src, &mut next, |v| boot(v, v.machine.mode, false))?;
        *self = next;
        Ok(self.vm(id)?.resource())
    }
    fn delete_vm(&mut self, id: &str) -> Result<Value> {
        let i = self.vm(id)?.index;
        ensure!(
            i != 0 && !self.spec.frozen,
            "only sidecars in unfrozen pods can be removed"
        );
        ensure!(
            !self.spec.links.iter().flatten().any(|(vm, _)| vm == id),
            "remove links to this VM first"
        );
        let mut next = self.clone();
        let mut v = next.vms.remove(i);
        for (index, member) in next.vms.iter_mut().enumerate().skip(i) {
            member.index = index;
        }
        next.validate()?;
        let mut c = db()?;
        if self.state == "running" {
            runtime::stop(&v)?;
            flush_serial(&mut v);
        }
        remove_sidecar(&mut c, &next, &v)?;
        *self = next;
        if let Err(e) = recover_provisioning(&mut c, Some(&self.id)) {
            eprintln!("retiring sidecar: {e}");
        }
        Ok(json!({"deleted":true}))
    }
    fn update_uplink(&mut self, next: &mut Pod, i: usize) -> Result<()> {
        let old = &self.vms[i];
        let mut c = db()?;
        // Never hold the catalog writer lock while waiting for a guest.
        // Confirm the candidate is still ours before enabling host routing.
        let candidate = next.vms[i]
            .machine
            .uplink
            .then(|| free_lease(&c))
            .transpose()?;
        let configure = |lease: Option<network::Lease>| -> Result<()> {
            if !old.mode().firmware() {
                runtime::guest(
                    old,
                    Guest::Uplink(
                        lease.map(network::Lease::addresses).unwrap_or_default(),
                        lease.map_or(0, |l| l.bits),
                    ),
                )?;
            }
            Ok(())
        };
        let mut touched = false;
        let result = (|| -> Result<()> {
            configure(candidate)?;
            let t = stage_publish(&mut c, next, Some(i))?;
            let vm = &next.vms[i];
            ensure!(
                vm.lease == candidate,
                "uplink allocation changed, retry update"
            );
            touched = true;
            if vm.lease.is_some() {
                network::connect(vm)?;
            } else {
                network::disconnect(vm)?;
            }
            t.commit()?;
            Ok(())
        })();
        if let Err(e) = result {
            if touched {
                let rollback = network::disconnect(old).and_then(|_| {
                    if old.lease.is_some() {
                        network::connect(old)?;
                    }
                    Ok(())
                });
                if let Err(failure) = rollback {
                    self.shutdown()?;
                    return Err(e).context(format!("restoring host uplink failed: {failure}"));
                }
            }
            // An unresponsive guest must not force a reboot of the pod.
            if let Err(failure) = configure(old.lease) {
                return Err(e).context(format!("restoring guest uplink failed: {failure}"));
            }
            return Err(e);
        }
        Ok(())
    }
    fn update(&mut self, update: SpecUpdate) -> Result<Value> {
        let (mut next, index) = self.apply_update(&update)?;
        if let Some(i) = index {
            let vm = &mut next.vms[i];
            let mut original = self.vms[i].machine.clone();
            original.checkpoint = vm.machine.checkpoint;
            original.guest_checkpoint = vm.machine.guest_checkpoint;
            let uplink = self.state == "running" && original.uplink != vm.machine.uplink;
            let balloon = self.state == "running" && original.balloon_mib != vm.machine.balloon_mib;
            if original.balloon_mib != vm.machine.balloon_mib {
                vm.live.oom = false;
                original.balloon_mib = vm.machine.balloon_mib;
            }
            let memory = original.memory_mib != vm.machine.memory_mib;
            if memory {
                ensure!(
                    vm.machine.backend == Backend::Firecracker
                        || (self.state == "stopped" && vm.saved() != Checkpoint::Full),
                    "Cloud Hypervisor memory changes require a stopped VM without a full checkpoint"
                );
                original.memory_mib = vm.machine.memory_mib;
            }
            let resize = memory && self.state == "running";
            if uplink || balloon || resize {
                ensure!(vm.live.running, "VM is restarting");
                original.uplink = vm.machine.uplink;
            }
            ensure!(
                original == vm.machine || (self.state == "stopped" && vm.checkpoint.is_none()),
                "configuration requires cold stopped VM"
            );
            if self.state == "stopped" {
                capacity(vm)?;
            }
            let downgrade = vm.saved() > vm.machine.checkpoint;
            let result = (|| -> Result<()> {
                if downgrade {
                    next.vms[i].downgrade()?;
                }
                if balloon && let Some(w) = &self.vms[i].live.watch {
                    // A change acknowledges pressure under the old target.
                    w.oom_reported();
                }
                if resize || balloon {
                    runtime::memory::update(&mut next.vms[i], &self.vms[i].machine)?;
                }
                if uplink {
                    self.update_uplink(&mut next, i)
                } else {
                    publish(&mut db()?, &mut next, index)
                }
            })();
            if result.is_ok() {
                *self = next;
            } else if (resize || balloon) && self.vms[i].live.running {
                let old = &mut self.vms[i];
                let previous = (old.live.plugged_mib, old.live.balloon_mib);
                runtime::memory::update(old, &next.vms[i].machine)
                    .context("restoring previous memory and balloon targets")?;
                if previous != (old.live.plugged_mib, old.live.balloon_mib) {
                    save(self, Some(i))?;
                }
            }
            if downgrade {
                self.prune_checkpoints();
            }
            result?;
            return Ok(self.vms[i].resource());
        }
        ensure!(!next.spec.frozen || self.state != "running", "running pod");
        if self.state == "running" && next.spec.links != self.spec.links {
            let update = network::wire(&self.vms, &next.spec.links)
                .and_then(|_| publish(&mut db()?, &mut next, index));
            if let Err(e) = update {
                if network::wire(&self.vms, &self.spec.links).is_err() {
                    self.shutdown()?;
                }
                return Err(e);
            }
        } else {
            publish(&mut db()?, &mut next, index)?;
        }
        *self = next;
        Ok(self.resource())
    }
    fn replace(&mut self, from: &str, expected: &str) -> Result<Value> {
        ensure!(from != self.id, "cannot replace a pod from itself");
        ensure!(export::pod_hash(self)? == expected, "pod hash mismatch");
        let mut c = db()?;
        // Never wait on another supervisor while holding our own lock.
        // Re-read after locking in case a replacement switched directories.
        let source = load(&c, &self.namespace, from)?;
        let dir = source.vms[0].dir();
        let lock = File::open(&dir)?;
        lock.try_lock_shared().context("source pod busy")?;
        fault_point!("lock.replace.source");
        let source = load(&c, &self.namespace, from)?;
        ensure!(source.vms[0].dir() == dir, "source pod changed");
        ensure!(source.state == "stopped", "stop source first");
        *self = replace_contents(&mut c, self, &source, capacity)?;
        Ok(self.resource())
    }
    fn handle(
        &mut self,
        r: PodRequest,
        export: impl FnOnce(export::Snapshot) -> Result<()>,
        send_serial: impl FnOnce(Vec<u8>) -> Result<()>,
    ) -> Result<Value> {
        use SupervisorOp::*;
        ensure!(
            r.namespace == self.namespace && r.pod == self.id,
            "unknown pod"
        );
        if self.graceful {
            ensure!(
                matches!(r.command, PodCommand::Control(Kill(KillTarget::Pod { .. }))),
                "pod is stopping"
            );
            self.shutdown()?;
            return Ok(self.resource());
        }
        // Another pod may be reading our stopped storage for a replacement.
        // Starting a guest also goes through this lock before publishing starting.
        let _guard = if self.state == "stopped" {
            let dir = File::open(self.vms[0].dir())?;
            dir.lock()?;
            fault_point!("lock.pod.command");
            check_source(&db()?, &self.id)?;
            Some(dir)
        } else {
            None
        };
        let op = match r.command {
            PodCommand::Control(op) => op,
            PodCommand::Move {
                source,
                vm,
                generation,
                spec,
            } => return self.receive_vm(&source, &vm, generation, spec),
            PodCommand::DeleteVm(id) => return self.delete_vm(&id),
            PodCommand::Update(update) => return self.update(update),
            PodCommand::Remove => {
                ensure!(self.state == "stopped", "stop first");
                delete(self)?;
                self.state = "deleted".into();
                return Ok(json!({"deleted":true}));
            }
        };
        match op {
            Export { vm } => {
                ensure!(self.state == "stopped", "stop first");
                export(export::Snapshot::capture(self.vm(&vm)?)?)?;
                return Ok(Value::Null);
            }
            Serial { vm } => {
                let data = {
                    let v = self.vm(&vm)?;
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
            Sync { vm } => {
                let v = self.vm(&vm)?;
                ensure!(
                    v.live.running && !v.mode().firmware(),
                    "sync requires a running managed guest"
                );
                runtime::guest(v, Guest::Sync)?;
                return Ok(json!({}));
            }
            Metrics { vm } => {
                let v = self.vm(&vm)?;
                let mut m = if v.live.running {
                    metrics::sample(v)?
                } else {
                    json!({})
                };
                let meta = v.dir().join("disk").metadata()?;
                m["disk_bytes"] = json!(metrics::disk_usage(&v.dir())?);
                m["capacity_bytes"] = json!(meta.len());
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
            Stop { .. } | Kill(_) => {
                ensure!(self.state == "running", "not running");
                match op {
                    Kill(KillTarget::Vm { vm }) => self.restart(self.vm(&vm)?.index)?,
                    Kill(KillTarget::Pod { .. }) => self.shutdown()?,
                    _ => self.stop()?,
                }
            }
            Hash { .. } => return Ok(json!({"hash":export::pod_hash(self)?})),
            Replace { from, if_hash, .. } => return self.replace(&from, &if_hash),
            Copy { to_namespace, .. } => {
                return self.capture(
                    Some(to_namespace.unwrap_or_else(|| self.namespace.clone())),
                    None,
                );
            }
            Checkpoint { .. } => return self.capture(None, None),
            Discard { .. } => self.publish_checkpoint(false)?,
        }
        Ok(self.resource())
    }
    fn recover(&mut self) -> Result<()> {
        match self.state.as_str() {
            "running" => {
                self.remove_restore_backups();
                for v in &mut self.vms {
                    let p = runtime::pid(v)?;
                    if v.index != 0 && p == 0 {
                        v.live.running = false;
                        v.live.watch = None;
                        v.live.retry = Some(Instant::now());
                        continue;
                    }
                    serial(v)?;
                    // A lost supervisor cannot certify an in-flight capture.
                    // Completed rounds survive independently in the helper.
                    if pmem::pending(v)? {
                        pmem::complete(v, false)?;
                    }
                    runtime::recover(v)?;
                    if v.live.exit.is_some() && v.index != 0 {
                        v.live.retry = Some(Instant::now());
                    } else {
                        monitor(v);
                    }
                }
                network::wire(&self.vms, &self.spec.links)?;
                save(self, None)?;
            }
            "stopping" if self.graceful => {
                for v in &mut self.vms {
                    let pid = runtime::pid(v)?;
                    v.live.running = pid != 0;
                    if v.live.running {
                        if let Err(e) = runtime::watch(v, pid) {
                            if e.downcast_ref::<rustix::io::Errno>()
                                == Some(&rustix::io::Errno::SRCH)
                            {
                                v.live.running = false;
                                v.live.watch = None;
                                continue;
                            }
                            return Err(e);
                        }
                        serial(v)?;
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
    // Delay repeated early sidecar failures without blocking the command loop.
    fn schedule_restart(&mut self, i: usize) {
        let live = &mut self.vms[i].live;
        if live
            .booted
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(30))
        {
            live.failures = 0;
        }
        live.retry = Some(Instant::now() + Duration::from_millis(250 << live.failures.min(7)));
        live.failures = live.failures.saturating_add(1);
    }
    fn guest_requests(&mut self) -> Result<()> {
        // Bound guest work to one capture per command-loop iteration. Check
        // live policy here, serialized with updates, never in the guest.
        for v in &self.vms {
            if !v.live.running || v.live.retry.is_some() || !pmem::pending(v)? {
                continue;
            }
            if self.graceful || !v.machine.guest_checkpoint {
                pmem::complete(v, false)?;
                continue;
            }
            let i = v.index;
            if let Err(e) = self.capture(None, Some(i)) {
                eprintln!("guest checkpoint: {e:#}");
            }
            break;
        }
        Ok(())
    }
    fn tick(&mut self) -> Result<()> {
        if self.graceful {
            for i in 0..self.vms.len() {
                let v = &mut self.vms[i];
                if v.live.running
                    && v.live
                        .watch
                        .as_ref()
                        .context("missing pidfd")?
                        .wait_exit(Duration::ZERO)?
                {
                    v.live.running = false;
                    v.live.poweroff = None;
                    save(self, Some(i))?;
                }
            }
            if self.vms.iter().all(|v| !v.live.running) {
                self.cleanup()?;
                self.graceful = false;
                self.state("stopped")?;
            }
            return self.guest_requests();
        }
        if self.state != "running" {
            return Ok(());
        }
        if self.vms[0].live.exit.is_some() {
            return self.stop();
        }
        for i in 0..self.vms.len() {
            let v = &self.vms[i];
            if let Some(deadline) = v.live.retry {
                if Instant::now() >= deadline
                    && let Err(e) = self.restart(i)
                {
                    if i != 0 {
                        eprintln!("sidecar {} restart failed: {e:#}", self.vms[i].id);
                        return Ok(());
                    }
                    return Err(e);
                }
                continue;
            }
            let w = v.live.watch.as_ref().context("missing pidfd")?;
            if w.wait_exit(Duration::ZERO)? {
                if i != 0 {
                    self.vms[i].live.running = false;
                    self.vms[i].live.watch = None;
                    self.schedule_restart(i);
                    continue;
                }
                if w.reboot_requested() {
                    return self.restart(i);
                }
                return self.shutdown();
            }
            let report = {
                let mut report = v.live.report.lock().unwrap();
                fault_point!("lock.report.read", continue);
                report.take()
            };
            if let Some(code) = report {
                self.vms[i].live.exit = Some((
                    code,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_secs(),
                ));
                save(self, Some(i))?;
                if i == 0 {
                    return self.stop();
                }
                self.schedule_restart(i);
            } else {
                let oom = w.oom_reported() && !v.live.oom;
                let v = &mut self.vms[i];
                v.live.oom |= oom;
                let memory_changed = runtime::memory::poll(v);
                if runtime::memory::poll_balloon(v) || memory_changed || oom {
                    save(self, Some(i))?;
                }
            }
        }
        self.guest_requests()
    }
}
#[cfg(test)]
mod crash_tests {
    use super::*;

    fn add_standalone(p: &mut Pod, machine: Machine) -> Result<()> {
        let created = create_pod(&mut db()?, &p.namespace, NewPod::Blank(machine.clone()))?;
        p.receive_vm(
            created["pod"].as_str().unwrap(),
            created["vm"].as_str().unwrap(),
            1,
            machine,
        )?;
        Ok(())
    }
    #[test]
    fn no_orphans_after_create() -> Result<()> {
        check_recovery("create")
    }

    #[test]
    fn no_orphans_after_delete() -> Result<()> {
        check_recovery("delete")
    }

    #[test]
    fn no_orphans_after_copy() -> Result<()> {
        check_recovery("copy")
    }

    #[test]
    fn no_orphans_after_live_move() -> Result<()> {
        check_recovery("add")
    }

    #[test]
    #[ignore = "requires root and reflink-capable TMPDIR"]
    fn atomic_replace() -> Result<()> {
        check_recovery("replace")
    }

    fn check_recovery(operation: &str) -> Result<()> {
        let path = env::temp_dir().join(format!("pasiv-{}", random(12)?));
        fs::create_dir(&path)?;
        let run = |phase: &str| {
            Command::new(env::current_exe()?)
                .args(["--exact", "supervisor::crash_tests::worker", "--ignored"])
                .env("PASIV_TEST_ROOT", &path)
                .env("PASIV_TEST_OPERATION", operation)
                .env("PASIV_TEST_PHASE", phase)
                .status()
        };
        let result = (|| -> Result<()> {
            ensure!(run("setup")?.success(), "setup failed");
            let point = if operation == "delete" {
                "delete.committed"
            } else if operation == "replace" {
                "replace.staged"
            } else if operation == "copy" || operation == "add" {
                "clone.created"
            } else {
                "storage.ready"
            };
            let fault = path.join("fault");
            fs::write(&fault, format!("crash:{point}"))?;
            ensure!(
                run("operate")?.code() == Some(86),
                "did not crash at {point}"
            );
            ensure!(!fault.try_exists()?, "fault was not consumed");
            ensure!(run("recover")?.success(), "recovery failed");
            Ok(())
        })();
        fs::remove_dir_all(path)?;
        result
    }

    #[test]
    #[ignore = "subprocess for crash recovery tests"]
    fn worker() -> Result<()> {
        let operation = env::var("PASIV_TEST_OPERATION")?;
        let phase = env::var("PASIV_TEST_PHASE")?;
        ensure!(env::var_os("PASIV_TEST_ROOT").is_some());
        POOL.set(network::Pool::parse([])?).unwrap();
        if phase == "setup" || phase == "recover" {
            let interrupted = init()?;
            if phase == "recover" {
                assert_eq!(
                    interrupted.len(),
                    usize::from(operation != "create" && operation != "delete")
                );
            }
        }
        let mut c = db()?;
        if operation == "replace" {
            return replacement_worker(&mut c, &phase);
        }
        match phase.as_str() {
            "setup" => {
                if operation != "create" {
                    create_pod(&mut c, "test", NewPod::Blank(Machine::default()))?;
                    if operation == "copy" {
                        // Crash on the first disk, before the second directory exists.
                        add_standalone(&mut all_pods(&c)?.remove(0), Machine::default())?;
                    } else if operation == "add" {
                        create_pod(&mut c, "test", NewPod::Blank(Machine::default()))?;
                    }
                }
            }
            "recover" => {
                let pods = all_pods(&c)?;
                assert_eq!(
                    pods.len(),
                    match operation.as_str() {
                        "create" | "delete" => 0,
                        "add" => 2,
                        _ => 1,
                    }
                );
                let mut expected = BTreeSet::new();
                for pod in pods {
                    recover_provisioning(&mut c, Some(&pod.id))?;
                    assert_eq!(pod.vms.len(), if operation == "copy" { 2 } else { 1 });
                    for vm in pod.vms {
                        assert!(vm.dir().join("disk").is_file());
                        expected.insert(vm.dir());
                    }
                }
                assert_eq!(
                    c.query_row("SELECT count(*) FROM storage_journal", [], |row| row
                        .get::<_, i64>(0))?,
                    0
                );
                let mut actual = BTreeSet::new();
                for entry in fs::read_dir(root())? {
                    let entry = entry?;
                    if entry.file_type()?.is_dir() {
                        actual.insert(entry.path());
                    }
                }
                assert_eq!(actual, expected, "orphaned VM storage after {operation}");
            }
            _ => {
                if operation == "delete" {
                    delete(&all_pods(&c)?.remove(0))?;
                } else if operation == "create" {
                    create_pod(&mut c, "test", NewPod::Blank(Machine::default()))?;
                } else {
                    let mut pod = all_pods(&c)?.remove(0);
                    if operation == "copy" {
                        create_pod(&mut c, "test", NewPod::Copy(&pod))?;
                    } else {
                        pod.state = "running".into();
                        let src = all_pods(&c)?.remove(1);
                        let vm = &src.vms[0];
                        pod.receive_vm(&src.id, &vm.id, vm.generation, vm.machine.clone())?;
                    }
                }
                bail!("operation completed without crashing");
            }
        }
        Ok(())
    }
    fn replacement_worker(c: &mut Connection, phase: &str) -> Result<()> {
        use export::pod_hash;
        if phase == "setup" {
            let machine = Machine {
                uplink: true,
                interfaces: 2,
                ..Default::default()
            };
            create_pod(c, "test", NewPod::Blank(machine))?;
            let mut target = all_pods(c)?.remove(0);
            target.update(SpecUpdate::Pod {
                generation: 1,
                spec: PodSpec {
                    frozen: true,
                    links: vec![],
                },
            })?;
            let copy = create_pod(c, "test", NewPod::Copy(&target))?;
            let mut src = load(c, "test", copy["pod"].as_str().unwrap())?;
            assert_eq!(pod_hash(&target)?, pod_hash(&src)?);
            add_standalone(
                &mut src,
                Machine {
                    interfaces: 2,
                    ..Default::default()
                },
            )?;
            src.update(SpecUpdate::Pod {
                generation: 1,
                spec: PodSpec {
                    frozen: false,
                    links: vec![[(src.vms[0].id.clone(), 1), (src.vms[1].id.clone(), 1)]],
                },
            })?;
            for v in &src.vms {
                fs::write(v.dir().join("disk"), b"new data")?;
                fs::write(v.dir().join("tpm-state"), b"tpm")?;
                let cp = Slot::B.dir(v);
                fs::create_dir_all(cp.join("state"))?;
                fs::write(cp.join("disk"), b"saved")?;
                fs::write(cp.join("state/config"), b"config")?;
            }
            for v in &mut src.vms {
                v.checkpoint = Some(Slot::B);
                v.live.saved_mode = Some(v.machine.mode);
            }
            return save(&src, None);
        }
        let mut pods = all_pods(c)?;
        let mut target = pods.remove(pods.iter().position(|p| p.spec.frozen).unwrap());
        let src = pods.remove(0);
        let before = pod_hash(&target)?;
        let after = pod_hash(&src)?;
        assert_ne!(before, after);
        let original = target.vms[0].clone();
        if phase == "operate" {
            target.replace(&src.id, &before)?;
            bail!("expected crash");
        }
        recover_provisioning(c, Some(&target.id))?;
        assert_eq!(target.vms.len(), 1);
        assert!(target.replace(&src.id, &after).is_err());
        assert_eq!(before, pod_hash(&target)?);
        let guard = File::open(src.vms[0].dir())?;
        guard.lock()?;
        fault_point!("lock.test.source");
        assert!(target.replace(&src.id, &before).is_err());
        drop(guard);
        let request = PodRequest {
            namespace: target.namespace.clone(),
            pod: target.id.clone(),
            command: PodCommand::Control(SupervisorOp::Replace {
                pod: target.id.clone(),
                from: src.id.clone(),
                if_hash: before.clone(),
            }),
        };
        let response = target.handle(request, |_| unreachable!(), |_| unreachable!())?;
        assert_eq!(response, target.resource());
        assert!(target.vms.iter().all(|v| v.checkpoint == Some(Slot::A)));
        assert_eq!(target.vms[0].id, original.id);
        assert_eq!(
            target.vms[0].lease.unwrap().guest,
            original.lease.unwrap().guest
        );
        assert!(target.spec.frozen);
        assert_eq!(after, pod_hash(&load(c, "test", &target.id)?)?);
        assert_eq!(after, pod_hash(&src)?);
        assert!(!original.dir().exists());
        assert!(target.replace(&src.id, &before).is_err());
        let mut edited = src.clone();
        edited.spec.links.clear();
        assert_ne!(after, pod_hash(&edited)?);
        edited = src.clone();
        edited.vms[1].machine.tty = true;
        assert_ne!(after, pod_hash(&edited)?);
        for name in [
            "disk",
            "tpm-state",
            "checkpoint-b/disk",
            "checkpoint-b/state/config",
        ] {
            let path = src.vms[0].dir().join(name);
            let original = fs::read(&path)?;
            fs::write(&path, b"edited")?;
            assert_ne!(after, pod_hash(&src)?, "{name}");
            assert_eq!(after, pod_hash(&target)?);
            fs::write(path, original)?;
        }
        assert_eq!(after, pod_hash(&target)?);
        let small = create_pod(c, "test", NewPod::Blank(Machine::default()))?;
        let from = small["pod"].as_str().unwrap();
        let owned = mutate_metadata(
            c,
            "test",
            MetadataOp::Create(MetadataSpec {
                owner: Owner::Vm(target.vms[1].id.clone()),
                extension: "test".into(),
                name: None,
                data: Value::Null,
            }),
        )?;
        assert!(target.replace(from, &after).is_err());
        assert_eq!(after, pod_hash(&load(c, "test", &target.id)?)?);
        mutate_metadata(
            c,
            "test",
            MetadataOp::Delete {
                metadata: owned["metadata"].as_str().unwrap().into(),
            },
        )?;
        target.replace(from, &after)?;
        assert_eq!(target.vms.len(), 1);
        assert!(target.vms[0].lease.is_none());
        assert_eq!(
            fs::read_dir(root())?
                .flatten()
                .filter(|e| e.path().is_dir())
                .count(),
            4
        );
        Ok(())
    }
}

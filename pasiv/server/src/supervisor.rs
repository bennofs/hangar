//! One serialized command loop per pod, independent of the API listener.
use super::*;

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
            log.extend(&buf[..n]);
            let discard = log.len().saturating_sub(65536);
            log.drain(..discard);
        }
    });
    Ok(())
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
    Ok((cpus, memory))
}
fn capacity(v: &mut Vm) -> Result<()> {
    (v.machine.cpus, v.machine.memory) = host_capacity()?;
    Ok(())
}
// Keep guest-controlled reads off the lifecycle command loop. A report
// belongs to one boot only, even when the VM is killed and restarted.
fn monitor(v: &mut Vm) {
    if !matches!(v.machine.mode, BootMode::Initrd | BootMode::Container) || v.live.exit.is_some() {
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
                *vm.live.report.lock().unwrap() = Some(code);
                break;
            }
        }
    });
}
fn boot(v: &mut Vm, restore: bool) -> Result<()> {
    let start = if restore {
        Start::Restore(v.checkpoint.context("no checkpoint")?.dir(v).join("state"))
    } else {
        Start::Cold
    };
    v.live.exit = None;
    runtime::boot(v, &start, network::tap)?;
    if !restore {
        match v.machine.mode {
            BootMode::Initrd | BootMode::Container => {
                runtime::guest(
                    v,
                    Guest::Launch(Job {
                        args: v.machine.args.clone(),
                        tty: v.machine.tty,
                    }),
                )?;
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
impl Pod {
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
            v.live.running = false;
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
    fn start(&mut self, restore: bool) -> Result<()> {
        ensure!(!self.spec.frozen, "frozen pod");
        ensure!(self.state == "stopped", "stop first");
        if restore {
            for v in &self.vms {
                ensure!(v.checkpoint.is_some(), "no checkpoint");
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
            if restore {
                let src = v.checkpoint.context("no checkpoint")?.dir(v);
                for name in ["disk", "tpm-state"] {
                    let path = v.dir().join(name);
                    if path.try_exists()? {
                        fs::rename(path, v.dir().join(format!("{name}.before")))?;
                    }
                }
                runtime::clone_storage(&src, &v.dir())?;
            }
            boot(v, restore)?;
        }
        network::wire(&next.vms, &next.spec.links)?;
        next.state("running")?;
        *self = next;
        for v in &self.vms {
            for name in ["disk.before", "tpm-state.before"] {
                let _ = fs::remove_file(v.dir().join(name));
            }
        }
        Ok(())
    }
    fn restart(&mut self, i: usize) -> Result<()> {
        self.state("restarting")?;
        let v = &mut self.vms[i];
        runtime::stop(v)?;
        v.live.running = false;
        boot(v, false)?;
        network::wire(&self.vms, &self.spec.links)?;
        self.state("running")
    }
    // The catalog selects one slot across all VMs. Abandoned writes and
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
    fn publish_checkpoint(&mut self, slot: Option<Slot>) -> Result<()> {
        let mut next = self.clone();
        for v in &mut next.vms {
            v.checkpoint = slot;
        }
        save(&next, None)?;
        *self = next;
        self.prune_checkpoints();
        Ok(())
    }
    fn capture(&mut self, copy_to: Option<String>) -> Result<Value> {
        if self.state != "running" {
            ensure!(self.state == "stopped", "not running");
            let ns = copy_to.context("not running")?;
            return create_pod(&mut db()?, &ns, NewPod::Copy(self));
        }
        for v in &self.vms {
            runtime::verify(v)?;
            if !v.machine.mode.firmware() {
                runtime::guest(v, Guest::Sync)?;
            }
        }
        let slot = match self.vms[0].checkpoint {
            Some(Slot::A) => Slot::B,
            _ => Slot::A,
        };
        let result = (|| -> Result<Value> {
            if copy_to.is_none() {
                runtime::memory::compact(self.vms.iter())?;
            }
            for v in &self.vms {
                runtime::pause(v, true)?;
            }
            checkpoint!("snapshot.paused");
            if let Some(ns) = copy_to {
                return create_pod(&mut db()?, &ns, NewPod::Copy(self));
            }
            for v in &self.vms {
                let dir = slot.dir(v);
                fs::create_dir(&dir)?;
                runtime::snapshot(v, &dir)?;
            }
            for v in &self.vms {
                runtime::ensure_running(v)?;
            }
            for v in &self.vms {
                runtime::finish_snapshot(v, &slot.dir(v))?;
            }
            self.publish_checkpoint(Some(slot))?;
            Ok(self.resource())
        })();
        if result.is_ok() {
            return result;
        }
        self.prune_checkpoints();
        let mut failure = None;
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
    fn add_vm(&mut self, machine: Machine) -> Result<Value> {
        let mut next = self.addition(machine)?;
        let index = self.vms.len();
        let mut c = db()?;
        provision(&mut c, Some(&self.id), &mut next, index, |c, next| {
            let vm = &mut next.vms[index];
            capacity(vm)?;
            fs::create_dir(vm.dir())?;
            blank_disk(&vm.dir())?;
            serial(vm)?;
            if self.state == "running" {
                stage_vm(c, next)?;
                boot(&mut next.vms[index], false)?;
            }
            Ok(())
        })?;
        *self = next;
        Ok(self.vms[index].resource())
    }
    fn update(&mut self, update: Replacement) -> Result<Value> {
        let (mut next, index) = self.replacement(&update)?;
        if let Some(i) = index {
            ensure!(
                self.state == "stopped" && next.vms[i].checkpoint.is_none(),
                "configuration requires cold stopped VM"
            );
            capacity(&mut next.vms[i])?;
        } else {
            ensure!(!next.spec.frozen || self.state != "running", "running pod");
        }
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
        Ok(index.map_or_else(|| self.resource(), |i| self.vms[i].resource()))
    }
    fn handle(
        &mut self,
        r: PodRequest,
        export: impl FnOnce(export::Snapshot) -> Result<()>,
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
        let op = match r.command {
            PodCommand::Control(op) => op,
            PodCommand::Add(spec) => return self.add_vm(spec),
            PodCommand::Replace(update) => return self.update(update),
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
                return Ok(
                    json!({"data":self.vm(&vm)?.live.log.lock().unwrap().iter().copied().collect::<Vec<_>>()}),
                );
            }
            Metrics { vm } => {
                let v = self.vm(&vm)?;
                let mut m = if v.live.running {
                    metrics::sample(v)?
                } else {
                    json!({})
                };
                let meta = v.dir().join("disk").metadata()?;
                m["disk_bytes"] = json!(meta.blocks() * 512);
                m["capacity_bytes"] = json!(meta.len());
                return Ok(m);
            }
            Start { .. } => self.start(false)?,
            Restore { .. } => self.start(true)?,
            Stop { .. } | Kill(_) => {
                ensure!(self.state == "running", "not running");
                match op {
                    Kill(KillTarget::Vm { vm }) => self.restart(self.vm(&vm)?.index)?,
                    Kill(KillTarget::Pod { .. }) => self.shutdown()?,
                    _ => self.stop()?,
                }
            }
            Copy { to_namespace, .. } => {
                return self.capture(Some(to_namespace.unwrap_or_else(|| self.namespace.clone())));
            }
            Checkpoint { .. } => return self.capture(None),
            Discard { .. } => self.publish_checkpoint(None)?,
        }
        Ok(self.resource())
    }
    fn recover(&mut self) -> Result<()> {
        match self.state.as_str() {
            "running" => {
                for v in &mut self.vms {
                    runtime::recover(v)?;
                    monitor(v);
                }
                network::wire(&self.vms, &self.spec.links)?;
            }
            "stopping" if self.graceful => {
                for v in &mut self.vms {
                    let pid = runtime::pid(v)?;
                    v.live.running = pid != 0;
                    if v.live.running {
                        runtime::watch(v, pid)?;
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
            return Ok(());
        }
        if self.state != "running" {
            return Ok(());
        }
        for i in 0..self.vms.len() {
            let v = &self.vms[i];
            let w = v.live.watch.as_ref().context("missing pidfd")?;
            if w.wait_exit(Duration::ZERO)? {
                if i != 0 || w.reboot_requested() {
                    return self.restart(i);
                }
                return self.shutdown();
            }
            let report = v.live.report.lock().unwrap().take();
            if let Some(code) = report {
                let stop = v.machine.stop_on_exit;
                self.vms[i].live.exit = Some((
                    code,
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_secs(),
                ));
                save(self, Some(i))?;
                if stop {
                    if i == 0 {
                        return self.stop();
                    }
                    return self.restart(i);
                }
            }
        }
        Ok(())
    }
}
pub fn serve(id: &str) -> Result<()> {
    recover_provisioning(&mut db()?, Some(id))?;
    let mut p = supervisor_pod(&db()?, id)?;
    for v in &mut p.vms {
        capacity(v)?;
        serial(v)?;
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
    let path = root().join(format!("{id}.sock"));
    let listener = bind(&path)?;
    // Defer the stop reply while continuing to accept a client-directed kill.
    let mut stopping = None;
    let mut exports: Vec<thread::JoinHandle<()>> = Vec::new();
    loop {
        let mut fd = [tunnel::readable(&listener)];
        if tunnel::poll(&mut fd, Some(Duration::from_millis(300)))? != 0 {
            let (s, _) = listener.accept()?;
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            s.set_write_timeout(Some(Duration::from_secs(5)))?;
            let Ok(r) = recv_limited::<PodRequest>(&mut BufReader::new(&s), 64 << 20) else {
                continue;
            };
            let stop = matches!(r.command, PodCommand::Control(SupervisorOp::Stop { .. }));
            exports.retain(|worker| !worker.is_finished());
            let mut streaming = false;
            let result = p.handle(r, |snapshot| {
                let output = s.try_clone()?;
                output.set_write_timeout(Some(Duration::from_secs(60)))?;
                exports.push(thread::Builder::new().spawn(move || {
                    if let Err(e) = snapshot.stream(&output) {
                        let _ = reply(&output, Err(e));
                    }
                })?);
                streaming = true;
                Ok(())
            });
            if result.is_err() && !p.graceful && !matches!(p.state.as_str(), "stopped" | "running")
            {
                p.recover()?;
            }
            if stop && result.is_ok() {
                stopping = Some(s);
            } else if !streaming {
                let _ = reply(&s, result);
            }
            if p.state == "deleted" {
                fs::remove_file(path)?;
                // Deletion has already replied. Keep anonymous snapshots alive until EOF.
                for worker in exports {
                    let _ = worker.join();
                }
                return Ok(());
            }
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

#[cfg(test)]
mod crash_tests {
    use super::*;

    #[test]
    fn no_orphans_after_create() -> Result<()> {
        check_recovery("create")
    }

    #[test]
    fn no_orphans_after_copy() -> Result<()> {
        check_recovery("copy")
    }

    #[test]
    fn no_orphans_after_live_add() -> Result<()> {
        check_recovery("add")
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
            let point = if operation == "copy" {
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
                assert_eq!(interrupted.len(), usize::from(operation != "create"));
            }
        }
        let mut c = db()?;
        match phase.as_str() {
            "setup" => {
                if operation != "create" {
                    create_pod(&mut c, "test", NewPod::Blank(Machine::default()))?;
                    if operation == "copy" {
                        // Crash on the first disk, before the second directory exists.
                        all_pods(&c)?.remove(0).add_vm(Machine::default())?;
                    }
                }
            }
            "recover" => {
                let pods = all_pods(&c)?;
                assert_eq!(pods.len(), usize::from(operation != "create"));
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
                    c.query_row("SELECT count(*) FROM vm_provisioning", [], |row| row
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
                if operation == "create" {
                    create_pod(&mut c, "test", NewPod::Blank(Machine::default()))?;
                } else {
                    let mut pod = all_pods(&c)?.remove(0);
                    if operation == "copy" {
                        create_pod(&mut c, "test", NewPod::Copy(&pod))?;
                    } else {
                        pod.state = "running".into();
                        pod.add_vm(Machine::default())?;
                    }
                }
                bail!("operation completed without crashing");
            }
        }
        Ok(())
    }
}

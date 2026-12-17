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
fn boot(v: &mut Vm) -> Result<()> {
    let start = if v.saved {
        Start::Restore(v.dir().join("state"))
    } else {
        Start::Cold
    };
    v.live.exit = None;
    runtime::boot(v, &start, network::tap)?;
    if !v.saved {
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
    v.saved = false;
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
    // A resumed guest may write its disk before another VM in the pod
    // fails to boot. Keep a matching disk until the entire start commits.
    fn rollback_start(&mut self) -> Result<()> {
        self.cleanup()?;
        for v in &self.vms {
            if v.saved {
                for name in ["disk", "tpm-state"] {
                    let old = v.dir().join(format!("{name}.before"));
                    if old.try_exists()? {
                        fs::rename(old, v.dir().join(name))?;
                    }
                }
            }
        }
        self.state(if self.state == "resuming" {
            "suspended"
        } else {
            "stopped"
        })
    }
    fn start(&mut self, resume: bool) -> Result<()> {
        ensure!(!self.spec.frozen, "frozen pod");
        ensure!(
            self.state == if resume { "suspended" } else { "stopped" },
            "wrong start state"
        );
        for v in &self.vms {
            if v.saved {
                for name in ["disk", "tpm-state"] {
                    let src = v.dir().join(name);
                    if !src.try_exists()? {
                        continue;
                    }
                    let temp = v.dir().join("backup.tmp");
                    if temp.try_exists()? {
                        fs::remove_file(&temp)?;
                    }
                    runtime::clone_file(&src, &temp, 0o600)?;
                    fs::rename(temp, v.dir().join(format!("{name}.before")))?;
                }
            }
        }
        self.state(if resume { "resuming" } else { "starting" })?;
        let mut next = self.clone();
        for v in next.vms.iter_mut().rev() {
            boot(v)?;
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
        boot(v)?;
        network::wire(&self.vms, &self.spec.links)?;
        self.state("running")
    }
    fn capture(&mut self, r: &Request) -> Result<Value> {
        let suspend = r.op == "suspend";
        if self.state != "running" {
            ensure!(
                !suspend && matches!(self.state.as_str(), "stopped" | "suspended"),
                "not running"
            );
            return create_pod(&mut db()?, r, Some(self));
        }
        for v in &self.vms {
            runtime::verify(v)?;
            if !v.machine.mode.firmware() {
                runtime::guest(v, Guest::Sync)?;
            }
        }
        let result = (|| -> Result<Value> {
            runtime::memory::compact(
                self.vms
                    .iter()
                    .filter(|v| suspend || (!r.fresh && v.machine.copy_ram)),
            )?;
            for v in &self.vms {
                runtime::pause(v, true)?;
            }
            checkpoint!("snapshot.paused");
            if suspend {
                for v in &self.vms {
                    runtime::snapshot(v, &v.dir(), true)?;
                    runtime::finish_snapshot(v, &v.dir())?;
                }
                Ok(Value::Null)
            } else {
                create_pod(&mut db()?, r, Some(self))
            }
        })();
        if result.is_ok() {
            if !suspend {
                return result;
            }
            self.state("suspending")?;
            self.cleanup()?;
            for v in &mut self.vms {
                v.saved = true;
            }
            self.state("suspended")?;
            return Ok(self.resource());
        }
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
        let mut next = self.clone();
        let index = next.vms.len();
        next.append_vm(self.vms[0].network_group, machine)?;
        next.validate()?;
        let mut c = db()?;
        let mut pending = Pending::default();
        let vm = &mut next.vms[index];
        capacity(vm)?;
        blank_disk(&pending.prepare(vm)?)?;
        serial(vm)?;
        if self.state == "running" {
            stage_vm(&mut c, &mut next)?;
            // Recovery now owns the files until publication commits.
            pending.commit();
            boot(&mut next.vms[index])?;
            publish_members(&mut c, &mut next, index)?;
        } else {
            publish_members(&mut c, &mut next, index)?;
            pending.commit();
        }
        *self = next;
        Ok(self.vms[index].resource())
    }
    fn update(&mut self, r: Request, index: Option<usize>) -> Result<Value> {
        let mut next = self.clone();
        if let Some(i) = index {
            let v = &mut next.vms[i];
            ensure!(
                self.state == "stopped" && !v.saved,
                "configuration requires cold stopped VM"
            );
            v.machine = r.machine()?;
            capacity(v)?;
            v.generation += 1;
        } else {
            let Some(Spec::Pod(spec)) = r.spec else {
                bail!("expected pod spec")
            };
            ensure!(!spec.frozen || self.state != "running", "running pod");
            next.spec = spec;
            next.generation += 1;
        }
        next.validate()?;
        if self.state == "running" && next.spec.links != self.spec.links {
            let update =
                network::wire(&self.vms, &next.spec.links).and_then(|_| save(&next, index));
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
    fn handle(&mut self, r: Request) -> Result<Value> {
        ensure!(r.namespace == self.namespace, "unknown pod");
        let vm = match (&r.pod, &r.vm) {
            (Some(id), None) if id == &self.id => None,
            (None, Some(id)) => Some(self.vm(id)?),
            _ => bail!("unknown pod"),
        };
        let index = vm.map(|v| v.index);
        if self.graceful {
            ensure!(r.op == "kill" && vm.is_none(), "pod is stopping");
            self.shutdown()?;
            return Ok(self.resource());
        }
        match r.op.as_str() {
            "create" => return self.add_vm(r.machine()?),
            "serial" => {
                return Ok(
                    json!({"data":vm.context("missing vm")?.live.log.lock().unwrap().iter().copied().collect::<Vec<_>>()}),
                );
            }
            "metrics" => {
                let v = vm.context("missing vm")?;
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
            _ => (),
        }
        ensure!(
            vm.is_none() || matches!(r.op.as_str(), "kill" | "update"),
            "pod operation"
        );
        match r.op.as_str() {
            "update" => {
                r.check(vm.map_or(self.generation, |v| v.generation))?;
                return self.update(r, index);
            }
            "start" | "resume" => self.start(r.op == "resume")?,
            "stop" | "kill" => {
                ensure!(self.state == "running", "not running");
                if let Some(i) = index {
                    self.restart(i)?
                } else if r.op == "stop" {
                    self.stop()?
                } else {
                    self.shutdown()?
                }
            }
            "copy" | "suspend" => return self.capture(&r),
            "delete" => {
                ensure!(
                    matches!(self.state.as_str(), "stopped" | "suspended"),
                    "stop first"
                );
                delete(self)?;
                self.state = "deleted".into();
                return Ok(json!({"deleted":true}));
            }
            _ => bail!("unknown operation"),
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
            "stopped" | "suspended" => (),
            "starting" | "resuming" => self.rollback_start()?,
            "suspending" => {
                self.cleanup()?;
                for v in &mut self.vms {
                    v.saved = true;
                }
                self.state("suspended")?;
            }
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
    rollback_vm(&mut db()?, id)?;
    let mut p = supervisor_pod(&db()?, id)?;
    for v in &mut p.vms {
        capacity(v)?;
        serial(v)?;
    }
    if let Err(e) = p.recover() {
        eprintln!("recovery: {e:#}");
        if !p.graceful {
            p.shutdown()?;
        }
    }
    let path = root().join(format!("{id}.sock"));
    let listener = bind(&path)?;
    // Defer the stop reply while continuing to accept a client-directed kill.
    let mut stopping = None;
    loop {
        let mut fd = [tunnel::readable(&listener)];
        if tunnel::poll(&mut fd, Some(Duration::from_millis(300)))? != 0 {
            let (s, _) = listener.accept()?;
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            s.set_write_timeout(Some(Duration::from_secs(5)))?;
            let Ok(r) = recv_limited::<Request>(&mut BufReader::new(&s), 64 << 20) else {
                continue;
            };
            let adding = r.op == "create";
            let stop = r.op == "stop";
            let result = p.handle(r);
            if adding && result.is_err() {
                rollback_vm(&mut db()?, id)?;
            }
            if result.is_err()
                && !p.graceful
                && !matches!(p.state.as_str(), "stopped" | "suspended" | "running")
            {
                p.recover()?;
            }
            if stop && result.is_ok() {
                stopping = Some(s);
            } else {
                let _ = reply(&s, result);
            }
            if p.state == "deleted" {
                fs::remove_file(path)?;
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

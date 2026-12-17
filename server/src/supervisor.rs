//! One serialized command loop per pod, independent of the API listener.
use super::*;

fn serial(v: &Vm) -> Result<()> {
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
    let mut pipe = File::options().read(true).write(true).open(path)?;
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
    fn shutdown(&mut self, graceful: bool) -> Result<()> {
        self.state("stopping")?;
        if graceful {
            let streams: Vec<_> = self
                .vms
                .iter()
                .filter_map(|v| runtime::request_poweroff(v).ok())
                .collect();
            let deadline = Instant::now() + Duration::from_secs(10);
            for v in &self.vms {
                if let Some(w) = &v.live.watch {
                    let _ = w.wait_exit(deadline.saturating_duration_since(Instant::now()));
                }
            }
            drop(streams);
        }
        self.cleanup()?;
        self.state("stopped")
    }
    fn cleanup(&mut self) -> Result<()> {
        for v in &mut self.vms {
            runtime::stop(v)?;
            v.live.running = false;
            v.live.watch = None;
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
        ensure!(!self.frozen, "frozen pod");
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
        network::wire(&next.vms, &next.links)?;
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
        network::wire(&self.vms, &self.links)?;
        self.state("running")
    }
    fn capture(&mut self, r: &Request) -> Result<Value> {
        let suspend = r.op == "suspend";
        if self.state != "running" {
            ensure!(
                !suspend && matches!(self.state.as_str(), "stopped" | "suspended"),
                "not running"
            );
            return create(&mut db()?, r, Some(self));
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
                    .filter(|v| suspend || (v.machine.copy_ram && !r.fresh.unwrap_or(false))),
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
                create(&mut db()?, r, Some(self))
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
            return Ok(self.spec());
        }
        let mut failure = None;
        for v in &self.vms {
            if let Err(e) = runtime::ensure_running(v) {
                failure = Some(e);
            }
        }
        if let Some(e) = failure {
            self.shutdown(false)?;
            return Err(e.context("resuming source after capture"));
        }
        result
    }
    fn update(&mut self, r: Request) -> Result<Value> {
        let mut next = self.clone();
        if let Some(i) = r.vm {
            let v = &mut next.vms[i];
            if let Some(config) = r.config {
                ensure!(
                    self.state == "stopped" && !v.saved,
                    "configuration requires cold stopped VM"
                );
                v.machine = config;
                capacity(v)?;
            }
            if let Some(e) = r.extensions {
                v.extensions = e;
            }
            v.generation += 1;
        } else {
            if let Some(f) = r.frozen {
                ensure!(!f || self.state != "running", "running pod");
                next.frozen = f;
            }
            if let Some(l) = r.links {
                next.links = l;
            }
            if let Some(e) = r.extensions {
                next.extensions = e;
            }
            next.generation += 1;
        }
        next.validate()?;
        if self.state == "running" && next.links != self.links {
            let update = network::wire(&self.vms, &next.links).and_then(|_| save(&next, r.vm));
            if let Err(e) = update {
                if network::wire(&self.vms, &self.links).is_err() {
                    self.shutdown(false)?;
                }
                return Err(e);
            }
        } else {
            publish(&mut db()?, &mut next, r.vm)?;
        }
        *self = next;
        Ok(r.vm.map_or_else(|| self.spec(), |i| self.vms[i].spec()))
    }
    fn trim(&mut self) -> Result<()> {
        ensure!(!self.frozen, "frozen pod");
        let vm = &self.vms[0];
        if self.state == "running" {
            ensure!(
                matches!(vm.machine.mode, BootMode::Container | BootMode::Systemd),
                "stop the VM before trimming its disk"
            );
            runtime::verify(vm)?;
            runtime::guest(vm, Guest::TrimRoot)?;
            return Ok(());
        }
        ensure!(
            self.state == "stopped" && !vm.saved,
            "trim requires a cold disk"
        );
        // Use the ordinary start rollback path even if the supervisor crashes.
        // Never publish the maintenance boot as the VM's configuration.
        let mut tools = vm.clone();
        tools.machine.mode = BootMode::Initrd;
        tools.machine.uplink = false;
        tools.lease = None;
        self.state("starting")?;
        runtime::boot(&mut tools, &Start::Cold, network::tap)?;
        runtime::guest(&tools, Guest::TrimDisk)?;
        self.shutdown(false)
    }
    fn handle(&mut self, r: Request) -> Result<Value> {
        ensure!(
            r.namespace == self.namespace && r.pod.as_ref() == Some(&self.id),
            "unknown pod"
        );
        let vm =
            r.vm.map(|i| self.vms.get(i).context("unknown VM"))
                .transpose()?;
        match r.op.as_str() {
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
        r.check(vm.map_or(self.generation, |v| v.generation))?;
        ensure!(
            vm.is_none() || matches!(r.op.as_str(), "kill" | "update"),
            "pod operation"
        );
        match r.op.as_str() {
            "update" => return self.update(r),
            "start" | "resume" => self.start(r.op == "resume")?,
            "stop" | "kill" => {
                ensure!(self.state == "running", "not running");
                if let Some(i) = r.vm {
                    self.restart(i)?
                } else if r.op == "stop"
                    && let Some(timeout) = r.timeout
                {
                    // A client-specified deadline must never force poweroff.
                    // Leave the pod running on timeout. A later exit is handled by tick.
                    let main = &self.vms[0];
                    let _poweroff = runtime::request_poweroff(main)?;
                    let watch = main.live.watch.as_ref().context("missing VMM watch")?;
                    ensure!(
                        watch.wait_exit(Duration::from_secs(timeout.get().into()))?,
                        "shutdown timed out"
                    );
                    self.shutdown(true)?;
                } else {
                    self.shutdown(r.op == "stop")?
                }
            }
            "trim" => self.trim()?,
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
        Ok(self.spec())
    }
    fn recover(&mut self) -> Result<()> {
        match self.state.as_str() {
            "running" => {
                for v in &mut self.vms {
                    runtime::recover(v)?;
                    monitor(v);
                }
                network::wire(&self.vms, &self.links)?;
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
            _ => self.shutdown(false)?,
        }
        Ok(())
    }
    fn tick(&mut self) -> Result<()> {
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
                return self.shutdown(false);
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
                        return self.shutdown(true);
                    }
                    return self.restart(i);
                }
            }
        }
        Ok(())
    }
}
pub fn serve(id: &str) -> Result<()> {
    let mut p = supervisor_pod(&db()?, id)?;
    for v in &mut p.vms {
        capacity(v)?;
        serial(v)?;
    }
    if let Err(e) = p.recover() {
        eprintln!("recovery: {e:#}");
        p.shutdown(false)?;
    }
    let path = root().join(format!("{id}.sock"));
    let listener = bind(&path)?;
    loop {
        let mut fd = [tunnel::readable(&listener)];
        if tunnel::poll(&mut fd, Some(Duration::from_millis(300)))? != 0 {
            let (s, _) = listener.accept()?;
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            s.set_write_timeout(Some(Duration::from_secs(5)))?;
            let Ok(r) = read(&s, 64 << 20) else { continue };
            let result = p.handle(r);
            if result.is_err() && !matches!(p.state.as_str(), "stopped" | "suspended" | "running") {
                p.recover()?;
            }
            let _ = reply(&s, result);
            if p.state == "deleted" {
                fs::remove_file(path)?;
                return Ok(());
            }
        }
        if let Err(e) = p.tick() {
            eprintln!("monitor: {e:#}");
            p.shutdown(false)?;
        }
    }
}

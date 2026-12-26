//! One serialized command loop per VM, independent of the API listener.
use crate::coordination::{Report, Request, save};
#[cfg(feature = "fault-injection")]
use crate::faults;
use crate::session::{Client, Hub};
use crate::{
    Access, Backend, BootMode, Capture, Link, Runtime, Saved, Start, State, SupervisorOp, Vm,
    VmRequest, bind, broker, catalog, check_generation, coordination, devices, diagnostic,
    ignore_not_found, network, poll, random, readable, reply, runtime, supervisor_path, volumes,
};
use anyhow::{Context, Result, bail, ensure};
use pasiv_guest::{Guest, Uplink, send};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{fs, thread};

pub fn serve(id: &str) -> Result<()> {
    let Some(mut supervisor) = Supervisor::open(id)? else {
        return Ok(());
    };
    supervisor.run()?;
    supervisor.finish()
}

const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_INTERVAL: Duration = Duration::from_secs(1);

struct Supervisor {
    vm: Vm,
    path: PathBuf,
    listener: Arc<UnixListener>,
    admission: Admission,
    config: Option<coordination::Watch>,
    dirty: bool,
    idle: Instant,
    stopping: Option<Client>,
    pending: Option<Pending>,
    exports: Vec<Worker<()>>,
}

struct Events {
    command: bool,
    session: bool,
    refresh: bool,
    exit_report: bool,
    captured: bool,
    finished_exports: Vec<usize>,
}

impl Supervisor {
    fn run(&mut self) -> Result<()> {
        loop {
            if !self.refresh_config()? {
                return Ok(());
            }
            self.reconcile()?;
            if !self.idle_allowed() {
                self.idle = Instant::now();
            } else if self.idle.elapsed() >= IDLE_TIMEOUT {
                if self.retire_listener()? {
                    return Ok(());
                }
                continue;
            }
            // Clients that arrive meanwhile wait instead of seeing a busy VM.
            if let Err(e) = self.vm.start_idle_vmm() {
                eprintln!("starting idle VMM: {e:#}");
                self.vm.shutdown()?;
                continue;
            }
            let events = self.wait_for_events()?;
            self.process_events(events)?;
        }
    }

    fn open(id: &str) -> Result<Option<Self>> {
        let Some(mut vm): Option<Vm> = coordination::call(Request::Recover(id.into()))? else {
            return Ok(None);
        };
        let startup_lock = if vm.state == State::Stopped {
            let lock = File::open(vm.dir())?;
            lock.lock()?;
            fault_point!("lock.vm.startup");
            let current = catalog::global_vm(&catalog::db()?, id)?;
            if current.is_none_or(|current| !current.same_storage(&vm)) {
                return Ok(None);
            }
            Some(lock)
        } else {
            None
        };
        volumes::recover_pending(&catalog::db()?, &vm)?;
        capacity(&mut vm)?;
        vm.prune_checkpoints();
        vm.runtime.hub = Some(Hub::new(&vm)?);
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
        vm.show();

        let path = supervisor_path(id);
        Ok(Some(Self {
            vm,
            admission: Admission::start()?,
            listener: Arc::new(bind(&path)?),
            path,
            config: None,
            dirty: true,
            idle: Instant::now(),
            stopping: None,
            pending: None,
            exports: Vec::new(),
        }))
    }

    fn refresh_config(&mut self) -> Result<bool> {
        if self.config.is_none() {
            let id = &self.vm.id;
            match coordination::watch(id) {
                Ok(None) => return Ok(false),
                Ok(Some((_, current))) if current.incarnation != self.vm.incarnation => {
                    return Ok(false);
                }
                Ok(Some((watch, current))) => {
                    self.config = Some(watch);
                    self.vm.desired(current)?;
                    self.dirty = true;
                }
                Err(err) => eprintln!("watching {id}: {err:#}"),
            }
        }
        Ok(true)
    }

    fn reconcile(&mut self) -> Result<()> {
        if self.dirty && self.config.is_some() && self.vm.state != State::Poweroff {
            let busy = self.pending.is_some();
            self.admission.run(&self.listener, &mut self.vm, |vm| {
                vm.reconcile(busy, self.config.as_ref())
            })?;
            self.dirty = false;
        }
        if self.vm.state == State::Stopped
            && let Some(client) = self.stopping.take()
        {
            client.reply(Ok(self.vm.resource()));
        }
        Ok(())
    }

    fn idle_allowed(&self) -> bool {
        self.vm.state == State::Stopped && self.exports.is_empty() && !self.vm.hub().attached()
    }

    // Drain commands already queued before unlink, then recheck catalog intent.
    fn retire_listener(&mut self) -> Result<bool> {
        ignore_not_found(fs::remove_file(&self.path))?;
        drain_pending_commands(
            &self.listener,
            &mut self.vm,
            &mut self.stopping,
            &mut self.pending,
            &mut self.exports,
        )?;
        let current = catalog::global_vm(&catalog::db()?, &self.vm.id)?;
        if current
            .is_none_or(|vm| vm.state == State::Stopped && vm.generation == self.vm.generation)
            && !self.vm.hub().attached()
        {
            return Ok(true);
        }
        self.listener = Arc::new(bind(&self.path)?);
        self.config = None;
        self.idle = Instant::now();
        Ok(false)
    }

    fn timeout(&self, active: bool, retry: bool) -> Option<Duration> {
        let vm = &self.vm;
        let monitoring = active && vm.state != State::Poweroff;
        if (vm.state == State::Poweroff && vm.runtime.watch.is_none())
            || (monitoring && vm.live.observed.exit.is_some())
            || self
                .pending
                .as_ref()
                .is_some_and(|job| job.worker.is_none())
        {
            return Some(Duration::ZERO);
        }
        let needs_poll = vm.runtime.report.is_some()
            || vm.live.observed.plugged_mib != Some(devices::target_mib(vm))
            || vm.runtime.balloon_pending
            || vm.live.observed.balloon_mib != Some(vm.machine.targets.balloon_mib);
        if retry || (monitoring && needs_poll) {
            return Some(RETRY_INTERVAL);
        }
        self.idle_allowed()
            .then(|| IDLE_TIMEOUT.saturating_sub(self.idle.elapsed()))
    }

    fn wait_for_events(&mut self) -> Result<Events> {
        let active = matches!(self.vm.state, State::Running | State::Poweroff)
            && self.vm.runtime.sandbox.is_none()
            && self.vm.machine.cpu_weight != 0
            && self.pending.is_none();
        let retry = self.config.is_none() || active && !self.vm.live.errors.is_empty();
        let timeout = if self.session_work() {
            Some(Duration::ZERO)
        } else {
            self.timeout(active, retry)
        };
        let vm = &mut self.vm;
        let hub = vm.hub().clone();
        let mut fds = vec![readable(&self.listener), readable(&hub.wake)];
        let config_fd = self.config.as_ref().map(|watch| {
            fds.push(readable(&watch.socket));
            fds.len() - 1
        });
        let mut exit = None;
        if let Some(sandbox) = &vm.runtime.sandbox {
            fds.push(readable(&sandbox.pidfd));
        }
        if self.pending.is_none()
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
            }
        }

        let snapshot = self
            .pending
            .as_ref()
            .and_then(|job| job.worker.as_ref())
            .map(|worker| {
                fds.push(readable(&worker.signal));
                fds.len() - 1
            });
        let first_export = fds.len();
        for worker in &self.exports {
            fds.push(readable(&worker.signal));
        }
        let timed_out = poll(&mut fds, timeout)? == 0;
        let ready = |i: usize| !fds[i].revents().is_empty();

        Ok(Events {
            command: ready(0),
            session: ready(1),
            refresh: config_fd.is_some_and(ready) || (timed_out && retry),
            exit_report: exit.is_some_and(ready),
            captured: self.pending.is_some() && snapshot.is_none_or(ready),
            finished_exports: (0..self.exports.len())
                .filter(|i| ready(first_export + i))
                .collect(),
        })
    }

    fn process_events(&mut self, events: Events) -> Result<()> {
        for index in events.finished_exports.into_iter().rev() {
            self.exports.swap_remove(index).join()?;
        }
        if events.captured
            && let Some(job) = self.pending.take()
        {
            job.finish(&mut self.vm);
            self.dirty = true;
        }
        if events.refresh {
            self.config = None;
        }
        if events.exit_report {
            self.vm.receive_exit()?;
        } else if self
            .vm
            .runtime
            .report
            .as_ref()
            .is_some_and(runtime::ExitReport::expired)
        {
            self.vm.runtime.report = None;
        }
        if events.session {
            self.vm.hub().clear_wake();
        }
        if self.pending.is_none() && self.vm.hub().kill_pending() {
            self.admission
                .run(&self.listener, &mut self.vm, Vm::finish_kills)?;
        }
        let mut incoming = if events.command {
            let (s, _) = self.listener.accept()?;
            receive(&s, &Console::from(&self.vm))?
        } else {
            None
        };
        if incoming.is_none() && self.session_work() {
            incoming = self.vm.hub().next_command();
        }
        if incoming.is_some() {
            self.idle = Instant::now();
            self.config = None;
        }
        if incoming.is_some() || (self.pending.is_none() && self.vm.state != State::Stopped) {
            self.admission.run(&self.listener, &mut self.vm, |vm| {
                if let Some((s, req)) = incoming {
                    handle_connection(
                        s,
                        req,
                        vm,
                        &mut self.stopping,
                        &mut self.pending,
                        &mut self.exports,
                    )?;
                }
                if self.pending.is_none()
                    && let Err(e) = vm.tick()
                {
                    eprintln!("monitor: {e:#}");
                    if vm.state != State::Poweroff {
                        vm.shutdown()?;
                    }
                }
                Ok(())
            })?;
        }

        Ok(())
    }

    // Session commands wait for a graceful stop or a checkpoint to finish.
    // As with separate connections, a paused guest can resume meanwhile.
    fn session_work(&self) -> bool {
        let hub = self.vm.hub();
        self.pending.is_none() && hub.kill_pending()
            || self.vm.state != State::Poweroff
                && hub.has_command(|op| {
                    self.pending.is_none()
                        || matches!(op, SupervisorOp::Resume {} | SupervisorOp::Metrics {})
                })
    }

    fn finish(self) -> Result<()> {
        if self.vm.state == State::Stopped {
            let _ = coordination::call::<()>(Request::Idle(self.vm.id));
        }
        let _ = fs::remove_file(self.path);
        for worker in self.exports {
            worker.join()?;
        }
        Ok(())
    }
}

enum Response {
    Immediate(Value),
    Stopping,
    Captured(Pending),
    Export(volumes::Snapshot),
}

fn handle_connection(
    client: Client,
    r: SupervisorOp,
    vm: &mut Vm,
    stopping: &mut Option<Client>,
    pending: &mut Option<Pending>,
    exports: &mut Vec<Worker<()>>,
) -> Result<()> {
    if matches!(r, SupervisorOp::Serial {}) {
        client.reply(read_serial(&Console::from(&*vm)).map(|data| SerialData { data }));
        return Ok(());
    }
    match vm.handle(r, pending.is_some()) {
        Ok(Response::Immediate(value)) => client.reply(Ok(value)),
        Ok(Response::Stopping) => *stopping = Some(client),
        Ok(Response::Captured(mut capture)) => {
            client.progress(json!({"type":"captured"}));
            capture.client = Some(client);
            *pending = Some(capture);
        }
        Ok(Response::Export(snapshot)) => {
            let Client::Once(s) = &client else {
                bail!("sessions do not accept exports")
            };
            match start_export(s, snapshot) {
                Ok(worker) => exports.push(worker),
                Err(e) => client.reply(Err::<(), _>(e)),
            }
        }
        Err(e) => {
            if vm.booting() || matches!(vm.state, State::Restarting | State::Stopping) {
                vm.recover()?;
            }
            client.reply(Err::<(), _>(e));
        }
    }
    Ok(())
}

impl Vm {
    fn hub(&self) -> &Arc<Hub> {
        let hub = self.runtime.hub.as_ref();
        hub.expect("a supervised VM has a session hub")
    }

    /// Tell attached clients about the current state.
    pub fn show(&self) {
        if let Some(hub) = &self.runtime.hub {
            let ready = self.state == State::Running
                && self.machine.targets.reset.is_some()
                && !self.runtime.guest;
            hub.show(self, ready);
        }
    }

    fn finish_kills(&mut self) -> Result<()> {
        if self.state != State::Stopped {
            self.shutdown()?;
        }
        for client in self.hub().finish_kills() {
            client.reply(Ok(self.resource()));
        }
        Ok(())
    }

    fn handle(&mut self, op: SupervisorOp, busy: bool) -> Result<Response> {
        use SupervisorOp::*;
        ensure!(
            !busy || matches!(op, Resume {} | Metrics {}),
            "checkpoint in progress"
        );
        ensure!(self.state != State::Poweroff, "VM is stopping");
        self.desired(catalog::load(&catalog::db()?, &self.namespace, &self.id)?)?;
        ensure!(
            !self.state.running() || self.machine.cpu_weight != 0,
            "CPU frozen"
        );
        // Another VM may be reading our stopped storage for a replacement.
        // Starting a guest also goes through this lock before publishing starting.
        let _guard = if self.state == State::Stopped {
            let dir = File::open(self.dir())?;
            dir.lock()?;
            fault_point!("lock.vm.command");
            let current = catalog::load(&catalog::db()?, &self.namespace, &self.id)?;
            ensure!(current.storage() == self.storage(), "storage replaced");
            self.desired(current)?;
            Some(dir)
        } else {
            None
        };
        ensure!(
            self.machine.targets.reset.is_none()
                || !matches!(
                    op,
                    Start { .. }
                        | Restore { .. }
                        | Restart {}
                        | Pause {}
                        | Checkpoint { .. }
                        | Discard { .. }
                ),
            "a resettable VM only supports reset and stop"
        );
        match op {
            Reset {
                reseed,
                data,
                pmem_links,
                prepare,
            } => {
                let data = data.unwrap_or_default();
                ensure!(
                    data.len() <= pasiv_guest::RESTORE_DATA_LIMIT,
                    "restore data exceeds {} bytes",
                    pasiv_guest::RESTORE_DATA_LIMIT
                );
                if self.state == State::Stopped {
                    self.open_sandbox()?;
                }
                if prepare {
                    return Ok(Response::Immediate(json!({})));
                }
                self.reset(reseed, data, pmem_links)?;
                return Ok(Response::Immediate(json!({})));
            }
            Export {} => {
                ensure!(self.state == State::Stopped, "stop first");
                return volumes::Snapshot::capture(self).map(Response::Export);
            }
            Serial {} | Kill {} | Attach {} => {
                unreachable!("served before the VM's own commands")
            }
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
                self.start(None, mode, false, None)?
            }
            Restore {
                checkpoint,
                reseed,
                data,
            } => {
                let saved = self.saved(checkpoint.as_deref())?.clone();
                if let Some(bytes) = &data {
                    ensure!(
                        bytes.len() <= pasiv_guest::RESTORE_DATA_LIMIT,
                        "restore data exceeds {} bytes",
                        pasiv_guest::RESTORE_DATA_LIMIT
                    );
                    ensure!(
                        saved.mode.is_some(),
                        "restore data requires a full checkpoint"
                    );
                }
                self.start(Some(saved), None, reseed, data)?
            }
            Pause {} => self.set_paused(true)?,
            Resume {} => self.set_paused(false)?,
            Restart {} | Stop {} => {
                ensure!(self.state.running(), "not running");
                if !matches!(op, Restart {}) {
                    self.hub().ending("requested", None);
                }
                match op {
                    Restart {} => self.restart()?,
                    _ if self.runtime.sandbox.is_some() => self.shutdown()?,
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
            Checkpoint { kind, volumes } => {
                return self.capture(kind, volumes).map(Response::Captured);
            }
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

    fn start(
        &mut self,
        saved: Option<Saved>,
        temporary: Option<BootMode>,
        reseed: bool,
        data: Option<Vec<u8>>,
    ) -> Result<()> {
        let restore = saved.is_some();
        let request = saved
            .as_ref()
            .map_or(Report::Start, |c| Report::Restore(c.id.clone()));
        coordination::report(self, request)?;
        let mut next = self.clone();
        if let Some(c) = &saved {
            volumes::restore(&mut next, c)?;
        }
        let mode = saved
            .as_ref()
            .and_then(|c| c.mode)
            .or(temporary)
            .unwrap_or(next.machine.boot.mode);
        boot(&mut next, mode, saved, reseed, data)?;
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
            volumes::finish_edit(self)?;
        }
        Ok(())
    }

    // Restore the newest checkpoint's storage and publish the VM as running.
    // Guests then come and go without any catalog writes.
    fn open_sandbox(&mut self) -> Result<()> {
        ensure!(self.machine.targets.reset.is_some(), "VM is not resettable");
        let saved = self.saved(None)?.clone();
        let mode = saved.mode.context("reset requires a full checkpoint")?;
        ensure!(
            saved.imports.is_empty(),
            "reset does not support checkpoints of imported volumes"
        );
        let choices = volumes::reset_volumes(&catalog::db()?, self)?;
        for slot in choices.keys() {
            let reference = &self.machine.targets.pmem_links[slot];
            ensure!(
                !saved.captures(reference),
                "pmem slot {slot} belongs to the checkpoint"
            );
        }
        coordination::report(self, Report::Restore(saved.id.clone()))?;
        let mut next = self.clone();
        volumes::restore(&mut next, &saved)?;
        next.live.observed.active = Some(mode);
        next.live.observed.exit = None;
        capacity(&mut next)?;
        let _ = fs::remove_file(next.dir().join("serial.log"));
        next.runtime.log.lock().unwrap().clear();
        start_serial(&mut next)?;
        runtime::open_sandbox(&mut next, saved, choices)?;
        // A reset applies these to each guest. Later changes need a stop.
        next.runtime.settings = Some((
            next.machine.targets.memory_mib,
            next.machine.targets.balloon_mib,
        ));
        next.runtime.network = Some((Access::None, BTreeMap::new()));
        next.live.applied_generation = next.generation;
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
        volumes::finish_edit(self)
    }

    fn start_idle_vmm(&mut self) -> Result<()> {
        if self.state == State::Running
            && self.machine.cpu_weight != 0
            && self.runtime.sandbox.is_some()
            && self.runtime.watch.is_none()
        {
            runtime::start_vmm(self)?;
        }
        Ok(())
    }

    fn reset(
        &mut self,
        reseed: bool,
        data: Vec<u8>,
        mut wanted: BTreeMap<String, volumes::VolumeRef>,
    ) -> Result<()> {
        let sandbox = self
            .runtime
            .sandbox
            .clone()
            .context("VM is not resettable")?;
        let mut files = Vec::new();
        for (slot, choices) in &sandbox.volumes {
            let (_, path) = match wanted.remove(slot) {
                Some(mut r) => {
                    r.vm = r.vm.map(|id| crate::internal_id(&id));
                    choices
                        .iter()
                        .find(|(known, _)| known.vm == r.vm && known.volume == r.volume)
                        .with_context(|| {
                            format!("volume {} is not listed for pmem slot {slot}", r.volume)
                        })?
                }
                None => &choices[0],
            };
            files.push((slot, path));
        }
        ensure!(wanted.is_empty(), "pmem slot is not listed for reset");
        let result = (|| {
            if self.runtime.guest {
                self.hub().ending("reset", None);
                self.end_guest(true)?;
                ensure!(self.state == State::Running, "previous VMM failed");
            }
            for (slot, path) in files {
                volumes::repin(self, slot, path)?;
            }
            self.start_idle_vmm()?;
            self.runtime.log.lock().unwrap().clear();
            runtime::start_guest(self, reseed, data)?;
            guest_link(self, &BTreeMap::new())?;
            devices::apply_memory(self)?;
            devices::set_balloon(self)?;
            launch(self)?;
            self.runtime.guest = true;
            self.show();
            Ok(())
        })();
        if result.is_err() && self.state != State::Stopped {
            self.shutdown()?;
        }
        result
    }

    // Leave the sandbox as if no guest had run in it. A VMM that did not end
    // the way guests normally end it may be compromised, so give up on both.
    fn end_guest(&mut self, forced: bool) -> Result<()> {
        let status = runtime::clear_sandbox(self)?;
        self.runtime.guest = false;
        self.hub().ended(self, Some(status));
        if status != 0 && !(forced && status == -libc::SIGKILL) {
            eprintln!("VMM ended with status {status}. Removing the sandbox");
            return self.shutdown();
        }
        let sandbox = self.runtime.sandbox.clone().context("missing sandbox")?;
        volumes::rewind(self, &sandbox.saved)?;
        self.show();
        Ok(())
    }

    fn restart(&mut self) -> Result<()> {
        // Never advertise stopped storage while another boot is imminent.
        self.state(State::Restarting)?;
        self.cleanup()?;
        self.start(None, None, false, None)
    }

    pub fn shutdown(&mut self) -> Result<()> {
        self.state(State::Stopping)?;
        let exited = match &self.runtime.watch {
            Some(w) => w.wait_exit(Duration::ZERO)?,
            None => false,
        };
        if exited {
            self.hub().ended(self, None);
        } else {
            // The VMM was fine, but the supervisor could not go on with it.
            self.hub().ending("failed", None);
        }
        self.cleanup()?;
        self.state(State::Stopped)
    }

    fn request_poweroff(&mut self) -> Result<()> {
        if let Some(w) = &self.runtime.watch
            && !w.wait_exit(Duration::ZERO)?
        {
            self.runtime.poweroff = runtime::request_poweroff(self)?.map(Arc::new);
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        self.state(State::Poweroff)?;
        self.request_poweroff()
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

    fn recover(&mut self) -> Result<()> {
        match self.state {
            State::Running | State::Paused => {
                // Only the supervisor that opened a sandbox knows its state.
                if self.machine.targets.reset.is_some()
                    || self.live.transition.is_some()
                    || runtime::pid(self)? == 0
                {
                    return self.shutdown();
                }
                start_serial(self)?;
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
            hub: self.runtime.hub.clone(),
            ..Default::default()
        };
        Ok(())
    }

    fn rollback_start(&mut self) -> Result<()> {
        self.hub().ending("failed", None);
        self.cleanup()?;
        if self.state == State::Restoring {
            volumes::rollback_restore(self)?;
        }
        self.state(State::Stopped)
    }

    fn state(&mut self, state: State) -> Result<()> {
        self.state = state;
        save(self)
    }

    fn capture(
        &mut self,
        kind: Capture,
        volumes: Option<Vec<crate::CheckpointVolumeRef>>,
    ) -> Result<Pending> {
        let mut saved = Saved {
            volumes: None,
            imports: BTreeMap::new(),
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
        saved.resolve_volumes(self, volumes)?;
        let result = (|| {
            runtime::verify(self)?;
            if running {
                runtime::pause(self, true)?;
            }
            fault_point!("snapshot.paused");
            let dir = saved.dir(self);
            fs::create_dir(&dir)?;
            if kind == Capture::Full {
                let _pins = devices::checkpoint(self)?;
                runtime::snapshot(self, &dir, &saved)?;
            } else {
                let _guard = volumes::lock()?;
                saved.capture_storage(self, &dir)?;
            }
            if running {
                runtime::ensure_running(self)?;
            }
            // Disk capture is complete. Only memory snapshots need a worker.
            if kind != Capture::Full {
                return Ok(None);
            }
            let v = self.clone();
            Ok(Some(Worker::spawn(move || {
                runtime::finish_snapshot(&v, &dir)
            })?))
        })();
        if result.is_err() {
            self.prune_checkpoints();
            if running && let Err(e) = runtime::ensure_running(self) {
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
            if let Err(e) = ignore_not_found(fs::remove_dir_all(path)) {
                eprintln!("removing checkpoint files: {e}");
            }
        }
    }

    fn desired(&mut self, current: Vm) -> Result<()> {
        ensure!(self.incarnation == current.incarnation, "stale supervisor");
        if self.state == State::Stopped
            && current.state == State::Stopped
            && self.storage() != current.storage()
        {
            let hub = self.runtime.hub.take();
            *self = current;
            self.runtime.hub = hub;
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
        self.live.errors = current.live.errors;
        self.live.applied_generation = current.live.applied_generation;
        self.live.storage_revision = current.live.storage_revision;
        capacity(self)
    }

    fn reconcile(&mut self, busy: bool, watch: Option<&coordination::Watch>) -> Result<()> {
        let boot = self.booting();
        let before = self.status();
        let running = boot || (self.machine.cpu_weight != 0 && self.state == State::Running);
        if running {
            if self.runtime.deferred_recovery {
                runtime::recover_settings(self)?;
            }
            // Configure guest networking before requesting virtio-mem growth so
            // guest_link does not contend with memory hotplug on boot/restore.
            self.subsystem("network", |v| v.network(watch));
            self.subsystem("memory", Self::settings);
        }
        if !busy && !boot && running {
            self.subsystem("disk", devices::reconcile_disk);
            if self.live.transition.is_none() {
                self.subsystem("pmem_links", devices::reconcile_pmem);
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
        let unchanged = |links: &BTreeMap<String, Link>| {
            !boot
                && !(uplink == Access::None && self.lease.is_some())
                && old
                    .as_ref()
                    .is_some_and(|(a, l)| *a == uplink && l == links)
        };
        if let Some(watch) = watch
            && let Some(links) = watch.current_links()?
            && unchanged(links)
        {
            return Ok(());
        }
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
            if unchanged(&links) {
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

    fn tick(&mut self) -> Result<()> {
        if self.state == State::Poweroff {
            let exited = match &self.runtime.watch {
                Some(w) => w.wait_exit(Duration::ZERO)?,
                None => true,
            };
            if exited {
                self.hub().ending("requested", None);
                self.cleanup()?;
                return self.state(State::Stopped);
            }
            return Ok(());
        }
        if !self.state.running() {
            return Ok(());
        }
        if let Some(sandbox) = &self.runtime.sandbox {
            if runtime::exited(&sandbox.pidfd, Duration::ZERO)? {
                return self.shutdown();
            }
            return match &self.runtime.watch {
                Some(w) if w.wait_exit(Duration::ZERO)? => {
                    if self.runtime.guest {
                        self.end_guest(false)
                    } else {
                        self.shutdown()
                    }
                }
                _ => Ok(()),
            };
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
        if let Some((code, _)) = self.live.observed.exit {
            self.hub().ending("exited", Some(code));
            return self.stop();
        }
        let reported = w.oom_reported();
        if reported {
            self.runtime.balloon_poll = None;
        }
        let oom = reported && !self.live.observed.oom;
        self.live.observed.oom |= oom;
        // A transient observation failure must not shut down a healthy VM.
        let changed = devices::poll_memory(self).unwrap_or_else(|err| {
            eprintln!("polling memory for {}: {err:#}", self.id);
            false
        });
        if devices::poll_balloon(self) || changed || oom {
            save(self)?;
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
}

fn receive(control: &UnixStream, v: &Console) -> Result<Option<(Client, SupervisorOp)>> {
    // Readiness probes connect and immediately close the control socket.
    let Ok((client, req)) = crate::handoff::receive(control) else {
        return Ok(None);
    };
    if req.vm != v.id || req.namespace != v.namespace || req.incarnation != v.incarnation {
        let _ = reply(&client, Err(anyhow::anyhow!("unknown VM")));
    } else if let Some(command) = req.command {
        if !matches!(command, SupervisorOp::Serial {}) {
            if !matches!(command, SupervisorOp::Attach {}) {
                return Ok(Some((Client::Once(client), command)));
            }
            let error = client.try_clone()?;
            if let Some(hub) = &v.hub
                && let Err(e) = hub.attach(client, req.prefix)
            {
                let _ = reply(&error, Err(e));
            }
            return Ok(None);
        }
        match read_serial(v) {
            Ok(data) => {
                let _ = send(&client, &SerialData { data });
            }
            Err(e) => {
                let _ = reply(&client, Err(e));
            }
        }
    } else if let Err(e) = guest_session(&client, req) {
        let _ = reply(&client, Err(e));
    }
    Ok(None)
}

fn guest_session(client: &UnixStream, req: VmRequest) -> Result<()> {
    use pasiv_guest::SESSION_PORT;
    static SESSIONS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(128);
    let permit = SESSIONS.try_acquire().context("guest sessions busy")?;
    let client = client.try_clone()?;
    thread::Builder::new().spawn(move || {
        let _permit = permit;
        let connect = || -> Result<_> {
            let vm = catalog::load(&catalog::db()?, &req.namespace, &req.vm)?;
            ensure!(
                vm.incarnation == req.incarnation
                    && vm.state == State::Running
                    && vm.machine.cpu_weight != 0
                    && !vm.mode().firmware(),
                "workload unavailable"
            );
            runtime::verify(&vm)?;
            let guest = runtime::connect_guest(&vm, SESSION_PORT)?;
            guest.get_ref().write_all(&req.prefix)?;
            Ok(guest)
        };
        match connect() {
            Ok(guest) => {
                let _ = crate::handoff::relay(BufReader::new(client), guest);
            }
            Err(e) => {
                let _ = reply(&client, Err(e));
            }
        }
    })?;
    Ok(())
}

fn drain_pending_commands(
    listener: &UnixListener,
    vm: &mut Vm,
    stopping: &mut Option<Client>,
    pending: &mut Option<Pending>,
    exports: &mut Vec<Worker<()>>,
) -> Result<()> {
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false)?;
                if let Some((s, req)) = receive(&s, &Console::from(&*vm))? {
                    handle_connection(s, req, vm, stopping, pending, exports)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn boot(
    v: &mut Vm,
    mode: BootMode,
    restore: Option<Saved>,
    reseed: bool,
    data: Option<Vec<u8>>,
) -> Result<()> {
    v.live.observed.active = Some(mode);
    // A temporary tools boot and the next disk boot can have different RAM.
    capacity(v)?;

    let start = match restore {
        Some(saved) if saved.mode.is_some() => {
            Start::Restore(saved.dir(v).join("state"), saved, reseed, data)
        }
        _ => Start::Cold,
    };
    v.live.observed.exit = None;
    let _ = fs::remove_file(v.dir().join("serial.log"));
    v.runtime.log.lock().unwrap().clear();
    start_serial(v)?;
    runtime::boot(v, &start)?;

    Ok(())
}

fn launch(v: &Vm) -> Result<()> {
    if matches!(v.mode(), BootMode::Linux | BootMode::Exec) {
        runtime::guest(v, Guest::Ready)?;
    }
    Ok(())
}

fn guest_link(v: &Vm, links: &BTreeMap<String, Link>) -> Result<()> {
    if v.machine.boot.interfaces == 0 || v.mode().firmware() {
        return Ok(());
    }
    let link = if v.machine.targets.uplink != Access::None {
        let lease = v.lease.context("missing uplink lease")?;
        Uplink::Host {
            guest_v4: lease.guest,
            gateway_v4: lease.gateway,
            bits: lease.bits,
            guest_v6: lease.guest6(v.mac_bytes(0)),
        }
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

// Only the command loop publishes completed captures.
struct Pending {
    saved: Saved,
    worker: Option<Worker<Result<()>>>,
    client: Option<Client>,
}

impl Pending {
    fn finish(self, v: &mut Vm) {
        let id = self.saved.id.clone();
        let result = self
            .worker
            .map_or(Ok(()), |worker| worker.join().and_then(|r| r))
            .and_then(|_| coordination::report(v, Report::Captured(self.saved)))
            .map(|_| json!({"type":"done","checkpoint":id,"vm":v.resource()}));
        if result.is_err() {
            v.prune_checkpoints();
        }
        if let Some(client) = self.client {
            client.reply(result);
        }
    }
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
                    if let Some((s, _)) = receive(&s, &console)? {
                        s.reply(Err::<(), _>(anyhow::anyhow!("VM is busy")));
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
    incarnation: String,
    id: String,
    namespace: String,
    log: Arc<Mutex<VecDeque<u8>>>,
    saved: Option<PathBuf>,
    hub: Option<Arc<Hub>>,
}

impl From<&Vm> for Console {
    fn from(v: &Vm) -> Self {
        Self {
            id: v.id.clone(),
            namespace: v.namespace.clone(),
            incarnation: v.incarnation.clone(),
            log: v.runtime.log.clone(),
            hub: v.runtime.hub.clone(),
            saved: (!v.state.running()).then(|| v.dir().join("serial.log")),
        }
    }
}

#[derive(Serialize)]
struct SerialData {
    #[serde(with = "serde_bytes")]
    data: Vec<u8>,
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

pub fn namespace_metrics(machines: &[Vm]) -> Result<Value> {
    let mut running = 0;
    let mut disk_bytes = 0;
    for v in machines {
        running += usize::from(v.state.running());
        disk_bytes += disk_usage(&v.dir())?;
    }
    Ok(json!({"vms": machines.len(), "running_vms": running, "disk_bytes": disk_bytes}))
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
    if v.machine.boot.backend == Backend::CloudHypervisor && v.machine.targets.memory_mib != 0 {
        v.runtime.memory = if v.mode() == BootMode::Initrd {
            v.machine.targets.memory_mib.max(512)
        } else {
            v.machine.targets.memory_mib
        };
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Machine, VmStatus};
    use pasiv_guest::recv;

    use std::os::{linux::net::SocketAddrExt, unix::net::SocketAddr};

    #[test]
    fn admission_survives_failed_jobs_and_serves_serial_while_busy() -> Result<()> {
        let address = SocketAddr::from_abstract_name(random(12)?.as_bytes())?;
        let listener = Arc::new(UnixListener::bind_addr(&address)?);
        let admission = Admission::start()?;
        let mut vm = Vm {
            incarnation: random(16)?,
            id_width: 1,
            namespace: "test".into(),
            id: "vm".into(),
            state: State::Stopped,
            generation: 1,
            machine: Machine::default(),
            live: VmStatus::default(),
            runtime: Runtime::default(),
            lease: None,
            checkpoints: vec![],
        };
        let incarnation = vm.incarnation.clone();
        let request = |op| -> Result<_> {
            let control = UnixStream::connect_addr(&address)?;
            let (client, server) = UnixStream::pair()?;
            client.set_read_timeout(Some(Duration::from_secs(2)))?;
            crate::handoff::send(
                &control,
                &server,
                &VmRequest {
                    incarnation: incarnation.clone(),
                    namespace: "test".into(),
                    vm: "vm".into(),
                    command: Some(op),
                    prefix: vec![],
                },
            )?;
            Ok(BufReader::new(client))
        };

        // An older request queued for the same ID cannot enter a new supervisor.
        let _stale = request(SupervisorOp::Hash {})?;
        let (next, _) = listener.accept()?;
        let mut replacement = Console::from(&vm);
        replacement.incarnation = random(16)?;
        assert!(receive(&next, &replacement)?.is_none());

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

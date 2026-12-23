//! Private broker protocol. Supervisors submit observations, never a replacement spec.
use super::*;
use rusqlite::TransactionBehavior::Immediate;

#[derive(Serialize, Deserialize)]
pub struct Version {
    id: String,
    boot: String,
    generation: u64,
}

impl Vm {
    pub fn version(&self) -> Version {
        Version {
            id: self.id.clone(),
            boot: self.live.boot_id.clone(),
            generation: self.generation,
        }
    }
}

impl Version {
    fn load(&self, c: &Connection) -> Result<Vm> {
        let v = global_vm(c, &self.id)?.context("unknown VM")?;
        ensure!(v.live.boot_id == self.boot, "stale boot");
        Ok(v)
    }
}

// Only supervisor observations cross this boundary. Reservations and intent stay in the catalog.
#[derive(PartialEq, Serialize, Deserialize)]
pub struct Status {
    state: State,
    observed: Observed,
    applied: u64,
    errors: BTreeMap<String, String>,
}

impl Vm {
    pub fn status(&self) -> Box<Status> {
        Box::new(Status {
            state: self.state,
            observed: self.live.observed.clone(),
            applied: self.live.applied_generation,
            errors: self.live.errors.clone(),
        })
    }
}

#[derive(Serialize, Deserialize)]
pub enum DeviceOutcome {
    Cancelled,
    Applied(Option<String>),
}

#[derive(Serialize, Deserialize)]
pub enum Report {
    Status(Box<Status>),
    Start,
    Restore(String),
    Captured(Saved),
    Discard(Option<String>, DiscardKind),
    BootBegin(BTreeMap<String, Volume>),
    BootComplete(Box<Status>, BTreeMap<String, String>),
    Begin(String),
    Finish(String, DeviceOutcome),
    ReleaseLease,
}

#[derive(Serialize, Deserialize)]
pub enum Request {
    Watch(String),
    Recover(String),
    Idle(String),
    Publish(Version, Report),
}

// Closing a one-shot watch coalesces changes. Register before reading the
// snapshot so a concurrent commit either appears in it or wakes the reader.
static WATCHES: Mutex<BTreeMap<String, UnixStream>> = Mutex::new(BTreeMap::new());
pub fn wake(id: &str) {
    WATCHES.lock().unwrap().remove(id);
}
pub fn peers(v: &Vm) {
    for link in v.machine.targets.links.values() {
        wake(&link.vm);
    }
}
pub fn path() -> PathBuf {
    root().join("broker.sock")
}

fn effective(c: &Connection, v: &Vm) -> Result<BTreeMap<String, Link>> {
    let mut links = BTreeMap::new();
    for (i, link) in &v.machine.targets.links {
        if let Some(other) = global_vm(c, &link.vm)?
            && network::reciprocal(v, i, link, &other)
        {
            links.insert(i.clone(), link.clone());
        }
    }
    Ok(links)
}

pub fn serve(s: UnixStream) {
    if let Err(e) = dispatch(&s) {
        let _ = send(&s, &Err::<(), _>(diagnostic(&e)));
    }
}

fn dispatch(s: &UnixStream) -> Result<()> {
    let mut c = db()?;
    let request = recv_limited(&mut BufReader::new(s), 128 << 20)?;
    match request {
        Request::Watch(id) => {
            WATCHES.lock().unwrap().insert(id.clone(), s.try_clone()?);
            let t = c.transaction()?;
            let Some(v) = global_vm(&t, &id)? else {
                wake(&id);
                return send(s, &Ok::<_, String>(None::<()>));
            };
            let links = effective(&t, &v)?;
            send(s, &Ok::<_, String>(Some((v, links))))
        }
        Request::Publish(v, kind) => send(s, &Ok::<_, String>(publish(&mut c, v, kind)?)),
        Request::Idle(id) => {
            wake(&id);
            send(s, &Ok::<_, String>(()))
        }
        Request::Recover(id) => {
            let vm = global_vm(&c, &id)?;
            if let Some(v) = &vm
                && let Err(e) = control::reconcile(&mut c, v)
            {
                eprintln!("recovering CPU: {e:#}");
            }
            send(s, &Ok::<_, String>(vm))
        }
    }
}

fn connect(req: &Request) -> Result<UnixStream> {
    let s = if matches!(req, Request::Recover(_)) {
        loop {
            if let Some(s) = broker::try_connect(&path())? {
                break s;
            }
            thread::sleep(Duration::from_secs(1));
        }
    } else {
        UnixStream::connect(path())?
    };
    send(&s, req)?;
    Ok(s)
}
pub fn call<T: serde::de::DeserializeOwned>(req: Request) -> Result<T> {
    let s = connect(&req)?;
    // A dropped reply can follow a committed storage or checkpoint switch.
    // Recovery must consult the catalog before pruning or rolling back files.
    let response: Result<T, String> = recv_limited(&mut BufReader::new(&s), 128 << 20)
        .unwrap_or_else(|e| {
            eprintln!("lost broker reply: {e:#}");
            std::process::exit(1)
        });
    response.map_err(anyhow::Error::msg)
}
pub struct Watch {
    pub socket: UnixStream,
    pub links: BTreeMap<String, Link>,
}

impl Watch {
    pub fn current_links(&self) -> Result<Option<&BTreeMap<String, Link>>> {
        let changed = poll::poll(&mut [poll::readable(&self.socket)], Some(Duration::ZERO))?;
        Ok((changed == 0).then_some(&self.links))
    }
}

pub fn watch(id: &str) -> Result<Option<(Watch, Vm)>> {
    let socket = connect(&Request::Watch(id.into()))?;
    let snapshot =
        recv_limited::<Result<Option<_>, String>>(&mut BufReader::new(&socket), 128 << 20)?
            .map_err(anyhow::Error::msg)?;
    Ok(snapshot.map(|(v, links)| (Watch { socket, links }, v)))
}

pub fn save(v: &mut Vm) -> Result<()> {
    report(v, Report::Status(v.status()))
}
pub fn report(v: &mut Vm, kind: Report) -> Result<()> {
    let boot = matches!(
        kind,
        Report::Start | Report::Restore(_) | Report::BootComplete(..)
    );
    let result: Vm = call(Request::Publish(v.version(), kind))?;
    v.id_width = result.id_width;
    if boot {
        v.state = result.state;
        v.machine = result.machine;
        v.generation = result.generation;
        v.live.errors = result.live.errors;
        v.live.applied_generation = result.live.applied_generation;
    }
    if v.state == State::Stopped && result.generation == v.generation {
        v.live.applied_generation = result.live.applied_generation;
    }
    v.checkpoints = result.checkpoints;
    v.cpu_weight = result.cpu_weight;
    v.live.boot_id = result.live.boot_id;
    v.live.transition = result.live.transition;
    v.live.devices = result.live.devices;
    v.live.storage_revision = result.live.storage_revision;
    if v.generation == result.generation {
        v.lease = result.lease;
    }
    Ok(())
}

pub fn update(c: &mut Connection, ns: &str, id: &str, change: &SpecUpdate) -> Result<Vm> {
    let before = load(c, ns, id)?;
    check_generation(change.generation, before.generation)?;
    let next = catalog::commit_update(c, &before, change)?;
    wake(id);
    if before.machine.targets.links != next.machine.targets.links {
        peers(&before);
        peers(&next);
    }
    Ok(next)
}

impl Status {
    fn apply(self, v: &mut Vm, generation: u64) -> Result<()> {
        ensure!(
            self.applied <= generation && generation <= v.generation,
            "invalid applied generation"
        );
        v.state = self.state;
        v.live.observed = self.observed;
        if generation == v.generation {
            v.live.errors = self.errors;
            v.live.applied_generation = self.applied;
        }
        Ok(())
    }
}

fn publish(c: &mut Connection, version: Version, kind: Report) -> Result<Vm> {
    let _guard = matches!(kind, Report::BootBegin(_) | Report::Begin(_))
        .then(volumes::lock)
        .transpose()?;
    let mut pins = Vec::new();
    let t = c.transaction_with_behavior(Immediate)?;
    fault_point!("lock.catalog.save");
    let mut v = version.load(&t)?;
    let previous = v.state;
    match kind {
        Report::Start | Report::Restore(_) => {
            ensure!(
                matches!(v.state, State::Stopped | State::Restarting),
                "boot already in progress"
            );
            check_generation(version.generation, v.generation)?;
            ensure!(!v.machine.frozen, "frozen VM");
            v.state = if let Report::Restore(id) = kind {
                v.saved(Some(&id))?;
                volumes::can_retire(&t, &v)?;
                State::Restoring
            } else {
                State::Starting
            };
            v.live.boot_id = random(12)?;
            v.live.errors.clear();
            v.live.applied_generation = 0;
            v.live.devices.clear();
            if v.state == State::Starting {
                volumes::validate_imports(&t, &v, None)?;
            }
            v.live.observed.active = None;
        }
        Report::Captured(saved) => {
            ensure!(
                matches!(v.state, State::Running | State::Paused),
                "not running"
            );
            ensure!(
                saved.id.len() == 24
                    && saved.id.bytes().all(|b| b.is_ascii_hexdigit())
                    && !v.checkpoints.iter().any(|c| c.id == saved.id),
                "invalid checkpoint ID"
            );
            v.checkpoints.push(saved);
        }
        Report::Discard(id, discard) => {
            if let Some(id) = &id {
                v.saved(Some(id))?;
            }
            v.checkpoints.retain_mut(|c| {
                if id.as_ref().is_some_and(|id| id != &c.id) {
                    return true;
                }
                c.mode = None;
                c.devices.clear();
                discard == DiscardKind::Ram
            });
        }
        Report::BootBegin(volumes) => {
            // A boot reserves its entire device set once, fenced by the boot ID.
            ensure!(v.booting() && v.live.devices.is_empty(), "unexpected boot");
            if v.state == State::Restoring {
                v.live.restored_volumes = Some(volumes);
            } else {
                ensure!(v.machine.volumes == volumes, "boot volumes changed");
            }
            v.live.devices = v
                .desired_devices()
                .map(|(slot, r)| {
                    let device = volumes::reserve(&t, &v, &slot, r, &mut pins)?;
                    Ok((slot, device))
                })
                .collect::<Result<_>>()?;
        }
        Report::BootComplete(status, pci) => {
            ensure!(
                v.booting() && !v.live.devices.is_empty() && status.state == State::Running,
                "stale boot completion"
            );
            for (slot, address) in pci {
                v.live
                    .devices
                    .get_mut(&slot)
                    .context("missing boot device")?
                    .pci = Some(address);
            }
            status.apply(&mut v, version.generation)?;
            control::apply(&v)?;
        }
        Report::Begin(slot) => {
            ensure!(
                v.state == State::Running && v.live.transition.is_none(),
                "device busy"
            );
            check_generation(version.generation, v.generation)?;
            v.live.transition = Some(volumes::begin(&t, &v, slot, &mut pins)?);
        }
        Report::Finish(op, result) => {
            let mut tr = v.live.transition.take().context("no device operation")?;
            ensure!(tr.operation == op, "stale device completion");
            match result {
                DeviceOutcome::Cancelled => ensure!(!tr.detach, "cannot cancel detach"),
                DeviceOutcome::Applied(_) if tr.detach => {
                    fs::remove_file(tr.device.pin(&v, &tr.slot))?;
                    v.live.devices.remove(&tr.slot);
                }
                DeviceOutcome::Applied(pci) => {
                    tr.device.pci = pci;
                    v.live.devices.insert(tr.slot, tr.device);
                }
            }
        }
        Report::ReleaseLease => {
            ensure!(v.machine.targets.uplink == Access::None, "uplink changed");
            t.execute("DELETE FROM leases WHERE vm=?", [&v.id])?;
            v.lease = None;
        }
        Report::Status(status) => {
            // Only Start/Restore and BootComplete may cross a boot boundary.
            use State::*;
            ensure!(
                previous == status.state
                    || match status.state {
                        Stopped => true,
                        Stopping => previous != Stopped,
                        Poweroff | Paused => previous == Running,
                        Running => previous == Paused,
                        Restarting => matches!(previous, Running | Paused),
                        Starting | Restoring => false,
                    },
                "invalid lifecycle transition"
            );
            status.apply(&mut v, version.generation)?;
            if v.state == State::Stopped && previous != v.state {
                v.live.boot_id = random(12)?;
                v.live.devices.clear();
                v.live.transition = None;
                v.live.restored_volumes = None;
            }
        }
    }
    let changed_state = previous != v.state;
    if v.state == State::Running
        && let Some(volumes) = v.live.restored_volumes.take()
        && volumes != v.machine.volumes
    {
        if v.live.applied_generation == v.generation {
            v.live.applied_generation += 1;
        }
        v.machine.volumes = volumes;
        v.generation += 1;
        v.validate()?;
        catalog::write_spec(&t, &mut v)?;
    } else {
        if v.state == State::Stopped {
            if changed_state && v.live.errors.is_empty() {
                v.live.applied_generation = v.generation;
            }
            assign_lease(&t, &mut v)?;
        }
        t.execute(
            "UPDATE vms SET status=? WHERE id=?",
            params![vm_status(&v)?, v.id],
        )?;
        event(&t, &v.namespace, &v.resource())?;
    }
    t.commit()?;
    // Reserve before exposing an inode. A lost reply leaves a durable transition
    // for recovery. A failed hotplug pin has never reached the VMM.
    if v.booting() && !pins.is_empty() {
        volumes::prepare_pins(&v)?;
    }
    for (source, target) in pins {
        if let Err(e) = fs::hard_link(source, target) {
            if let Some(tr) = &v.live.transition {
                publish(
                    c,
                    v.version(),
                    Report::Finish(tr.operation.clone(), DeviceOutcome::Cancelled),
                )?;
            }
            return Err(e.into());
        }
    }
    if changed_state {
        wake(&v.id);
        peers(&v);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn publish(c: &mut Connection, v: Vm, kind: Report) -> Result<Vm> {
        super::publish(c, v.version(), kind)
    }
    use volumes::Grant;
    fn fixture(c: &Connection) -> Result<Vm> {
        let mut v = Vm::new("test", Machine::default())?;
        v.machine.volumes.get_mut("root").unwrap().size_bytes = Some(4096);
        volumes::identify(&mut v, None)?;
        fs::create_dir_all(v.dir().join("pins/ro"))?;
        volumes::provision(&v)?;
        c.execute(
            "INSERT OR IGNORE INTO namespaces(name) VALUES(?)",
            [&v.namespace],
        )?;
        c.execute(
            "INSERT INTO vms VALUES(?,?,?,?,?)",
            params![
                v.id,
                v.namespace,
                v.generation,
                serde_blob(&v.machine)?,
                vm_status(&v)?
            ],
        )?;
        Ok(v)
    }
    fn serde_blob(m: &Machine) -> Result<Vec<u8>> {
        Ok(zstd::bulk::compress(&serde_cbor::to_vec(m)?, 1)?)
    }
    fn change(c: &mut Connection, v: &Vm, spec: Machine) -> Result<Vm> {
        update(
            c,
            &v.namespace,
            &v.id,
            &SpecUpdate {
                spec,
                generation: v.generation,
                allowed_extensions: vec![],
            },
        )
    }
    fn running(c: &mut Connection, v: &mut Vm) -> Result<()> {
        v.state = State::Running;
        v.live.devices.insert(
            "disk".into(),
            Attachment {
                id: v.machine.volumes["root"].id.clone(),
                reference: v.machine.targets.disk.clone(),
                ro: false,
                size: 4096,
                pci: None,
            },
        );
        c.execute(
            "UPDATE vms SET status=? WHERE id=?",
            params![vm_status(v)?, v.id],
        )?;
        Ok(())
    }

    #[test]
    fn checkpoint_ids_survive_conversion_and_stale_status() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut v = fixture(&c)?;
        running(&mut c, &mut v)?;
        let first = random(12)?;
        let second = random(12)?;
        let capture = |id: &str| {
            Report::Captured(Saved {
                id: id.into(),
                mode: Some(BootMode::Initrd),
                devices: v.live.devices.clone(),
            })
        };
        let a = publish(&mut c, v.clone(), capture(&first))?;
        assert!(publish(&mut c, a.clone(), capture(&first)).is_err());
        let b = publish(&mut c, a, capture(&second))?;
        assert_eq!(b.saved(None)?.id, second);
        let converted = publish(
            &mut c,
            b,
            Report::Discard(Some(first.clone()), DiscardKind::Ram),
        )?;
        assert!(converted.saved(Some(&first))?.devices.is_empty());
        let current = publish(&mut c, v.clone(), Report::Status(v.status()))?;
        assert_eq!(current.checkpoints.len(), 2);
        assert!(current.saved(Some(&first))?.kind() == Capture::Disk);
        assert!(current.saved(None)?.kind() == Capture::Full);
        let remaining = publish(
            &mut c,
            current,
            Report::Discard(Some(second.clone()), DiscardKind::All),
        )?;
        assert_eq!(remaining.saved(None)?.id, first);
        assert!(
            publish(
                &mut c,
                remaining.clone(),
                Report::Discard(Some(second), DiscardKind::All)
            )
            .is_err()
        );
        assert_eq!(
            load(&c, &remaining.namespace, &remaining.id)?
                .checkpoints
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn intent_survives_old_status_and_boot_fencing() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut v = fixture(&c)?;
        let mut spec = v.machine.clone();
        spec.volumes.get_mut("root").unwrap().id = "other".into();
        assert!(change(&mut c, &v, spec).is_err());
        let mut spec = v.machine.clone();
        spec.volumes.get_mut("root").unwrap().id.clear();
        let next = change(&mut c, &v, spec)?;
        assert_eq!(
            next.machine.volumes["root"].id,
            v.machine.volumes["root"].id
        );
        let boot = publish(&mut c, next, Report::Start)?;
        assert!(publish(&mut c, v.clone(), Report::Status(v.status())).is_err());
        let mut intended = boot.machine.clone();
        intended.guest_checkpoint = true;
        let new = change(&mut c, &boot, intended)?;
        v = boot;
        v.live.errors.insert("memory".into(), "obsolete".into());
        let status = publish(&mut c, v.clone(), Report::Status(v.status()))?;
        assert_eq!(status.generation, new.generation);
        assert!(status.machine.guest_checkpoint && status.live.errors.is_empty());
        assert_ne!(status.live.applied_generation, status.generation);
        Ok(())
    }

    #[test]
    fn lifecycle_reports_cannot_bypass_boot_or_lose_poweroff_intent() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut v = fixture(&c)?;
        let mut status = v.status();
        status.state = State::Running;
        assert!(publish(&mut c, v.clone(), Report::Status(status)).is_err());
        running(&mut c, &mut v)?;
        let mut stopping = v.status();
        stopping.state = State::Poweroff;
        publish(&mut c, v.clone(), Report::Status(stopping))?;
        let current = load(&c, &v.namespace, &v.id)?;
        assert_eq!(current.state, State::Poweroff);
        assert_eq!(current.resource()["status"]["state"], "stopping");
        assert!(current.resource()["status"]["running"].as_bool().unwrap());
        assert!(publish(&mut c, v.clone(), Report::Status(v.status())).is_err());
        Ok(())
    }

    #[test]
    fn boot_reservation_is_once_per_boot_and_survives_status() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let v = fixture(&c)?;
        let boot = publish(&mut c, v, Report::Start)?;
        let begin = || Report::BootBegin(boot.machine.volumes.clone());
        let reserved = publish(&mut c, boot.clone(), begin())?;
        assert!(runtime::same(
            &boot.dir().join("block"),
            &boot.dir().join("disk")
        )?);
        assert_eq!(reserved.resource()["status"]["disk"]["state"], "attaching");
        assert!(publish(&mut c, boot.clone(), begin()).is_err());
        let current = publish(&mut c, boot.clone(), Report::Status(boot.status()))?;
        assert!(current.live.devices == reserved.live.devices);
        let mut stopped = boot.status();
        stopped.state = State::Stopped;
        let stopped = publish(&mut c, boot.clone(), Report::Status(stopped))?;
        assert!(stopped.live.devices.is_empty());
        assert!(publish(&mut c, boot.clone(), begin()).is_err());
        Ok(())
    }

    #[test]
    fn cancelled_restore_keeps_the_committed_volumes() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut v = fixture(&c)?;
        running(&mut c, &mut v)?;
        let id = random(12)?;
        let saved = Saved {
            id: id.clone(),
            mode: None,
            devices: Default::default(),
        };
        let v = publish(&mut c, v, Report::Captured(saved))?;
        let mut stopped = v.status();
        stopped.state = State::Stopped;
        let v = publish(&mut c, v, Report::Status(stopped))?;
        let restore = publish(&mut c, v.clone(), Report::Restore(id))?;
        let mut volumes = v.machine.volumes.clone();
        let root = volumes.get_mut("root").unwrap();
        root.size_bytes = Some(8192);
        File::options()
            .write(true)
            .open(v.dir().join("disk"))?
            .set_len(8192)?;
        let reserved = publish(&mut c, restore, Report::BootBegin(volumes))?;
        assert!(reserved.machine.volumes == v.machine.volumes);
        assert!(reserved.live.restored_volumes.is_some());
        let rollback = publish(&mut c, reserved, Report::Status(v.status()))?;
        assert!(rollback.live.restored_volumes.is_none());
        assert!(rollback.machine.volumes == v.machine.volumes);
        assert_eq!(rollback.generation, v.generation);
        Ok(())
    }

    #[test]
    fn shrink_requires_confirmed_capacity_and_new_boot_requires_exact_size() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut vm = fixture(&c)?;
        running(&mut c, &mut vm)?;
        let mut spec = vm.machine.clone();
        spec.targets.disk.size_bytes = Some(2048);
        let desired = change(&mut c, &vm, spec)?;
        let pending = publish(&mut c, desired, Report::Begin("disk".into()))?;
        let op = pending.live.transition.as_ref().unwrap().operation.clone();
        let mut smaller = pending.clone();
        smaller.machine.volumes.get_mut("root").unwrap().size_bytes = Some(2048);
        assert!(volumes::validate_change(&c, &pending, &smaller).is_err());
        let resized = publish(
            &mut c,
            pending,
            Report::Finish(op, DeviceOutcome::Applied(None)),
        )?;
        volumes::validate_change(&c, &resized, &smaller)?;
        let mut stopped = resized.status();
        stopped.state = State::Stopped;
        let stopped = publish(&mut c, resized, Report::Status(stopped))?;
        assert!(publish(&mut c, stopped, Report::Start).is_err());
        Ok(())
    }

    #[test]
    fn cancelled_attach_reserves_until_confirmed_detach() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut v = fixture(&c)?;
        running(&mut c, &mut v)?;
        let owner = fixture(&c)?;
        let mut grants = owner.machine.clone();
        grants
            .volumes
            .get_mut("root")
            .unwrap()
            .share
            .insert(v.id.clone(), Grant::Ro);
        let granted = change(&mut c, &owner, grants)?;
        let mut spec = v.machine.clone();
        spec.pmems = 1;
        let reference = VolumeRef {
            size_bytes: None,
            volume: "root".into(),
            vm: Some(owner.id.clone()),
        };
        spec.targets
            .pmem_links
            .insert("0".into(), reference.clone());
        let desired = change(&mut c, &v, spec.clone())?;
        assert!(change(&mut c, &granted, owner.machine.clone()).is_err());
        let mut replacement = spec.clone();
        replacement
            .targets
            .pmem_links
            .insert("0".into(), v.machine.targets.disk.clone());
        assert!(change(&mut c, &desired, replacement).is_err());
        let pin = desired.dir().join("pins/ro/slot0");
        fs::write(&pin, b"busy")?;
        assert!(publish(&mut c, desired.clone(), Report::Begin("slot0".into())).is_err());
        assert!(load(&c, &v.namespace, &v.id)?.live.transition.is_none());
        fs::remove_file(&pin)?;
        assert!(publish(&mut c, v.clone(), Report::Begin("slot0".into())).is_err());
        let pending = publish(&mut c, desired, Report::Begin("slot0".into()))?;
        let tr = pending.live.transition.clone().unwrap();
        assert!(tr.device.ro);
        assert!(runtime::same(&pin, &owner.dir().join("disk"))?);
        assert_eq!(
            pending.resource()["status"]["pmem_links"]["0"]["state"],
            "attaching"
        );
        let mut stale = pending.clone();
        stale.live.transition = None;
        stale.live.devices.clear();
        stale.live.storage_revision += 1;
        stale.live.restored_volumes = Some(Default::default());
        let kept = publish(&mut c, stale.clone(), Report::Status(stale.status()))?;
        assert!(kept.live.transition == pending.live.transition);
        assert!(kept.live.devices == pending.live.devices);
        assert!(kept.live.restored_volumes.is_none());
        assert_eq!(kept.live.storage_revision, pending.live.storage_revision);
        let cancelled = change(&mut c, &pending, v.machine.clone())?;
        assert!(change(&mut c, &granted, owner.machine.clone()).is_err());
        assert!(change(&mut c, &cancelled, spec.clone()).is_err());
        assert!(
            publish(
                &mut c,
                pending.clone(),
                Report::Finish("wrong".into(), DeviceOutcome::Applied(None))
            )
            .is_err()
        );
        let attached = publish(
            &mut c,
            pending,
            Report::Finish(tr.operation, DeviceOutcome::Applied(None)),
        )?;
        assert!(attached.machine.targets.pmem_links.is_empty());
        assert_eq!(
            attached.resource()["status"]["pmem_links"]["0"]["state"],
            "attached"
        );
        let pending = publish(&mut c, attached, Report::Begin("slot0".into()))?;
        let tr = pending.live.transition.clone().unwrap();
        assert!(tr.detach && pin.exists());
        assert_eq!(
            pending.resource()["status"]["pmem_links"]["0"]["state"],
            "detaching"
        );
        assert!(change(&mut c, &granted, owner.machine.clone()).is_err());
        assert!(change(&mut c, &pending, spec).is_err());
        publish(
            &mut c,
            pending,
            Report::Finish(tr.operation, DeviceOutcome::Applied(None)),
        )?;
        assert!(!pin.exists());
        change(&mut c, &granted, owner.machine)?;
        Ok(())
    }

    #[test]
    fn both_watches_wake_when_peer_becomes_reciprocal() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        schema(&c)?;
        let mut a = fixture(&c)?;
        let mut b = fixture(&c)?;
        running(&mut c, &mut a)?;
        running(&mut c, &mut b)?;
        let mut left = a.machine.clone();
        left.targets.links.insert(
            "0".into(),
            Link {
                vm: b.id.clone(),
                interface: 1,
                vlan: None,
            },
        );
        let a = change(&mut c, &a, left)?;
        assert!(effective(&c, &a)?.is_empty());
        let mut receivers = Vec::new();
        for v in [&a, &b] {
            let (s, r) = UnixStream::pair()?;
            r.set_read_timeout(Some(Duration::from_secs(1)))?;
            WATCHES.lock().unwrap().insert(v.id.clone(), s);
            let watch = Watch {
                socket: r,
                links: effective(&c, v)?,
            };
            assert!(watch.current_links()?.is_some());
            receivers.push(watch);
        }
        let mut right = b.machine.clone();
        right.targets.links.insert(
            "1".into(),
            Link {
                vm: a.id.clone(),
                interface: 0,
                vlan: None,
            },
        );
        let b = change(&mut c, &b, right)?;
        for watch in receivers {
            assert!(watch.current_links()?.is_none());
        }
        assert!(
            effective(&c, &a)? == a.machine.targets.links
                && effective(&c, &b)? == b.machine.targets.links
        );
        Ok(())
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    #[test]
    fn report_round_trip_preserves_boot_and_status() -> Result<()> {
        let mut v = Vm::new("one", Machine::default())?;
        volumes::identify(&mut v, None)?;
        let wire = serde_cbor::to_vec(&Request::Publish(v.version(), Report::Status(v.status())))?;
        let Request::Publish(version, Report::Status(status)) = serde_cbor::from_slice(&wire)?
        else {
            bail!("wrong operation")
        };
        assert_eq!(version.boot, v.live.boot_id);
        assert_eq!(status.state, v.state);
        Ok(())
    }
}

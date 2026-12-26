//! Private broker protocol. Supervisors submit observations, never a replacement spec.
use crate::volumes::Volume;
use crate::{
    Access, DiscardKind, Link, Observed, Saved, SpecUpdate, State, Vm, broker, catalog,
    check_generation, diagnostic, network, poll, random, readable, runtime_dir, volumes,
};
use anyhow::{Context, Result, ensure};
use pasiv_guest::recv_limited;
use rusqlite::{Connection, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use std::{fs, thread};

const MESSAGE_LIMIT: u64 = 128 << 20;

#[derive(Serialize, Deserialize)]
pub struct Version {
    id: String,
    boot: String,
    generation: u64,
}

// Only supervisor observations cross this boundary. Reservations and intent stay in the catalog.
#[derive(PartialEq, Serialize, Deserialize)]
pub struct Status {
    state: State,
    observed: Observed,
    applied: u64,
    errors: BTreeMap<String, String>,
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
pub enum DeviceOutcome {
    Cancelled,
    Applied(Option<String>),
}

#[derive(Serialize, Deserialize)]
pub enum Request {
    Watch(String),
    Recover(String),
    Idle(String),
    Publish(Version, Report),
    Kill(String),
}

pub struct Watch {
    pub socket: UnixStream,
    pub links: BTreeMap<String, Link>,
}

pub async fn serve(mut stream: tokio::net::UnixStream) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::task::spawn_blocking;

    // A group of supervisors waiting on volumes.lock must never occupy
    // every blocking thread needed for catalog reads or lifecycle reports.
    static PINS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let len = stream.read_u32().await?;
    ensure!(
        u64::from(len) <= MESSAGE_LIMIT,
        "oversize supervisor report"
    );
    let mut bytes = vec![0; len as usize];
    stream.read_exact(&mut bytes).await?;
    let request = spawn_blocking(move || serde_cbor::from_slice::<Request>(&bytes)).await??;
    let permit = if matches!(
        request,
        Request::Publish(_, Report::BootBegin(_) | Report::Begin(_))
    ) {
        Some(PINS.acquire().await?)
    } else {
        None
    };
    let socket = UnixStream::from(rustix::io::fcntl_dupfd_cloexec(&stream, 0)?);
    let response = match spawn_blocking(move || {
        let _permit = permit;
        dispatch(socket, request)
    })
    .await?
    {
        Ok(bytes) => bytes,
        Err(e) => serde_cbor::to_vec(&Err::<(), _>(diagnostic(&e)))?,
    };
    stream.write_all(&response).await?;
    Ok(())
}

pub fn call<T: serde::de::DeserializeOwned>(req: Request) -> Result<T> {
    let s = connect(&req)?;
    // A dropped reply can follow a committed storage or checkpoint switch.
    // Recovery must consult the catalog before pruning or rolling back files.
    let response: Result<T, String> = recv_limited(&mut BufReader::new(&s), MESSAGE_LIMIT)
        .unwrap_or_else(|err| restart_after_lost_reply(err));
    response.map_err(anyhow::Error::msg)
}

pub fn watch(id: &str) -> Result<Option<(Watch, Vm)>> {
    let socket = connect(&Request::Watch(id.into()))?;
    let snapshot =
        recv_limited::<Result<Option<_>, String>>(&mut BufReader::new(&socket), MESSAGE_LIMIT)?
            .map_err(anyhow::Error::msg)?;
    Ok(snapshot.map(|(v, links)| (Watch { socket, links }, v)))
}

/// Interrupt a boot. This also replaces the calling supervisor.
pub fn kill(id: &str) -> Result<()> {
    call(Request::Kill(id.into()))
}

pub fn save(vm: &mut Vm) -> Result<()> {
    report(vm, Report::Status(vm.status()))
}

pub fn report(vm: &mut Vm, kind: Report) -> Result<()> {
    let boot = matches!(
        kind,
        Report::Start | Report::Restore(_) | Report::BootComplete(..)
    );
    let result: Vm = call(Request::Publish(vm.version(), kind))?;
    vm.id_width = result.id_width;
    if boot {
        vm.state = result.state;
        vm.machine = result.machine;
        vm.generation = result.generation;
        vm.live.errors = result.live.errors;
        vm.live.applied_generation = result.live.applied_generation;
    }
    if vm.state == State::Stopped && result.generation == vm.generation {
        vm.live.applied_generation = result.live.applied_generation;
    }
    vm.checkpoints = result.checkpoints;
    vm.live.boot_id = result.live.boot_id;
    vm.live.transition = result.live.transition;
    vm.live.devices = result.live.devices;
    vm.live.storage_revision = result.live.storage_revision;
    if vm.generation == result.generation {
        vm.lease = result.lease;
    }
    vm.show();
    Ok(())
}

pub fn update(conn: &catalog::Catalog, before: &Vm, change: &SpecUpdate) -> Result<Vm> {
    let next = catalog::commit_update(conn, before, change)?;
    wake(&before.id);
    if before.machine.targets.links != next.machine.targets.links {
        peers(before);
        peers(&next);
    }
    Ok(next)
}

// Closing a one-shot watch coalesces changes. Register before reading the
// snapshot so a concurrent commit either appears in it or wakes the reader.
static WATCHES: Mutex<BTreeMap<String, UnixStream>> = Mutex::new(BTreeMap::new());

pub fn wake(id: &str) {
    WATCHES.lock().unwrap().remove(id);
}

pub fn peers(vm: &Vm) {
    for link in vm.machine.targets.links.values() {
        wake(&link.vm);
    }
}

pub fn path() -> PathBuf {
    runtime_dir().join("broker.sock")
}

fn dispatch(socket: UnixStream, request: Request) -> Result<Vec<u8>> {
    fn response(value: impl Serialize) -> Result<Vec<u8>> {
        Ok(serde_cbor::to_vec(&Ok::<_, String>(value))?)
    }
    let db = catalog::shared();

    match request {
        Request::Watch(id) => {
            WATCHES.lock().unwrap().insert(id.clone(), socket);
            let tx = db.lock();
            let Some(vm) = catalog::global_vm(&tx, &id)? else {
                drop(tx);
                wake(&id);
                return response(None::<()>);
            };
            let links = effective(&tx, &vm)?;
            drop(tx);
            response(Some((vm, links)))
        }
        Request::Publish(version, kind) => response(publish(db, version, kind)?),
        Request::Idle(id) => {
            wake(&id);
            response(())
        }
        Request::Kill(id) => {
            let mut conn = db.lock();
            let vm = catalog::global_vm(&conn, &id)?.context("unknown VM")?;
            broker::kill(&mut conn, &vm.namespace, &id)?;
            response(())
        }
        Request::Recover(id) => {
            let mut conn = db.lock();
            let vm = catalog::global_vm(&conn, &id)?;
            if let Some(vm) = &vm
                && let Err(e) = broker::reconcile_cpu(&mut conn, vm)
            {
                eprintln!("recovering CPU: {e:#}");
            }
            drop(conn);
            response(vm)
        }
    }
}

fn restart_after_lost_reply(err: anyhow::Error) -> ! {
    eprintln!("lost broker reply: {err:#}");
    std::process::exit(1)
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
    let bytes = serde_cbor::to_vec(req)?;
    (&s).write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    (&s).write_all(&bytes)?;
    Ok(s)
}

fn effective(conn: &Connection, vm: &Vm) -> Result<BTreeMap<String, Link>> {
    let mut links = BTreeMap::new();
    for (i, link) in &vm.machine.targets.links {
        if let Some(other) = catalog::global_vm(conn, &link.vm)?
            && network::reciprocal(vm, i, link, &other)
        {
            links.insert(i.clone(), link.clone());
        }
    }
    Ok(links)
}

impl Watch {
    pub fn current_links(&self) -> Result<Option<&BTreeMap<String, Link>>> {
        let changed = poll(&mut [readable(&self.socket)], Some(Duration::ZERO))?;
        Ok((changed == 0).then_some(&self.links))
    }
}

fn publish(db: &catalog::Catalog, version: Version, kind: Report) -> Result<Vm> {
    let _guard = matches!(kind, Report::BootBegin(_) | Report::Begin(_))
        .then(volumes::lock)
        .transpose()?;
    let mut conn = db.lock();
    let tx = catalog::write_tx(&mut conn)?;
    fault_point!("lock.catalog.save");
    let mut vm = version.load(&tx)?;
    let previous = vm.state;
    let pins = apply_report(&tx, &mut vm, version.generation, kind)?;
    let changed_state = previous != vm.state;
    persist_report(&tx, &mut vm, changed_state)?;
    tx.commit()?;

    drop(conn);
    create_pins(db, &vm, pins)?;
    if changed_state {
        wake(&vm.id);
        peers(&vm);
    }
    Ok(vm)
}

type Pin = (PathBuf, PathBuf);

fn apply_report(tx: &Transaction, vm: &mut Vm, generation: u64, kind: Report) -> Result<Vec<Pin>> {
    let mut pins = Vec::new();
    match kind {
        Report::Start => start_boot(tx, vm, generation, None)?,
        Report::Restore(id) => start_boot(tx, vm, generation, Some(&id))?,
        Report::Captured(saved) => {
            ensure!(
                matches!(vm.state, State::Running | State::Paused),
                "not running"
            );
            ensure!(
                saved.id.len() == 24
                    && saved.id.bytes().all(|b| b.is_ascii_hexdigit())
                    && !vm
                        .checkpoints
                        .iter()
                        .any(|checkpoint| checkpoint.id == saved.id),
                "invalid checkpoint ID"
            );
            vm.checkpoints.push(saved);
        }
        Report::Discard(id, discard) => {
            if let Some(id) = &id {
                vm.saved(Some(id))?;
            }
            vm.checkpoints.retain_mut(|checkpoint| {
                if id.as_ref().is_some_and(|id| id != &checkpoint.id) {
                    return true;
                }
                checkpoint.mode = None;
                checkpoint.devices.clear();
                discard == DiscardKind::Ram
            });
        }
        Report::BootBegin(volumes) => reserve_boot_devices(tx, vm, volumes, &mut pins)?,
        Report::BootComplete(status, pci) => complete_boot(vm, generation, *status, pci)?,
        Report::Begin(slot) => {
            ensure!(
                vm.state == State::Running && vm.live.transition.is_none(),
                "device busy"
            );
            check_generation(generation, vm.generation)?;
            vm.live.transition = Some(volumes::begin_transition(tx, vm, slot, &mut pins)?);
        }
        Report::Finish(op, result) => finish_device(vm, op, result)?,
        Report::ReleaseLease => {
            ensure!(vm.machine.targets.uplink == Access::None, "uplink changed");
            tx.execute("DELETE FROM leases WHERE vm=?", [&vm.id])?;
            vm.lease = None;
        }
        Report::Status(status) => apply_status(vm, generation, *status)?,
    }
    Ok(pins)
}

fn start_boot(
    tx: &Transaction,
    vm: &mut Vm,
    generation: u64,
    checkpoint: Option<&str>,
) -> Result<()> {
    ensure!(
        matches!(vm.state, State::Stopped | State::Restarting),
        "boot already in progress"
    );
    check_generation(generation, vm.generation)?;
    ensure!(!vm.machine.frozen, "frozen VM");
    vm.state = if let Some(id) = checkpoint {
        let saved = vm.saved(Some(id))?;
        volumes::can_retire_except(tx, vm, &saved.preserved(vm))?;
        vm.live.restoring_checkpoint = Some(id.to_owned());
        State::Restoring
    } else {
        State::Starting
    };
    vm.live.boot_id = random(12)?;
    vm.live.errors.clear();
    vm.live.applied_generation = 0;
    vm.live.devices.clear();
    if vm.state == State::Starting {
        volumes::validate_imports(tx, vm, None)?;
    }
    vm.live.observed.active = None;
    Ok(())
}

fn reserve_boot_devices(
    tx: &Transaction,
    vm: &mut Vm,
    volumes: BTreeMap<String, Volume>,
    pins: &mut Vec<Pin>,
) -> Result<()> {
    // A boot reserves its entire device set once, fenced by the boot ID.
    ensure!(
        vm.booting() && vm.live.devices.is_empty(),
        "unexpected boot"
    );
    if vm.state == State::Restoring {
        vm.live.restored_volumes = Some(volumes);
    } else {
        ensure!(vm.machine.volumes == volumes, "boot volumes changed");
    }
    vm.live.devices = vm
        .desired_devices()
        .map(|(slot, r)| {
            let mut reference = r.clone();
            if let Some(id) = &vm.live.restoring_checkpoint {
                vm.saved(Some(id))?.localize(&mut reference);
            }
            let device = volumes::reserve(tx, vm, &slot, &reference, pins)?;
            Ok((slot, device))
        })
        .collect::<Result<_>>()?;
    Ok(())
}

fn complete_boot(
    vm: &mut Vm,
    generation: u64,
    status: Status,
    pci: BTreeMap<String, String>,
) -> Result<()> {
    ensure!(
        vm.booting() && !vm.live.devices.is_empty() && status.state == State::Running,
        "stale boot completion"
    );
    for (slot, address) in pci {
        vm.live
            .devices
            .get_mut(&slot)
            .context("missing boot device")?
            .pci = Some(address);
    }
    status.apply(vm, generation)?;
    broker::apply_cpu(vm)?;
    Ok(())
}

fn finish_device(vm: &mut Vm, op: String, result: DeviceOutcome) -> Result<()> {
    let mut transition = vm.live.transition.take().context("no device operation")?;
    ensure!(transition.operation == op, "stale device completion");
    match result {
        DeviceOutcome::Cancelled => ensure!(!transition.detach, "cannot cancel detach"),
        DeviceOutcome::Applied(_) if transition.detach => {
            fs::remove_file(transition.device.pin(vm, &transition.slot))?;
            vm.live.devices.remove(&transition.slot);
        }
        DeviceOutcome::Applied(pci) => {
            transition.device.pci = pci;
            vm.live.devices.insert(transition.slot, transition.device);
        }
    }
    Ok(())
}

fn apply_status(vm: &mut Vm, generation: u64, status: Status) -> Result<()> {
    let previous = vm.state;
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
    status.apply(vm, generation)?;
    if vm.state == State::Stopped && previous != vm.state {
        vm.live.boot_id = random(12)?;
        vm.live.devices.clear();
        vm.live.transition = None;
        vm.live.restored_volumes = None;
        vm.live.restoring_checkpoint = None;
    }
    Ok(())
}

fn persist_report(tx: &catalog::WriteTx, vm: &mut Vm, changed_state: bool) -> Result<()> {
    let mut changed_spec = false;
    if vm.state == State::Running
        && let Some(volumes) = vm.live.restored_volumes.take()
    {
        let mut next = vm.machine.clone();
        next.volumes = volumes;
        if let Some(id) = vm.live.restoring_checkpoint.take() {
            vm.saved(Some(&id))?.localize_devices(&mut next);
        }
        changed_spec = next != vm.machine;
        vm.machine = next;
    }
    if changed_spec {
        if vm.live.applied_generation == vm.generation {
            vm.live.applied_generation += 1;
        }
        vm.generation += 1;
        vm.validate()?;
        catalog::write_spec(tx, vm)?;
    } else {
        if vm.state == State::Stopped {
            if changed_state && vm.live.errors.is_empty() {
                vm.live.applied_generation = vm.generation;
            }
            catalog::assign_lease(tx, vm)?;
        }
        catalog::write_status(tx, vm)?;
    }
    Ok(())
}

fn create_pins(conn: &catalog::Catalog, vm: &Vm, pins: Vec<Pin>) -> Result<()> {
    // Reserve before exposing an inode. A lost reply leaves a durable transition
    // for recovery. A failed hotplug pin has never reached the VMM.
    if vm.booting() && !pins.is_empty() {
        volumes::prepare_pins(vm)?;
    }
    for (source, target) in pins {
        if let Err(e) = fs::hard_link(source, target) {
            if let Some(transition) = &vm.live.transition {
                publish(
                    conn,
                    vm.version(),
                    Report::Finish(transition.operation.clone(), DeviceOutcome::Cancelled),
                )?;
            }
            return Err(e.into());
        }
    }
    Ok(())
}

impl Vm {
    pub fn version(&self) -> Version {
        Version {
            id: self.id.clone(),
            boot: self.live.boot_id.clone(),
            generation: self.generation,
        }
    }

    pub fn status(&self) -> Box<Status> {
        Box::new(Status {
            state: self.state,
            observed: self.live.observed.clone(),
            applied: self.live.applied_generation,
            errors: self.live.errors.clone(),
        })
    }
}

impl Version {
    fn load(&self, conn: &Connection) -> Result<Vm> {
        let vm = catalog::global_vm(conn, &self.id)?.context("unknown VM")?;
        ensure!(vm.live.boot_id == self.boot, "stale boot");
        Ok(vm)
    }
}

impl Status {
    fn apply(self, vm: &mut Vm, generation: u64) -> Result<()> {
        ensure!(
            self.applied <= generation && generation <= vm.generation,
            "invalid applied generation"
        );
        vm.state = self.state;
        vm.live.observed = self.observed;
        if generation == vm.generation {
            vm.live.errors = self.errors;
            vm.live.applied_generation = self.applied;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordination::Report;
    use crate::volumes::{Attachment, VolumeRef};
    use crate::{BootMode, Capture, Machine, runtime};
    use anyhow::bail;
    use rusqlite::params;
    use std::fs::File;

    use volumes::Grant;

    fn publish_vm(c: &catalog::Catalog, v: Vm, kind: Report) -> Result<Vm> {
        publish(c, v.version(), kind)
    }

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
            "INSERT INTO vms VALUES(?,?,?,?,?,?)",
            params![
                v.id,
                v.namespace,
                v.generation,
                serde_blob(&v.machine)?,
                catalog::vm_status(&v)?,
                v.incarnation
            ],
        )?;
        Ok(v)
    }

    fn serde_blob(m: &Machine) -> Result<Vec<u8>> {
        Ok(zstd::bulk::compress(&serde_cbor::to_vec(m)?, 1)?)
    }

    fn change(c: &catalog::Catalog, v: &Vm, spec: Machine) -> Result<Vm> {
        update(
            c,
            v,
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
            params![catalog::vm_status(v)?, v.id],
        )?;
        Ok(())
    }

    #[test]
    fn checkpoint_ids_survive_conversion_and_stale_status() -> Result<()> {
        let c = catalog::Catalog::new(Connection::open_in_memory()?);
        catalog::schema(&c.lock())?;
        let mut v = fixture(&c.lock())?;
        running(&mut c.lock(), &mut v)?;
        let first = random(12)?;
        let second = random(12)?;
        let capture = |id: &str| {
            Report::Captured(Saved {
                id: id.into(),
                volumes: None,
                imports: Default::default(),
                mode: Some(BootMode::Initrd),
                devices: v.live.devices.clone(),
            })
        };
        let a = publish_vm(&c, v.clone(), capture(&first))?;
        assert!(publish_vm(&c, a.clone(), capture(&first)).is_err());
        let b = publish_vm(&c, a, capture(&second))?;
        assert_eq!(b.saved(None)?.id, second);
        let converted = publish_vm(
            &c,
            b,
            Report::Discard(Some(first.clone()), DiscardKind::Ram),
        )?;
        assert!(converted.saved(Some(&first))?.devices.is_empty());
        let current = publish_vm(&c, v.clone(), Report::Status(v.status()))?;
        assert_eq!(current.checkpoints.len(), 2);
        assert!(current.saved(Some(&first))?.kind() == Capture::Disk);
        assert!(current.saved(None)?.kind() == Capture::Full);
        let remaining = publish_vm(
            &c,
            current,
            Report::Discard(Some(second.clone()), DiscardKind::All),
        )?;
        assert_eq!(remaining.saved(None)?.id, first);
        assert!(
            publish_vm(
                &c,
                remaining.clone(),
                Report::Discard(Some(second), DiscardKind::All)
            )
            .is_err()
        );
        assert_eq!(
            catalog::load(&c.lock(), &remaining.namespace, &remaining.id)?
                .checkpoints
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn intent_survives_old_status_and_boot_fencing() -> Result<()> {
        let c = catalog::Catalog::new(Connection::open_in_memory()?);
        catalog::schema(&c.lock())?;
        let mut v = fixture(&c.lock())?;
        let mut spec = v.machine.clone();
        spec.volumes.get_mut("root").unwrap().id = "other".into();
        assert!(change(&c, &v, spec).is_err());
        let mut spec = v.machine.clone();
        spec.volumes.get_mut("root").unwrap().id.clear();
        let next = change(&c, &v, spec)?;
        assert_eq!(
            next.machine.volumes["root"].id,
            v.machine.volumes["root"].id
        );
        let boot = publish_vm(&c, next, Report::Start)?;
        assert!(publish_vm(&c, v.clone(), Report::Status(v.status())).is_err());
        let mut intended = boot.machine.clone();
        intended.exportable = false;
        let new = change(&c, &boot, intended)?;
        v = boot;
        v.live.errors.insert("memory".into(), "obsolete".into());
        let status = publish_vm(&c, v.clone(), Report::Status(v.status()))?;
        assert_eq!(status.generation, new.generation);
        assert!(!status.machine.exportable && status.live.errors.is_empty());
        assert_ne!(status.live.applied_generation, status.generation);
        Ok(())
    }

    #[test]
    fn lifecycle_reports_cannot_bypass_boot_or_lose_poweroff_intent() -> Result<()> {
        let c = catalog::Catalog::new(Connection::open_in_memory()?);
        catalog::schema(&c.lock())?;
        let mut v = fixture(&c.lock())?;
        let mut status = v.status();
        status.state = State::Running;
        assert!(publish_vm(&c, v.clone(), Report::Status(status)).is_err());
        running(&mut c.lock(), &mut v)?;
        let mut stopping = v.status();
        stopping.state = State::Poweroff;
        publish_vm(&c, v.clone(), Report::Status(stopping))?;
        let current = catalog::load(&c.lock(), &v.namespace, &v.id)?;
        assert_eq!(current.state, State::Poweroff);
        assert_eq!(current.resource()["status"]["state"], "stopping");
        assert!(current.resource()["status"]["running"].as_bool().unwrap());
        assert!(publish_vm(&c, v.clone(), Report::Status(v.status())).is_err());
        Ok(())
    }

    #[test]
    fn boot_reservation_is_once_per_boot_and_survives_status() -> Result<()> {
        let c = catalog::Catalog::new(Connection::open_in_memory()?);
        catalog::schema(&c.lock())?;
        let v = fixture(&c.lock())?;
        let boot = publish_vm(&c, v, Report::Start)?;
        let begin = || Report::BootBegin(boot.machine.volumes.clone());
        let reserved = publish_vm(&c, boot.clone(), begin())?;
        assert!(runtime::same(
            &boot.dir().join("block"),
            &boot.dir().join("disk")
        )?);
        assert_eq!(reserved.resource()["status"]["disk"]["state"], "attaching");
        assert!(publish_vm(&c, boot.clone(), begin()).is_err());
        let current = publish_vm(&c, boot.clone(), Report::Status(boot.status()))?;
        assert!(current.live.devices == reserved.live.devices);
        let mut stopped = boot.status();
        stopped.state = State::Stopped;
        let stopped = publish_vm(&c, boot.clone(), Report::Status(stopped))?;
        assert!(stopped.live.devices.is_empty());
        assert!(publish_vm(&c, boot.clone(), begin()).is_err());
        Ok(())
    }

    #[test]
    fn imported_pmem_restore_commits_a_private_pin_only_after_boot() -> Result<()> {
        let c = catalog::Catalog::new(Connection::open_in_memory()?);
        catalog::schema(&c.lock())?;
        let vm = fixture(&c.lock())?;
        let owner = fixture(&c.lock())?;
        let mut grants = owner.machine.clone();
        grants
            .volumes
            .get_mut("root")
            .unwrap()
            .share
            .insert(vm.id.clone(), Grant::Ro);
        change(&c, &owner, grants)?;
        let mut spec = vm.machine.clone();
        spec.pmems = 1;
        spec.targets.pmem_links.insert(
            "0".into(),
            VolumeRef {
                size_bytes: None,
                volume: "root".into(),
                vm: Some(owner.id.clone()),
            },
        );
        let vm = change(&c, &vm, spec)?;
        let boot = publish_vm(&c, vm, Report::Start)?;
        let reserved = publish_vm(&c, boot.clone(), Report::BootBegin(boot.machine.volumes))?;
        // Exercise catalog publication without requiring a systemd cgroup.
        let publish_running = |mut vm: Vm| -> Result<Vm> {
            vm.state = State::Running;
            let mut conn = c.lock();
            let tx = catalog::write_tx(&mut conn)?;
            persist_report(&tx, &mut vm, true)?;
            tx.commit()?;
            Ok(vm)
        };
        let running = publish_running(reserved)?;
        let id = random(12)?;
        let selector = crate::CheckpointVolumeRef {
            vm: Some(running.public_id(&owner.id)),
            volume: "root".into(),
        };
        let mut saved = Saved {
            id: id.clone(),
            mode: Some(BootMode::Initrd),
            devices: running.live.devices.clone(),
            volumes: None,
            imports: BTreeMap::new(),
        };
        saved.resolve_volumes(&running, Some(vec![selector.clone()]))?;
        assert!(saved.volumes.as_ref().unwrap().is_empty());
        assert_eq!(saved.selection(&running), Some(vec![selector]));
        let local = saved.imports.keys().next().unwrap().clone();
        let vm = publish_vm(&c, running, Report::Captured(saved))?;
        volumes::unpin_all(&vm)?;
        let mut stopped = vm.status();
        stopped.state = State::Stopped;
        let vm = publish_vm(&c, vm, Report::Status(stopped))?;
        let private = vm.dir().join(volumes::filename(&local));
        fs::copy(owner.dir().join("disk"), &private)?;
        let mut staged = vm.machine.volumes.clone();
        let mut copy = staged["root"].clone();
        copy.id = random(12)?;
        staged.insert(local.clone(), copy);
        let mut current = vm;
        for commit in [false, true] {
            let boot = publish_vm(&c, current, Report::Restore(id.clone()))?;
            let reserved = publish_vm(&c, boot, Report::BootBegin(staged.clone()))?;
            assert_eq!(
                reserved.machine.targets.pmem_links["0"].vm.as_ref(),
                Some(&owner.id)
            );
            assert!(runtime::same(
                &reserved.dir().join("pins/ro/slot0"),
                &private
            )?);
            assert!(!runtime::same(&private, &owner.dir().join("disk"))?);
            if commit {
                current = publish_running(reserved)?;
            } else {
                let mut status = reserved.status();
                volumes::unpin_all(&reserved)?;
                status.state = State::Stopped;
                current = publish_vm(&c, reserved, Report::Status(status))?;
                assert!(!current.machine.volumes.contains_key(&local));
                assert_eq!(
                    current.machine.targets.pmem_links["0"].vm.as_ref(),
                    Some(&owner.id)
                );
            }
        }
        let pmem = &current.machine.targets.pmem_links["0"];
        assert!(pmem.vm.is_none());
        assert_eq!(pmem.volume, local);
        assert!(current.machine.volumes[&local].share.is_empty());
        assert!(current.live.devices["slot0"].ro);
        Ok(())
    }

    #[test]
    fn cancelled_restore_keeps_the_committed_volumes() -> Result<()> {
        let c = catalog::Catalog::new(Connection::open_in_memory()?);
        catalog::schema(&c.lock())?;
        let mut v = fixture(&c.lock())?;
        running(&mut c.lock(), &mut v)?;
        let id = random(12)?;
        let saved = Saved {
            id: id.clone(),
            volumes: None,
            imports: Default::default(),
            mode: None,
            devices: Default::default(),
        };
        let v = publish_vm(&c, v, Report::Captured(saved))?;
        let mut stopped = v.status();
        stopped.state = State::Stopped;
        let v = publish_vm(&c, v, Report::Status(stopped))?;
        let restore = publish_vm(&c, v.clone(), Report::Restore(id))?;
        let mut volumes = v.machine.volumes.clone();
        let root = volumes.get_mut("root").unwrap();
        root.size_bytes = Some(8192);
        File::options()
            .write(true)
            .open(v.dir().join("disk"))?
            .set_len(8192)?;
        let reserved = publish_vm(&c, restore, Report::BootBegin(volumes))?;
        assert!(reserved.machine.volumes == v.machine.volumes);
        assert!(reserved.live.restored_volumes.is_some());
        let rollback = publish_vm(&c, reserved, Report::Status(v.status()))?;
        assert!(rollback.live.restored_volumes.is_none());
        assert!(rollback.machine.volumes == v.machine.volumes);
        assert_eq!(rollback.generation, v.generation);
        Ok(())
    }

    #[test]
    fn shrink_requires_confirmed_capacity_and_new_boot_requires_exact_size() -> Result<()> {
        let c = catalog::Catalog::new(Connection::open_in_memory()?);
        catalog::schema(&c.lock())?;
        let mut vm = fixture(&c.lock())?;
        running(&mut c.lock(), &mut vm)?;
        let mut spec = vm.machine.clone();
        spec.targets.disk.size_bytes = Some(2048);
        let desired = change(&c, &vm, spec)?;
        let pending = publish_vm(&c, desired, Report::Begin("disk".into()))?;
        let op = pending.live.transition.as_ref().unwrap().operation.clone();
        let mut smaller = pending.clone();
        smaller.machine.volumes.get_mut("root").unwrap().size_bytes = Some(2048);
        assert!(volumes::validate_change(&c.lock(), &pending, &smaller).is_err());
        let resized = publish_vm(
            &c,
            pending,
            Report::Finish(op, DeviceOutcome::Applied(None)),
        )?;
        volumes::validate_change(&c.lock(), &resized, &smaller)?;
        let mut stopped = resized.status();
        stopped.state = State::Stopped;
        let stopped = publish_vm(&c, resized, Report::Status(stopped))?;
        assert!(publish_vm(&c, stopped, Report::Start).is_err());
        Ok(())
    }

    #[test]
    fn cancelled_attach_reserves_until_confirmed_detach() -> Result<()> {
        let c = catalog::Catalog::new(Connection::open_in_memory()?);
        catalog::schema(&c.lock())?;
        let mut v = fixture(&c.lock())?;
        running(&mut c.lock(), &mut v)?;
        let owner = fixture(&c.lock())?;
        let mut grants = owner.machine.clone();
        grants
            .volumes
            .get_mut("root")
            .unwrap()
            .share
            .insert(v.id.clone(), Grant::Ro);
        let granted = change(&c, &owner, grants)?;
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
        let desired = change(&c, &v, spec.clone())?;
        assert!(change(&c, &granted, owner.machine.clone()).is_err());
        let mut replacement = spec.clone();
        replacement
            .targets
            .pmem_links
            .insert("0".into(), v.machine.targets.disk.clone());
        assert!(change(&c, &desired, replacement).is_err());
        let pin = desired.dir().join("pins/ro/slot0");
        fs::write(&pin, b"busy")?;
        assert!(publish_vm(&c, desired.clone(), Report::Begin("slot0".into())).is_err());
        assert!(
            catalog::load(&c.lock(), &v.namespace, &v.id)?
                .live
                .transition
                .is_none()
        );
        fs::remove_file(&pin)?;
        assert!(publish_vm(&c, v.clone(), Report::Begin("slot0".into())).is_err());
        let pending = publish_vm(&c, desired, Report::Begin("slot0".into()))?;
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
        let kept = publish_vm(&c, stale.clone(), Report::Status(stale.status()))?;
        assert!(kept.live.transition == pending.live.transition);
        assert!(kept.live.devices == pending.live.devices);
        assert!(kept.live.restored_volumes.is_none());
        assert_eq!(kept.live.storage_revision, pending.live.storage_revision);
        let cancelled = change(&c, &pending, v.machine.clone())?;
        assert!(change(&c, &granted, owner.machine.clone()).is_err());
        assert!(change(&c, &cancelled, spec.clone()).is_err());
        assert!(
            publish_vm(
                &c,
                pending.clone(),
                Report::Finish("wrong".into(), DeviceOutcome::Applied(None))
            )
            .is_err()
        );
        let attached = publish_vm(
            &c,
            pending,
            Report::Finish(tr.operation, DeviceOutcome::Applied(None)),
        )?;
        assert!(attached.machine.targets.pmem_links.is_empty());
        assert_eq!(
            attached.resource()["status"]["pmem_links"]["0"]["state"],
            "attached"
        );
        let pending = publish_vm(&c, attached, Report::Begin("slot0".into()))?;
        let tr = pending.live.transition.clone().unwrap();
        assert!(tr.detach && pin.exists());
        assert_eq!(
            pending.resource()["status"]["pmem_links"]["0"]["state"],
            "detaching"
        );
        assert!(change(&c, &granted, owner.machine.clone()).is_err());
        assert!(change(&c, &pending, spec).is_err());
        publish_vm(
            &c,
            pending,
            Report::Finish(tr.operation, DeviceOutcome::Applied(None)),
        )?;
        assert!(!pin.exists());
        change(&c, &granted, owner.machine)?;
        Ok(())
    }

    #[test]
    fn both_watches_wake_when_peer_becomes_reciprocal() -> Result<()> {
        let c = catalog::Catalog::new(Connection::open_in_memory()?);
        catalog::schema(&c.lock())?;
        let mut a = fixture(&c.lock())?;
        let mut b = fixture(&c.lock())?;
        running(&mut c.lock(), &mut a)?;
        running(&mut c.lock(), &mut b)?;
        let mut left = a.machine.clone();
        left.targets.links.insert(
            "0".into(),
            Link {
                vm: b.id.clone(),
                interface: 1,
                vlan: None,
            },
        );
        let a = change(&c, &a, left)?;
        assert!(effective(&c.lock(), &a)?.is_empty());
        let mut receivers = Vec::new();
        for v in [&a, &b] {
            let (s, r) = UnixStream::pair()?;
            r.set_read_timeout(Some(Duration::from_secs(1)))?;
            WATCHES.lock().unwrap().insert(v.id.clone(), s);
            let watch = Watch {
                socket: r,
                links: effective(&c.lock(), v)?,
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
        let b = change(&c, &b, right)?;
        for watch in receivers {
            assert!(watch.current_links()?.is_none());
        }
        assert!(
            effective(&c.lock(), &a)? == a.machine.targets.links
                && effective(&c.lock(), &b)? == b.machine.targets.links
        );
        Ok(())
    }

    #[test]
    fn uncheckpointed_pmem_rebind_pins_new_volume_and_enforces_access() -> Result<()> {
        let c = catalog::Catalog::new(Connection::open_in_memory()?);
        catalog::schema(&c.lock())?;
        let vm = fixture(&c.lock())?;
        let owner1 = fixture(&c.lock())?;
        let owner2 = fixture(&c.lock())?;
        let mut owner3 = fixture(&c.lock())?;
        let mut g1 = owner1.machine.clone();
        g1.volumes
            .get_mut("root")
            .unwrap()
            .share
            .insert(vm.id.clone(), Grant::Ro);
        change(&c, &owner1, g1)?;
        let mut g2 = owner2.machine.clone();
        g2.volumes
            .get_mut("root")
            .unwrap()
            .share
            .insert(vm.id.clone(), Grant::Ro);
        change(&c, &owner2, g2)?;
        let mut g3 = owner3.machine.clone();
        g3.volumes
            .get_mut("root")
            .unwrap()
            .share
            .insert(vm.id.clone(), Grant::Rw);
        owner3 = change(&c, &owner3, g3)?;

        let mut spec = vm.machine.clone();
        spec.pmems = 1;
        spec.targets.pmem_links.insert(
            "0".into(),
            VolumeRef {
                size_bytes: None,
                volume: "root".into(),
                vm: Some(owner1.id.clone()),
            },
        );
        let vm = change(&c, &vm, spec)?;
        let boot = publish_vm(&c, vm, Report::Start)?;
        let mut reserved = publish_vm(&c, boot.clone(), Report::BootBegin(boot.machine.volumes))?;
        reserved.live.devices.get_mut("slot0").unwrap().pci = Some("0000:00:04.0".into());
        reserved.state = State::Running;
        {
            let mut conn = c.lock();
            let tx = catalog::write_tx(&mut conn)?;
            persist_report(&tx, &mut reserved, true)?;
            tx.commit()?;
        }
        let id = random(12)?;
        let checkpoint = Saved {
            id: id.clone(),
            volumes: None,
            imports: BTreeMap::new(),
            mode: Some(BootMode::Initrd),
            devices: reserved.live.devices.clone(),
        };
        let vm = publish_vm(&c, reserved, Report::Captured(checkpoint.clone()))?;
        volumes::unpin_all(&vm)?;
        let mut stopped = vm.status();
        stopped.state = State::Stopped;
        let vm = publish_vm(&c, vm, Report::Status(stopped))?;

        // Rebind uncheckpointed RO PMEM to another RO volume of the same size: succeeds and pins owner2.
        let mut rebound = vm.machine.clone();
        rebound.targets.pmem_links.insert(
            "0".into(),
            VolumeRef {
                size_bytes: None,
                volume: "root".into(),
                vm: Some(owner2.id.clone()),
            },
        );
        let vm = change(&c, &vm, rebound)?;
        let boot = publish_vm(&c, vm, Report::Restore(id.clone()))?;
        let mut reserved = publish_vm(&c, boot.clone(), Report::BootBegin(boot.machine.volumes))?;
        assert!(reserved.live.devices["slot0"].ro);
        assert!(runtime::same(
            &reserved.dir().join("pins/ro/slot0"),
            &owner2.dir().join("disk")
        )?);
        crate::devices::validate_restore_devices(&mut reserved.live.devices, &checkpoint)?;
        assert_eq!(
            reserved.live.devices["slot0"].pci.as_deref(),
            Some("0000:00:04.0")
        );
        volumes::unpin_all(&reserved)?;
        let mut stopped = reserved.status();
        stopped.state = State::Stopped;
        let mut vm = publish_vm(&c, reserved, Report::Status(stopped))?;

        // Rebinding an RO slot to an RW external volume or a local volume must not coerce `ro` and must fail.
        for bad_ref in [
            VolumeRef {
                size_bytes: None,
                volume: "root".into(),
                vm: Some(owner3.id.clone()),
            },
            VolumeRef {
                size_bytes: None,
                volume: "root".into(),
                vm: None,
            },
        ] {
            let mut bad = vm.machine.clone();
            bad.targets.pmem_links.insert("0".into(), bad_ref);
            let vm_bad = change(&c, &vm, bad)?;
            let boot = publish_vm(&c, vm_bad, Report::Restore(id.clone()))?;
            let mut reserved =
                publish_vm(&c, boot.clone(), Report::BootBegin(boot.machine.volumes))?;
            assert!(!reserved.live.devices["slot0"].ro);
            assert!(
                crate::devices::validate_restore_devices(&mut reserved.live.devices, &checkpoint)
                    .is_err()
            );
            volumes::unpin_all(&reserved)?;
            let mut stopped = reserved.status();
            stopped.state = State::Stopped;
            vm = publish_vm(&c, reserved, Report::Status(stopped))?;
        }
        Ok(())
    }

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

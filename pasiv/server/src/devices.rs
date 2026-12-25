//! Live disk, persistent memory, balloon, and memory hotplug operations.
use crate::coordination::{DeviceOutcome, Report};
use crate::runtime::{
    api, call_backend, guest, stream, verify, vmm_request, wait_until,
};
use crate::volumes::Attachment;
use crate::{
    Backend, BootMode, Machine, Saved, Start, Vm, coordination, ignore_not_found, start_unit,
    unit_cmd, volumes,
};
use anyhow::{Context, Result, bail, ensure};
use pasiv_guest::{Frame, Guest, recv, send};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{env, fs};

pub fn prepare(vm: &mut Vm, start: &Start) -> Result<()> {
    coordination::report(vm, Report::BootBegin(vm.machine.volumes.clone()))?;
    if let Start::Restore(_, checkpoint, _, _) = start {
        validate_restore_devices(&mut vm.live.devices, checkpoint)?;
    }
    Ok(())
}

pub(crate) fn validate_restore_devices(
    devices: &mut BTreeMap<String, Attachment>,
    checkpoint: &Saved,
) -> Result<()> {
    for (id, saved_entry) in &checkpoint.devices {
        let attachment = devices.get_mut(id).context("checkpoint device removed")?;
        let mut saved = saved_entry.clone();
        checkpoint.localize(&mut saved.reference);
        attachment.pci.clone_from(&saved.pci);
        if checkpoint.captures(&saved.reference) {
            if saved.reference.vm.is_none()
                && checkpoint.imports.contains_key(&saved.reference.volume)
            {
                saved.id.clone_from(&attachment.id);
            }
            ensure!(
                *attachment == saved,
                "checkpoint device {id} changed size, access or volume"
            );
        } else {
            ensure!(
                attachment.size == saved.size && attachment.ro == saved.ro,
                "checkpoint device {id} changed size or access"
            );
        }
    }
    // Extra PMEM slots added after the checkpoint are hotplugged on restore.
    for id in devices.keys() {
        ensure!(
            checkpoint.devices.contains_key(id) || id.starts_with("slot"),
            "checkpoint device layout changed"
        );
    }
    Ok(())
}

pub fn attach_all(vm: &mut Vm, start: &Start) -> Result<()> {
    for (id, attachment) in vm.live.devices.clone() {
        if id == "disk" {
            continue;
        }
        if let Start::Restore(_, checkpoint, _, _) = start
            && checkpoint.devices.contains_key(&id)
        {
            continue;
        }
        let pci = attach(vm, &id, &attachment)?;
        vm.live.devices.get_mut(&id).unwrap().pci = pci;
    }
    Ok(())
}

// Hold shared file locks until the VMM and owned storage have both been captured.
pub fn checkpoint(vm: &mut Vm) -> Result<Vec<File>> {
    let _guard = volumes::lock()?;
    let mut pins = Vec::new();
    for (id, attachment) in &vm.live.devices {
        let file = File::open(attachment.pin(vm, id))?;
        file.lock_shared()?;
        ensure!(
            attachment.size == file.metadata()?.len(),
            "match {id} to the backing size before a full checkpoint"
        );
        pins.push(file);
    }
    Ok(pins)
}

pub fn reconcile_disk(vm: &mut Vm) -> Result<()> {
    let disk = vm.live.devices.get("disk").context("missing live disk")?;
    if disk.reference == vm.machine.targets.disk {
        return Ok(());
    }
    change_device(vm, "disk")
}

pub fn reconcile_pmem(vm: &mut Vm) -> Result<()> {
    for id in vm.live.devices.keys().cloned().collect::<Vec<_>>() {
        if let Some(slot) = id.strip_prefix("slot")
            && !vm.machine.targets.pmem_links.contains_key(slot)
        {
            change_device(vm, &id)?;
        }
    }
    let slots = vm
        .machine
        .targets
        .pmem_links
        .keys()
        .map(|slot| format!("slot{slot}"))
        .collect::<Vec<_>>();
    for id in slots {
        if !vm.live.devices.contains_key(&id) {
            change_device(vm, &id)?;
        }
    }
    Ok(())
}

fn change_device(vm: &mut Vm, slot: &str) -> Result<()> {
    coordination::report(vm, Report::Begin(slot.into()))?;
    let transition = vm.live.transition.as_ref().context("missing reservation")?;
    let pci = if slot == "disk" {
        resize_disk(vm, transition.device.size)?;
        None
    } else if transition.detach {
        detach(vm, slot, &transition.device)?;
        None
    } else {
        attach(vm, slot, &transition.device)?
    };
    coordination::report(
        vm,
        Report::Finish(transition.operation.clone(), DeviceOutcome::Applied(pci)),
    )
}

fn attach(vm: &Vm, id: &str, attachment: &Attachment) -> Result<Option<String>> {
    if vm.machine.boot.backend == Backend::Firecracker {
        let before = scan_pmem(vm, false)?;
        api(
            vm,
            "PUT",
            &format!("/pmem/{id}"),
            json!({"id":id,"path_on_host":attachment.path(id),"read_only":attachment.ro}),
        )?;
        let after = scan_pmem(vm, true)?;
        let mut added = after.difference(&before);
        let bdf = added
            .next()
            .context("pmem not found after PCI rescan")?
            .clone();
        ensure!(added.next().is_none(), "ambiguous PCI rescan");
        Ok(Some(bdf))
    } else {
        api(vm, "PUT", "/api/v1/vm.add-pmem", ch_config(id, attachment))?;
        Ok(None)
    }
}

fn detach(vm: &Vm, id: &str, attachment: &Attachment) -> Result<()> {
    if vm.machine.boot.backend == Backend::Firecracker {
        guest(
            vm,
            Guest::PmemRemove(attachment.pci.clone().context("missing pmem PCI address")?),
        )?;
        api(vm, "DELETE", &format!("/pmem/{id}"), Value::Null)?;
    } else {
        api(vm, "PUT", "/api/v1/vm.remove-device", json!({"id":id}))?;
    }
    // Cloud Hypervisor only requests ACPI ejection. Keep the pin until the
    // guest has acknowledged removal and the VMM has unmapped the device.
    let maps = verify(vm)?.join("maps");
    let watch = vm.runtime.watch.as_ref().context("missing VMM watch")?;
    let path = attachment.path(id);
    wait_until(
        &watch.pidfd,
        Duration::from_millis(20),
        || bail!("VMM exited during pmem ejection"),
        || {
            Ok((!fs::read_to_string(&maps)?
                .lines()
                .any(|line| line.ends_with(&path)))
            .then_some(()))
        },
    )
}

fn resize_disk(vm: &Vm, size: u64) -> Result<()> {
    call_backend(
        vm,
        (
            "PATCH",
            "/drives/d0",
            json!({"drive_id":"d0","size_bytes":size}),
        ),
        (
            "PUT",
            "/api/v1/vm.resize-disk",
            json!({"id":"d0","desired_size":size}),
        ),
    )?;
    Ok(())
}

fn scan_pmem(vm: &Vm, rescan: bool) -> Result<BTreeSet<String>> {
    Ok(serde_json::from_str(&guest(vm, Guest::PmemScan(rescan))?)?)
}

pub fn ch_config(id: &str, attachment: &Attachment) -> Value {
    json!({"id":id,"file":attachment.path(id),"discard_writes":attachment.ro})
}

const MEMORY_POLL_INTERVAL: Duration = Duration::from_secs(1);
const BALLOON_RETRY_INTERVAL: Duration = Duration::from_secs(5);

pub fn validate_memory(machine: &Machine, capacity: u64) -> Result<()> {
    let mib = machine.targets.memory_mib;
    if mib == 0 {
        return validate_balloon(machine.targets.balloon_mib, capacity);
    }
    ensure!(
        (256..=capacity).contains(&mib),
        "memory target outside host or boot limits"
    );
    ensure!(
        machine.boot.backend != Backend::Firecracker || mib.is_multiple_of(2),
        "Firecracker memory must be a multiple of 2 MiB"
    );
    validate_balloon(machine.targets.balloon_mib, mib)
}

// Use the same ordering for live changes and rollback. Deflate before
// removing RAM and plug new RAM before increasing the balloon.
pub fn update_memory(
    vm: &mut Vm,
    previous_memory_mib: u64,
    previous_balloon_mib: u32,
) -> Result<()> {
    let balloon = vm.machine.targets.balloon_mib;
    if balloon < previous_balloon_mib {
        if vm.runtime.balloon_pending {
            set_balloon(vm)?;
        } else {
            send_balloon(vm)?;
        }
    }
    if vm.machine.targets.memory_mib != previous_memory_mib
        || (balloon > previous_balloon_mib && vm.live.observed.plugged_mib != Some(target_mib(vm)))
    {
        apply_memory(vm)?;
    }
    if balloon > previous_balloon_mib {
        set_balloon(vm)?;
    }
    if balloon != previous_balloon_mib {
        read_balloon(vm);
    }
    Ok(())
}

// Firecracker accepts the target asynchronously. Never wait for convergence:
// pinned pages can prevent complete unplug, and growth needs guest CPU time.
pub fn apply_memory(vm: &mut Vm) -> Result<()> {
    let target = target_mib(vm);
    let actual = actual_mib(vm)?;
    let mut session = None;
    if actual > target {
        let mut reader = BufReader::new(stream(vm, &Guest::OfflineMemory(actual - target))?);
        let prepared = recv::<u64>(&mut reader).context("preparing guest memory for unplug")?;
        if prepared > 0 {
            fault_point!("resize.offline");
        }
        session = Some(reader);
    }
    // Always replace an outstanding request, even if actual already matches.
    request_memory(vm)?;
    let observed = actual_mib(vm)?;
    // Pinned pages may prevent complete unplug. Disconnect also releases
    // prepared blocks if the resize or supervisor fails.
    if let Some(mut session) = session {
        send(session.get_ref(), &())?;
        ensure!(
            matches!(recv(&mut session)?, Frame::Exit(0)),
            "guest memory cleanup failed"
        );
    }
    vm.live.observed.plugged_mib = Some(observed);
    vm.runtime.memory_poll = None;
    Ok(())
}

pub fn poll_memory(vm: &mut Vm) -> Result<bool> {
    if vm.live.observed.plugged_mib == Some(target_mib(vm))
        || vm
            .runtime
            .memory_poll
            .is_some_and(|t| t.elapsed() < MEMORY_POLL_INTERVAL)
    {
        return Ok(false);
    }
    vm.runtime.memory_poll = Some(Instant::now());
    let actual = actual_mib(vm)?;
    Ok(vm.live.observed.plugged_mib.replace(actual) != Some(actual))
}

pub fn target_mib(vm: &Vm) -> u64 {
    match vm.machine.targets.memory_mib {
        0 => vm.runtime.memory,
        mib => mib.max(boot_mib(vm)),
    }
}

pub fn actual_mib(vm: &Vm) -> Result<u64> {
    let base = boot_mib(vm);
    if base == vm.runtime.memory {
        return Ok(base);
    }
    let status = api(vm, "GET", "/hotplug/memory", Value::Null)?;
    Ok(base
        + status["plugged_size_mib"]
            .as_u64()
            .context("missing plugged size")?)
}

pub fn boot_mib(vm: &Vm) -> u64 {
    // Cloud Hypervisor cannot restore virtio-mem with CopyOnWrite.
    // Free page reporting is independent of memory hotplug.
    let memory = vm.runtime.memory;
    if vm.machine.boot.backend == Backend::CloudHypervisor {
        return memory;
    }
    memory.min(match vm.mode() {
        BootMode::Linux | BootMode::Exec => 256,
        BootMode::Initrd => 512,
        BootMode::Uefi | BootMode::Windows => memory,
    })
}

fn request_memory(vm: &Vm) -> Result<()> {
    let base = boot_mib(vm);
    if base != vm.runtime.memory {
        api(
            vm,
            "PATCH",
            "/hotplug/memory",
            json!({"requested_size_mib": target_mib(vm) - base}),
        )?;
    }
    Ok(())
}

pub fn set_balloon(vm: &mut Vm) -> Result<()> {
    let mib = vm.machine.targets.balloon_mib;
    validate_balloon(mib, target_mib(vm))?;
    if mib != 0
        && vm
            .live
            .observed
            .plugged_mib
            .is_some_and(|actual| actual < target_mib(vm))
    {
        // Do not inflate against boot RAM. The supervisor retries once
        // hotplug has caught up, even if statistics are unavailable.
        vm.runtime.balloon_pending = true;
        return Ok(());
    }
    send_balloon(vm)
}

pub fn poll_balloon(vm: &mut Vm) -> bool {
    if vm.runtime.balloon_pending
        && vm
            .live
            .observed
            .plugged_mib
            .is_some_and(|actual| actual >= target_mib(vm))
    {
        retry_balloon(vm);
    }
    let previous = vm.live.observed.balloon_mib;
    if (vm.machine.targets.balloon_mib == 0
        && previous == Some(0)
        && vm.runtime.balloon_poll.is_some())
        || vm
            .runtime
            .balloon_poll
            .is_some_and(|t| t.elapsed() < MEMORY_POLL_INTERVAL)
    {
        return false;
    }
    read_balloon(vm);
    // Give the guest time to recover after deflation. Retry a missed
    // target even if the guest notification was lost.
    if vm
        .live
        .observed
        .balloon_mib
        .is_some_and(|mib| mib != vm.machine.targets.balloon_mib)
        && vm
            .runtime
            .balloon_applied
            .is_none_or(|t| t.elapsed() >= BALLOON_RETRY_INTERVAL)
    {
        retry_balloon(vm);
    }
    previous != vm.live.observed.balloon_mib
}

pub fn read_balloon(vm: &mut Vm) {
    vm.live.observed.balloon_mib = balloon_mib(vm);
    vm.runtime.balloon_poll = Some(Instant::now());
}

fn retry_balloon(vm: &mut Vm) {
    if let Err(err) = set_balloon(vm) {
        vm.runtime.balloon_pending = true;
        eprintln!("retrying balloon for {}: {err:#}", vm.id);
    }
}

fn validate_balloon(mib: u32, memory: u64) -> Result<()> {
    // Virtio expresses the target as a u32 count of 4 KiB pages.
    ensure!(
        mib <= u32::MAX / 256 && u64::from(mib) < memory,
        "invalid balloon target"
    );
    Ok(())
}

fn send_balloon(vm: &mut Vm) -> Result<()> {
    let mib = vm.machine.targets.balloon_mib;
    vm.runtime.balloon_pending = false;
    vm.runtime.balloon_applied = Some(Instant::now());
    call_backend(
        vm,
        ("PATCH", "/balloon", json!({"amount_mib": mib})),
        (
            "PUT",
            "/api/v1/vm.resize",
            json!({"desired_balloon": u64::from(mib) << 20}),
        ),
    )?;
    Ok(())
}

// Statistics can be unavailable during hotplug. Publish an unknown value
// until the next sample so a stale observation cannot mark the target reached.
fn balloon_mib(vm: &Vm) -> Option<u32> {
    let get = |path| vmm_request(vm, "GET", path, Value::Null).ok();
    let mib = match vm.machine.boot.backend {
        Backend::Firecracker => get("/balloon/statistics")?["actual_mib"].as_u64()?,
        Backend::CloudHypervisor => {
            // Fixed RAM: vm.info subtracts the actual balloon from configured RAM.
            let info = get("/api/v1/vm.info")?;
            info["config"]["memory"]["size"]
                .as_u64()?
                .checked_sub(info["memory_actual_size"].as_u64()?)?
                >> 20
        }
    };
    mib.try_into().ok()
}

// One gate per boot, independent of the lifetime of the VM supervisor.
const GATE_PENDING: u8 = b'?';
const GATE_SUCCESS: u8 = b'A';
const GATE_RESTORED: u8 = b'B';
const GATE_FAILED: u8 = b'E';

pub(super) fn has_gate(vm: &Vm, state: Option<&Path>) -> bool {
    match state {
        Some(dir) => dir.join("pmem").is_file(),
        None => vm.machine.guest_checkpoint,
    }
}

pub fn gate_active(vm: &Vm) -> bool {
    vm.dir().join("pmem.sock").exists()
}

pub(super) fn gate_start(vm: &Vm, state: Option<&Path>) -> Result<()> {
    let initial = match state {
        Some(dir) => fs::read_to_string(dir.join("pmem"))?,
        None => "-E".into(),
    };
    fs::create_dir(vm.dir().join("pmem"))?;
    let mut cmd = unit_cmd(&gate_unit(vm), "notify");
    cmd.arg(format!("--slice=pasiv-{}.slice", vm.id));
    cmd.arg(format!("--working-directory={}", vm.dir().display()))
        .arg("--property=UMask=0077")
        .arg("--property=TimeoutStopSec=2s")
        .arg(env::current_exe()?.with_file_name("pasiv-gate"))
        .arg(initial);
    start_unit(&mut cmd, "starting checkpoint gate")?;
    fault_point!("pmem.ready");
    Ok(())
}

pub(super) fn gate_cleanup(vm: &Vm) -> Result<()> {
    use rustix::mount::{UnmountFlags, unmount};
    let path = vm.dir().join("pmem");
    match unmount(&path, UnmountFlags::DETACH) {
        Ok(()) | Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => (),
        Err(e) => return Err(e.into()),
    }
    ignore_not_found(fs::remove_dir(path))?;
    ignore_not_found(fs::remove_file(vm.dir().join("pmem.sock")))
}

pub fn gate_watch(vm: &Vm) -> Result<Option<Arc<UnixStream>>> {
    if !gate_active(vm) {
        return Ok(None);
    }
    let mut s = UnixStream::connect(vm.dir().join("pmem.sock"))?;
    s.write_all(b"W")?;
    Ok(Some(Arc::new(s)))
}

pub fn gate_pending(vm: &Vm) -> Result<bool> {
    if !gate_active(vm) {
        return Ok(false);
    }
    Ok(gate_command(vm, GATE_PENDING)?[1] == GATE_PENDING)
}

pub fn gate_complete(vm: &Vm, success: bool) -> Result<()> {
    if !gate_active(vm) {
        return Ok(());
    }
    let result = if success { GATE_SUCCESS } else { GATE_FAILED };
    ensure!(
        gate_command(vm, result)?[1] == result,
        "unexpected gate round"
    );
    Ok(())
}

// Save the last page even for API snapshots. A restored VM may still be
// reading its result. Only the triggering round gets the restored byte.
pub fn gate_snapshot(vm: &Vm, requested: bool) -> Result<Option<[u8; 2]>> {
    if !gate_active(vm) {
        ensure!(!requested, "guest checkpoints are disabled for this VM");
        return Ok(None);
    }
    let mut state = gate_command(vm, GATE_PENDING)?;
    if requested {
        ensure!(state[1] == GATE_PENDING, "missing guest request");
        state[1] = GATE_RESTORED;
    } else if state[1] == GATE_PENDING {
        state[1] = GATE_FAILED;
    }
    Ok(Some(state))
}

fn gate_command(vm: &Vm, cmd: u8) -> Result<[u8; 2]> {
    let mut socket = UnixStream::connect(vm.dir().join("pmem.sock"))?;
    socket.write_all(&[cmd])?;
    let mut state = [0; 2];
    socket.read_exact(&mut state)?;
    Ok(state)
}

pub(super) fn gate_unit(vm: &Vm) -> String {
    format!("pasiv-gate-{}.service", vm.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn resize_publishes_partial_memory_until_hotplug_finishes() -> Result<()> {
        use std::io::BufRead;
        let mut v = Vm::new("test", Machine::default())?;
        let dir = env::temp_dir().join(&v.id);
        v.live.storage = Some(dir.to_string_lossy().into_owned());
        v.runtime.memory = 2048;
        v.live.observed.plugged_mib = Some(2048); // Stale status from a prior boot.
        fs::create_dir_all(dir.join("jail/io"))?;
        let listener = UnixListener::bind(dir.join("jail/io/api"))?;
        let server = thread::spawn(move || {
            for (operation, payload, body) in [
                ("GET /hotplug/memory", "", r#"{"plugged_size_mib":0}"#),
                (
                    "PATCH /hotplug/memory",
                    r#"{"requested_size_mib":1792}"#,
                    "",
                ),
                ("GET /hotplug/memory", "", r#"{"plugged_size_mib":128}"#),
                ("GET /hotplug/memory", "", r#"{"plugged_size_mib":1792}"#),
                ("PATCH /balloon", r#"{"amount_mib":512}"#, ""),
                ("GET /balloon/statistics", "", r#"{"actual_mib":512}"#),
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&socket);
                let mut request = String::new();
                while !request.ends_with("\r\n\r\n") {
                    assert!(reader.read_line(&mut request).unwrap() > 0);
                }
                assert!(request.starts_with(&format!("{operation} ")));
                let mut data = vec![0; payload.len()];
                reader.read_exact(&mut data).unwrap();
                assert_eq!(data, payload.as_bytes());
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        apply_memory(&mut v)?;
        assert_eq!(v.live.observed.plugged_mib, Some(384));
        v.machine.targets.balloon_mib = 512;
        set_balloon(&mut v)?;
        assert!(v.runtime.balloon_pending);
        assert!(poll_memory(&mut v)?);
        assert_eq!(v.live.observed.plugged_mib, Some(2048));
        assert!(poll_balloon(&mut v));
        assert_eq!(v.live.observed.balloon_mib, Some(512));
        assert!(!v.runtime.balloon_pending);
        server.join().unwrap();
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn balloon_limits() {
        assert!(validate_balloon(0, 1024).is_ok());
        assert!(validate_balloon(1023, 1024).is_ok());
        assert!(validate_balloon(1024, 1024).is_err());
        assert!(validate_balloon(1 << 24, 1 << 25).is_err());
    }

    #[test]
    fn tools_use_configured_memory_targets() -> Result<()> {
        for backend in [Backend::Firecracker, Backend::CloudHypervisor] {
            let mut v = Vm::new("tools", Machine::default())?;
            v.machine.boot.backend = backend;
            v.live.observed.active = Some(BootMode::Initrd);
            for (requested, expected) in [(0, None), (256, Some(512)), (1536, Some(1536))] {
                v.machine.targets.memory_mib = requested;
                supervisor::capacity(&mut v)?;
                let host = supervisor::host_capacity()?.1;
                let expected = expected.unwrap_or(host);
                let expected_boot = if backend == Backend::Firecracker {
                    host.min(512)
                } else {
                    expected
                };
                assert_eq!(boot_mib(&v), expected_boot);
                assert_eq!(target_mib(&v), expected);
            }
            v.live.observed.active = Some(BootMode::Linux);
            supervisor::capacity(&mut v)?;
            assert_eq!(target_mib(&v), 1536);
        }
        Ok(())
    }

    #[test]
    fn memory_limits() {
        let mut vm = Vm::new("test", Machine::default()).unwrap();
        let v = &mut vm;
        v.runtime.memory = 4098;
        assert_eq!(target_mib(v), 4098);
        v.machine.targets.memory_mib = 256;
        assert_eq!(target_mib(v), 256);
        v.live.observed.active = Some(BootMode::Initrd);
        assert_eq!(target_mib(v), 512);
        for mib in [1, 254, 513, 4100] {
            v.machine.targets.memory_mib = mib;
            assert!(validate_memory(&v.machine, v.runtime.memory).is_err());
        }
        v.machine.targets.memory_mib = 512;
        v.machine.targets.balloon_mib = 512;
        assert!(validate_memory(&v.machine, v.runtime.memory).is_err());
        v.machine.targets.balloon_mib = 511;
        assert!(validate_memory(&v.machine, v.runtime.memory).is_ok());
    }

    #[test]
    fn restore_rebind_allows_uncheckpointed_volumes_with_matching_size_and_access() -> Result<()> {
        use crate::volumes::VolumeRef;

        let att = |id: &str, vm: Option<&str>, volume: &str, ro: bool, size: u64, pci: Option<&str>| {
            Attachment {
                id: id.into(),
                reference: VolumeRef {
                    size_bytes: None,
                    volume: volume.into(),
                    vm: vm.map(str::to_owned),
                },
                ro,
                size,
                pci: pci.map(str::to_owned),
            }
        };

        let disk = att("vol-root", None, "root", false, 8 << 20, None);
        let ext_ro = att(
            "vol-ext-1",
            Some("owner1"),
            "store",
            true,
            16 << 20,
            Some("0000:00:04.0"),
        );
        let ext_rw = att("vol-ext-2", Some("owner1"), "scratch", false, 8 << 20, None);
        let local_cache = att(
            "vol-cache",
            None,
            "cache",
            false,
            4 << 20,
            Some("0000:00:05.0"),
        );

        // Default checkpoint (`volumes: None`) captures all local volumes, not external imports.
        let default_cp = Saved {
            id: "0123456789abcdef01234567".into(),
            volumes: None,
            imports: BTreeMap::new(),
            mode: Some(BootMode::Linux),
            devices: BTreeMap::from([
                ("disk".into(), disk.clone()),
                ("slot0".into(), ext_ro.clone()),
                ("slot1".into(), ext_rw.clone()),
            ]),
        };

        // Rebinding uncheckpointed external PMEM slots (both RO with PCI BDF and RW without PCI BDF) succeeds.
        let mut live = BTreeMap::from([
            ("disk".into(), disk.clone()),
            (
                "slot0".into(),
                att("vol-ext-new-1", Some("owner2"), "store2", true, 16 << 20, None),
            ),
            (
                "slot1".into(),
                att("vol-local-rw", None, "local_rw", false, 8 << 20, None),
            ),
        ]);
        validate_restore_devices(&mut live, &default_cp)?;
        assert_eq!(live["slot0"].pci.as_deref(), Some("0000:00:04.0"));
        assert_eq!(live["slot1"].pci, None);

        // Reject rebind when size differs.
        let mut wrong_size = live.clone();
        wrong_size.get_mut("slot0").unwrap().size = 32 << 20;
        assert!(validate_restore_devices(&mut wrong_size, &default_cp).is_err());

        // Reject rebind when access mode differs (ro -> rw and rw -> ro).
        let mut wrong_ro = live.clone();
        wrong_ro.get_mut("slot0").unwrap().ro = false;
        assert!(validate_restore_devices(&mut wrong_ro, &default_cp).is_err());
        let mut wrong_rw = live.clone();
        wrong_rw.get_mut("slot1").unwrap().ro = true;
        assert!(validate_restore_devices(&mut wrong_rw, &default_cp).is_err());

        // Reject rebinding a checkpointed local volume (`volumes: None` captured `root`).
        let mut rebound_disk = live.clone();
        rebound_disk.insert(
            "disk".into(),
            att("vol-other", None, "other", false, 8 << 20, None),
        );
        assert!(validate_restore_devices(&mut rebound_disk, &default_cp).is_err());

        // Explicit volume selection: only `root` and imported `owner1/store` are captured;
        // local `cache` and `owner1/scratch` are uncheckpointed.
        let import_name = "import-0123456789abcdef01234567-0";
        let selective_cp = Saved {
            id: "0123456789abcdef01234567".into(),
            volumes: Some(BTreeSet::from(["root".into()])),
            imports: BTreeMap::from([(import_name.into(), ext_ro.reference.clone())]),
            mode: Some(BootMode::Linux),
            devices: BTreeMap::from([
                ("disk".into(), disk.clone()),
                ("slot0".into(), ext_ro.clone()),
                ("slot1".into(), local_cache.clone()),
            ]),
        };

        // Restoring the captured import via its private copy and rebinding uncheckpointed local `cache` succeeds.
        let mut selective_live = BTreeMap::from([
            ("disk".into(), disk.clone()),
            (
                "slot0".into(),
                att("vol-private-copy", None, import_name, true, 16 << 20, None),
            ),
            (
                "slot1".into(),
                att("vol-cache-2", None, "cache2", false, 4 << 20, None),
            ),
        ]);
        validate_restore_devices(&mut selective_live, &selective_cp)?;
        assert_eq!(selective_live["slot0"].pci.as_deref(), Some("0000:00:04.0"));
        assert_eq!(selective_live["slot1"].pci.as_deref(), Some("0000:00:05.0"));

        // Reject rebinding a captured import (`checkpoint.imports`).
        let mut rebound_import = selective_live.clone();
        rebound_import.insert(
            "slot0".into(),
            att("vol-ext-new-1", Some("owner2"), "store2", true, 16 << 20, None),
        );
        assert!(validate_restore_devices(&mut rebound_import, &selective_cp).is_err());

        // Reject rebinding a local volume explicitly listed in `checkpoint.volumes`.
        let mut rebound_selected = selective_live.clone();
        rebound_selected.insert(
            "disk".into(),
            att("vol-root-2", None, "root2", false, 8 << 20, None),
        );
        assert!(validate_restore_devices(&mut rebound_selected, &selective_cp).is_err());

        // Empty selection (`volumes: Some({})`): even `disk` is uncheckpointed and may be rebound.
        let empty_cp = Saved {
            id: "0123456789abcdef01234567".into(),
            volumes: Some(BTreeSet::new()),
            imports: BTreeMap::new(),
            mode: Some(BootMode::Linux),
            devices: BTreeMap::from([("disk".into(), disk)]),
        };
        let mut rebound_uncheckpointed_disk = BTreeMap::from([(
            "disk".into(),
            att("vol-disk-2", Some("owner2"), "disk2", false, 8 << 20, None),
        )]);
        validate_restore_devices(&mut rebound_uncheckpointed_disk, &empty_cp)?;
        Ok(())
    }
}

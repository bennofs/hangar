//! Live disk, persistent memory, balloon, and memory hotplug operations.
use super::*;
use coordination::DeviceOutcome;
use runtime::{api, exited, guest, process_fd, stream, unit_pid, verify, vmm_request};

pub fn prepare(v: &mut Vm, start: &Start) -> Result<()> {
    coordination::report(v, Report::BootBegin(v.machine.volumes.clone()))?;
    if let Start::Restore(_, checkpoint) = start {
        for (id, a) in &mut v.live.devices {
            let saved = checkpoint
                .devices
                .get(id)
                .context("checkpoint device layout changed")?;
            a.pci.clone_from(&saved.pci);
            ensure!(
                a == saved,
                "checkpoint device {id} changed size, access or volume"
            );
        }
        ensure!(
            v.live.devices.len() == checkpoint.devices.len(),
            "checkpoint device removed"
        );
    }
    Ok(())
}

// Hold shared file locks until the VMM and owned storage have both been captured.
pub fn checkpoint(v: &mut Vm) -> Result<Vec<File>> {
    let _guard = volumes::lock()?;
    let mut pins = Vec::new();
    for (id, a) in &v.live.devices {
        let file = File::open(a.pin(v, id))?;
        file.lock_shared()?;
        ensure!(
            a.size == file.metadata()?.len(),
            "match {id} to the backing size before a full checkpoint"
        );
        pins.push(file);
    }
    Ok(pins)
}

pub fn ch_config(id: &str, a: &Attachment) -> Value {
    json!({"id":id,"file":a.path(id),"discard_writes":a.ro})
}

fn scan(v: &Vm, rescan: bool) -> Result<BTreeSet<String>> {
    Ok(serde_json::from_str(&guest(v, Guest::PmemScan(rescan))?)?)
}

fn attach(v: &Vm, id: &str, a: &Attachment) -> Result<Option<String>> {
    if v.machine.boot.backend == Backend::Firecracker {
        let before = scan(v, false)?;
        api(
            v,
            "PUT",
            &format!("/pmem/{id}"),
            json!({"id":id,"path_on_host":a.path(id),"read_only":a.ro}),
        )?;
        let after = scan(v, true)?;
        let mut added = after.difference(&before);
        let bdf = added
            .next()
            .context("pmem not found after PCI rescan")?
            .clone();
        ensure!(added.next().is_none(), "ambiguous PCI rescan");
        Ok(Some(bdf))
    } else {
        api(v, "PUT", "/api/v1/vm.add-pmem", ch_config(id, a))?;
        Ok(None)
    }
}

pub fn attach_all(v: &mut Vm) -> Result<()> {
    for (id, a) in v.live.devices.clone() {
        if id != "disk" {
            let pci = attach(v, &id, &a)?;
            v.live.devices.get_mut(&id).unwrap().pci = pci;
        }
    }
    Ok(())
}

fn detach(v: &Vm, id: &str, a: &Attachment) -> Result<()> {
    if v.machine.boot.backend == Backend::Firecracker {
        guest(
            v,
            Guest::PmemRemove(a.pci.clone().context("missing pmem PCI address")?),
        )?;
        api(v, "DELETE", &format!("/pmem/{id}"), Value::Null)?;
    } else {
        api(v, "PUT", "/api/v1/vm.remove-device", json!({"id":id}))?;
    }
    // Cloud Hypervisor only requests ACPI ejection. Keep the pin until the
    // guest has acknowledged removal and the VMM has unmapped the device.
    let maps = verify(v)?.join("maps");
    let watch = v.runtime.watch.as_ref().context("missing VMM watch")?;
    let path = a.path(id);
    while fs::read_to_string(&maps)?
        .lines()
        .any(|line| line.ends_with(&path))
    {
        ensure!(
            !watch.wait_exit(Duration::from_millis(20))?,
            "VMM exited during pmem ejection"
        );
    }
    Ok(())
}

fn resize_disk(v: &Vm, size: u64) -> Result<()> {
    if v.machine.boot.backend == Backend::Firecracker {
        api(
            v,
            "PATCH",
            "/drives/d0",
            json!({"drive_id":"d0","size_bytes":size}),
        )?;
    } else {
        api(
            v,
            "PUT",
            "/api/v1/vm.resize-disk",
            json!({"id":"d0","desired_size":size}),
        )?;
    }
    Ok(())
}

fn change(v: &mut Vm, slot: &str) -> Result<()> {
    coordination::report(v, Report::Begin(slot.into()))?;
    let tr = v.live.transition.as_ref().context("missing reservation")?;
    let pci = if slot == "disk" {
        resize_disk(v, tr.device.size)?;
        None
    } else if tr.detach {
        detach(v, slot, &tr.device)?;
        None
    } else {
        attach(v, slot, &tr.device)?
    };
    coordination::report(
        v,
        Report::Finish(tr.operation.clone(), DeviceOutcome::Applied(pci)),
    )
}

pub fn disk(v: &mut Vm) -> Result<()> {
    if v.live.devices["disk"].reference == v.machine.targets.disk {
        return Ok(());
    }
    change(v, "disk")
}

pub fn pmems(v: &mut Vm) -> Result<()> {
    for id in v.live.devices.keys().cloned().collect::<Vec<_>>() {
        if let Some(slot) = id.strip_prefix("slot")
            && !v.machine.targets.pmem_links.contains_key(slot)
        {
            change(v, &id)?;
        }
    }
    let slots = v
        .machine
        .targets
        .pmem_links
        .keys()
        .map(|slot| format!("slot{slot}"))
        .collect::<Vec<_>>();
    for id in slots {
        if !v.live.devices.contains_key(&id) {
            change(v, &id)?;
        }
    }
    Ok(())
}

pub fn boot_mib(v: &Vm) -> u64 {
    // Cloud Hypervisor cannot restore virtio-mem with CopyOnWrite.
    // Free page reporting is independent of memory hotplug.
    let memory = v.runtime.memory;
    if v.machine.boot.backend == Backend::CloudHypervisor {
        return memory;
    }
    memory.min(match v.mode() {
        BootMode::Linux | BootMode::Exec => 256,
        BootMode::Initrd | BootMode::Uefi | BootMode::Windows => memory,
    })
}

pub fn actual_mib(v: &Vm) -> Result<u64> {
    let base = boot_mib(v);
    if base == v.runtime.memory {
        return Ok(base);
    }
    let status = api(v, "GET", "/hotplug/memory", Value::Null)?;
    Ok(base
        + status["plugged_size_mib"]
            .as_u64()
            .context("missing plugged size")?)
}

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

pub fn target_mib(v: &Vm) -> u64 {
    match v.machine.targets.memory_mib {
        0 => v.runtime.memory,
        mib => mib.max(boot_mib(v)),
    }
}

fn request_memory(v: &Vm) -> Result<()> {
    let base = boot_mib(v);
    if base != v.runtime.memory {
        api(
            v,
            "PATCH",
            "/hotplug/memory",
            json!({"requested_size_mib": target_mib(v) - base}),
        )?;
    }
    Ok(())
}

// Firecracker accepts the target asynchronously. Never wait for convergence:
// pinned pages can prevent complete unplug, and growth needs guest CPU time.
pub fn apply_memory(v: &mut Vm) -> Result<()> {
    let target = target_mib(v);
    let actual = actual_mib(v)?;
    let mut session = None;
    if actual > target {
        let mut reader = BufReader::new(stream(v, &Guest::OfflineMemory(actual - target))?);
        let prepared = recv::<u64>(&mut reader).context("preparing guest memory for unplug")?;
        if prepared > 0 {
            fault_point!("resize.offline");
        }
        session = Some(reader);
    }
    // Always replace an outstanding request, even if actual already matches.
    request_memory(v)?;
    let observed = actual_mib(v)?;
    // Pinned pages may prevent complete unplug. Disconnect also releases
    // prepared blocks if the resize or supervisor fails.
    if let Some(mut session) = session {
        send(session.get_ref(), &())?;
        ensure!(
            matches!(recv(&mut session)?, Frame::Exit(0)),
            "guest memory cleanup failed"
        );
    }
    v.live.observed.plugged_mib = Some(observed);
    v.runtime.memory_poll = None;
    Ok(())
}

// Use the same ordering for live changes and rollback. Deflate before
// removing RAM and plug new RAM before increasing the balloon.
pub fn update_memory(v: &mut Vm, memory_mib: u64, balloon_mib: u32) -> Result<()> {
    let balloon = v.machine.targets.balloon_mib;
    if balloon < balloon_mib {
        if v.runtime.balloon_pending {
            set_balloon(v)?;
        } else {
            send_balloon(v)?;
        }
    }
    if v.machine.targets.memory_mib != memory_mib
        || (balloon > balloon_mib && v.live.observed.plugged_mib != Some(target_mib(v)))
    {
        apply_memory(v)?;
    }
    if balloon > balloon_mib {
        set_balloon(v)?;
    }
    if balloon != balloon_mib {
        read_balloon(v);
    }
    Ok(())
}

pub fn poll_memory(v: &mut Vm) -> bool {
    if v.live.observed.plugged_mib == Some(target_mib(v))
        || v.runtime
            .memory_poll
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
    {
        return false;
    }
    v.runtime.memory_poll = Some(Instant::now());
    let Ok(actual) = actual_mib(v) else {
        return false;
    };
    v.live.observed.plugged_mib.replace(actual) != Some(actual)
}

fn validate_balloon(mib: u32, memory: u64) -> Result<()> {
    // Virtio expresses the target as a u32 count of 4 KiB pages.
    ensure!(
        mib <= u32::MAX / 256 && u64::from(mib) < memory,
        "invalid balloon target"
    );
    Ok(())
}

pub fn set_balloon(v: &mut Vm) -> Result<()> {
    let mib = v.machine.targets.balloon_mib;
    validate_balloon(mib, target_mib(v))?;
    if mib != 0
        && v.live
            .observed
            .plugged_mib
            .is_some_and(|actual| actual < target_mib(v))
    {
        // Do not inflate against boot RAM. The supervisor retries once
        // hotplug has caught up, even if statistics are unavailable.
        v.runtime.balloon_pending = true;
        return Ok(());
    }
    send_balloon(v)
}

fn send_balloon(v: &mut Vm) -> Result<()> {
    let mib = v.machine.targets.balloon_mib;
    v.runtime.balloon_pending = false;
    v.runtime.balloon_applied = Some(Instant::now());
    match v.machine.boot.backend {
        Backend::Firecracker => api(v, "PATCH", "/balloon", json!({"amount_mib":mib}))?,
        Backend::CloudHypervisor => api(
            v,
            "PUT",
            "/api/v1/vm.resize",
            json!({"desired_balloon":u64::from(mib)<<20}),
        )?,
    };
    Ok(())
}

fn balloon_mib(v: &Vm) -> Option<u32> {
    let get = |path| vmm_request(v, "GET", path, Value::Null).ok();
    let mib = match v.machine.boot.backend {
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

pub fn read_balloon(v: &mut Vm) {
    v.live.observed.balloon_mib = balloon_mib(v);
    v.runtime.balloon_poll = Some(Instant::now());
}

pub fn poll_balloon(v: &mut Vm) -> bool {
    if v.runtime.balloon_pending
        && v.live
            .observed
            .plugged_mib
            .is_some_and(|actual| actual >= target_mib(v))
    {
        v.runtime.balloon_pending = set_balloon(v).is_err();
    }
    let previous = v.live.observed.balloon_mib;
    if (v.machine.targets.balloon_mib == 0
        && previous == Some(0)
        && v.runtime.balloon_poll.is_some())
        || v.runtime
            .balloon_poll
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
    {
        return false;
    }
    read_balloon(v);
    // Give the guest time to recover after deflation. Retry a missed
    // target even if the guest notification was lost.
    if v.live
        .observed
        .balloon_mib
        .is_some_and(|mib| mib != v.machine.targets.balloon_mib)
        && v.runtime
            .balloon_applied
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
    {
        let _ = set_balloon(v);
    }
    previous != v.live.observed.balloon_mib
}

// One gate per boot, independent of the lifetime of the VM supervisor.

pub(super) fn pmem_unit(v: &Vm) -> String {
    format!("pasiv-pmem-{}.service", v.id)
}

fn pmem_command(v: &Vm, cmd: u8) -> Result<[u8; 2]> {
    let mut socket = UnixStream::connect(v.dir().join("pmem.sock"))?;
    socket.write_all(&[cmd])?;
    let mut state = [0; 2];
    socket.read_exact(&mut state)?;
    Ok(state)
}

pub fn pmem_watch(v: &Vm) -> Result<Arc<UnixStream>> {
    let mut s = UnixStream::connect(v.dir().join("pmem.sock"))?;
    s.write_all(b"W")?;
    Ok(Arc::new(s))
}

pub fn pmem_pending(v: &Vm) -> Result<bool> {
    Ok(pmem_command(v, b'?')?[1] == b'?')
}

pub fn pmem_complete(v: &Vm, success: bool) -> Result<()> {
    let result = if success { b'A' } else { b'E' };
    ensure!(
        pmem_command(v, result)?[1] == result,
        "unexpected pmem round"
    );
    Ok(())
}

// Save the last page even for API snapshots. A restored VM may still be
// reading its result. Only the triggering round gets the restored byte.
pub fn pmem_snapshot(v: &Vm, requested: bool) -> Result<[u8; 2]> {
    let mut state = pmem_command(v, b'?')?;
    if requested {
        ensure!(state[1] == b'?', "missing guest request");
        state[1] = b'B';
    } else if state[1] == b'?' {
        state[1] = b'E';
    }
    Ok(state)
}

pub(super) fn pmem_start(v: &Vm, state: Option<&Path>) -> Result<()> {
    let initial = match state {
        Some(dir) => fs::read_to_string(dir.join("pmem"))?,
        None => "-E".into(),
    };
    fs::create_dir(v.dir().join("pmem"))?;
    let mut cmd = exec_unit(&pmem_unit(v));
    cmd.arg(format!("--slice=pasiv-{}.slice", v.id));
    cmd.arg(format!("--working-directory={}", v.dir().display()))
        .arg("--property=UMask=0077")
        .arg("--property=TimeoutStopSec=2s")
        .arg(env::current_exe()?.with_file_name("pasiv-pmem"))
        .arg(initial);
    start_unit(&mut cmd, "starting pmem")?;
    let pidfd = process_fd(unit_pid(&pmem_unit(v))?)?;
    while let Err(e) = pmem_pending(v) {
        if exited(&pidfd, Duration::from_millis(10))? {
            return Err(e).with_context(|| {
                format!("pmem service exited. See journalctl -b -u {}", pmem_unit(v))
            });
        }
    }
    fault_point!("pmem.ready");
    Ok(())
}

pub(super) fn pmem_cleanup(v: &Vm) -> Result<()> {
    use rustix::mount::{UnmountFlags, unmount};
    let path = v.dir().join("pmem");
    match unmount(&path, UnmountFlags::DETACH) {
        Ok(()) | Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => (),
        Err(e) => return Err(e.into()),
    }
    for result in [
        fs::remove_dir(path),
        fs::remove_file(v.dir().join("pmem.sock")),
    ] {
        if let Err(e) = result
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
    }
    Ok(())
}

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
    assert!(poll_memory(&mut v));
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
fn tools_ignore_disk_memory_targets() -> Result<()> {
    for backend in [Backend::Firecracker, Backend::CloudHypervisor] {
        let mut v = Vm::new("tools", Machine::default())?;
        v.machine.boot.backend = backend;
        v.live.observed.active = Some(BootMode::Initrd);
        for requested in [0, 256, 1536] {
            v.machine.targets.memory_mib = requested;
            supervisor::capacity(&mut v)?;
            let host = supervisor::host_capacity()?.1;
            // No VMM socket exists here. Tools must never request hotplug.
            apply_memory(&mut v)?;
            assert_eq!(v.live.observed.plugged_mib, Some(host));
            assert_eq!(target_mib(&v), host);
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
    assert_eq!(target_mib(v), 4098);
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

use super::*;

// The tools initrd needs room for both the compressed archive and its
// expanded filesystem before Linux can load the virtio-mem driver.
pub fn boot_mib(v: &Vm) -> u64 {
    // Cloud Hypervisor cannot restore virtio-mem with CopyOnWrite.
    // Free page reporting is independent of memory hotplug.
    let memory = v.live.memory;
    if v.machine.backend == Backend::CloudHypervisor {
        return memory;
    }
    memory.min(match v.mode() {
        BootMode::Initrd => 512,
        BootMode::Exec | BootMode::Container | BootMode::Systemd => 256,
        BootMode::Uefi | BootMode::Windows => memory,
    })
}

pub fn actual_mib(v: &Vm) -> Result<u64> {
    let base = boot_mib(v);
    if base == v.live.memory {
        return Ok(base);
    }
    let status = api(v, "GET", "/hotplug/memory", Value::Null)?;
    Ok(base
        + status["plugged_size_mib"]
            .as_u64()
            .context("missing plugged size")?)
}

pub fn validate(machine: &Machine, capacity: u64) -> Result<()> {
    let mib = machine.memory_mib;
    if mib == 0 {
        return validate_balloon(machine.balloon_mib, capacity);
    }
    ensure!(
        (256..=capacity).contains(&mib),
        "memory target outside host or boot limits"
    );
    ensure!(
        machine.backend != Backend::Firecracker || mib.is_multiple_of(2),
        "Firecracker memory must be a multiple of 2 MiB"
    );
    validate_balloon(machine.balloon_mib, mib)
}

pub fn target_mib(v: &Vm) -> u64 {
    match v.machine.memory_mib {
        0 => v.live.memory,
        mib => mib.max(boot_mib(v)),
    }
}

pub(super) fn request(v: &Vm) -> Result<()> {
    let base = boot_mib(v);
    if base != v.live.memory {
        api(
            v,
            "PATCH",
            "/hotplug/memory",
            json!({"requested_size_mib": target_mib(v) - base}),
        )?;
    }
    Ok(())
}

pub fn apply(v: &mut Vm) -> Result<()> {
    let target = target_mib(v);
    let mut actual = actual_mib(v)?;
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
    request(v)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut progress = Instant::now();
    while actual != target
        && Instant::now() < deadline
        && progress.elapsed() < Duration::from_secs(2)
    {
        thread::sleep(Duration::from_millis(100));
        let next = actual_mib(v)?;
        if next.abs_diff(target) < actual.abs_diff(target) {
            progress = Instant::now();
        }
        actual = next;
    }
    // Pinned pages may prevent complete unplug. Disconnect also releases
    // prepared blocks if the resize or supervisor fails.
    if let Some(mut session) = session {
        send(session.get_ref(), &())?;
        ensure!(
            matches!(recv(&mut session)?, Frame::Exit(0)),
            "guest memory cleanup failed"
        );
    }
    v.live.plugged_mib = Some(actual);
    v.live.memory_poll = Some(Instant::now());
    Ok(())
}

// Use the same ordering for live changes and rollback. Deflate before
// removing RAM and plug new RAM before increasing the balloon.
pub fn update(v: &mut Vm, from: &Machine) -> Result<()> {
    let balloon = v.machine.balloon_mib;
    if balloon < from.balloon_mib {
        set_balloon(v)?;
    }
    if v.machine.memory_mib != from.memory_mib {
        apply(v)?;
    }
    if balloon > from.balloon_mib {
        set_balloon(v)?;
    }
    if balloon != from.balloon_mib {
        read_balloon(v);
    }
    Ok(())
}

pub fn poll(v: &mut Vm) -> bool {
    if v.live.plugged_mib == Some(target_mib(v))
        || v.live
            .memory_poll
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
    {
        return false;
    }
    v.live.memory_poll = Some(Instant::now());
    let Ok(actual) = actual_mib(v) else {
        return false;
    };
    v.live.plugged_mib.replace(actual) != Some(actual)
}

pub fn validate_balloon(mib: u32, memory: u64) -> Result<()> {
    // Virtio expresses the target as a u32 count of 4 KiB pages.
    ensure!(
        mib <= u32::MAX / 256 && u64::from(mib) < memory,
        "invalid balloon target"
    );
    Ok(())
}

pub fn set_balloon(v: &mut Vm) -> Result<()> {
    let mib = v.machine.balloon_mib;
    validate_balloon(mib, target_mib(v))?;
    v.live.balloon_applied = Some(Instant::now());
    match v.machine.backend {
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
    let mib = match v.machine.backend {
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
    v.live.balloon_mib = balloon_mib(v);
    v.live.balloon_poll = Some(Instant::now());
}

pub fn poll_balloon(v: &mut Vm) -> bool {
    let previous = v.live.balloon_mib;
    if (v.machine.balloon_mib == 0 && previous == Some(0) && v.live.balloon_poll.is_some())
        || v.live
            .balloon_poll
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
    {
        return false;
    }
    read_balloon(v);
    // Give the guest time to recover after deflation. Retry a missed
    // target even if the guest notification was lost.
    if v.live
        .balloon_mib
        .is_some_and(|mib| mib != v.machine.balloon_mib)
        && v.live
            .balloon_applied
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
    {
        let _ = set_balloon(v);
    }
    previous != v.live.balloon_mib
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balloon_limits() {
        assert!(validate_balloon(0, 1024).is_ok());
        assert!(validate_balloon(1023, 1024).is_ok());
        assert!(validate_balloon(1024, 1024).is_err());
        assert!(validate_balloon(1 << 24, 1 << 25).is_err());
    }

    #[test]
    fn memory_limits() {
        let mut pod = Pod::default();
        pod.append_vm(1, Machine::default()).unwrap();
        let v = &mut pod.vms[0];
        v.live.memory = 4098;
        assert_eq!(target_mib(v), 4098);
        v.machine.memory_mib = 256;
        assert_eq!(target_mib(v), 256);
        v.live.active = Some(BootMode::Initrd);
        assert_eq!(target_mib(v), 512);
        for mib in [1, 254, 513, 4100] {
            v.machine.memory_mib = mib;
            assert!(validate(&v.machine, v.live.memory).is_err());
        }
        v.machine.memory_mib = 512;
        v.machine.balloon_mib = 512;
        assert!(validate(&v.machine, v.live.memory).is_err());
        v.machine.balloon_mib = 511;
        assert!(validate(&v.machine, v.live.memory).is_ok());
    }
}

use super::*;

// The tools initrd needs room for both the compressed archive and its
// expanded filesystem before Linux can load the virtio-mem driver.
pub fn boot_mib(v: &Vm) -> u64 {
    let memory = v.live.memory;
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
    match v.machine.backend {
        Backend::Firecracker => {
            let status = api(v, "GET", "/hotplug/memory", Value::Null)?;
            Ok(base
                + status["plugged_size_mib"]
                    .as_u64()
                    .context("missing plugged size")?)
        }
        Backend::CloudHypervisor => {
            let info = api(v, "GET", "/api/v1/vm.info", Value::Null)?;
            Ok(info["memory_actual_size"]
                .as_u64()
                .context("missing memory size")?
                >> 20)
        }
    }
}

fn resize(v: &Vm, mib: u64) -> Result<()> {
    let base = boot_mib(v);
    if base == v.live.memory {
        return Ok(());
    }
    match v.machine.backend {
        Backend::Firecracker => api(
            v,
            "PATCH",
            "/hotplug/memory",
            json!({"requested_size_mib": mib-base}),
        )?,
        Backend::CloudHypervisor => api(
            v,
            "PUT",
            "/api/v1/vm.resize",
            json!({"desired_ram": mib<<20}),
        )?,
    };
    Ok(())
}

pub fn expand(v: &Vm) -> Result<()> {
    // Cloud Hypervisor rejects a repeated target, including while Linux
    // is still working toward it after a supervisor restart.
    let memory = v.live.memory;
    if v.machine.backend == Backend::CloudHypervisor && boot_mib(v) < memory {
        let info = api(v, "GET", "/api/v1/vm.info", Value::Null)?;
        if info["config"]["memory"]["hotplugged_size"].as_u64()
            == Some((memory - boot_mib(v)) << 20)
        {
            return Ok(());
        }
    }
    resize(v, memory)
}

fn target_mib(stats: &str, actual: u64, base: u64) -> Option<u64> {
    let mib = |key| {
        let mut fields = stats
            .lines()
            .find_map(|line| line.strip_prefix(key))?
            .split_whitespace();
        let kib = fields.next()?.parse::<u64>().ok()?;
        (fields.next()? == "kB").then_some(kib / 1024)
    };
    let total = mib("MemTotal:")?;
    let available = mib("MemAvailable:")?;
    if available > total || total > actual {
        return None;
    }
    // Leave room for allocations racing the snapshot and page migration.
    // Reclaim whole Linux memory blocks to favor complete slot removal.
    let reserve = 128.max((total - available) / 4);
    let reclaim = available.saturating_sub(reserve);
    let target = base.max(actual.saturating_sub(reclaim).next_multiple_of(128));
    (target < actual).then_some(target)
}

// Request all reductions before waiting so guests can reclaim in parallel.
pub fn compact<'a>(vms: impl Iterator<Item = &'a Vm>) -> Result<()> {
    let mut pending = Vec::new();
    let mut sessions = Vec::new();
    for v in vms {
        let base = boot_mib(v);
        if base == v.live.memory {
            continue;
        }
        let actual = actual_mib(v)?;
        let stats = guest(v, Guest::Metrics)?;
        if let Some(target) = target_mib(&stats, actual, base) {
            let mut session = BufReader::new(stream(v, &Guest::OfflineMemory(actual - target))?);
            let prepared =
                recv::<u64>(&mut session).context("preparing guest memory for unplug")?;
            sessions.push(session);
            if prepared > 0 {
                fault_point!("snapshot.offline");
            }
            resize(v, target)?;
            pending.push((v, target, actual, Instant::now()));
        }
    }

    // Pinned pages may prevent reaching the target. Accept partial progress
    // if reclamation stalls, and bound total waiting even for large guests.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !pending.is_empty() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
        for i in (0..pending.len()).rev() {
            let (v, target, previous, progress) = &mut pending[i];
            let actual = actual_mib(v)?;
            if actual < *previous {
                *previous = actual;
                *progress = Instant::now();
            }
            if actual <= *target || progress.elapsed() >= Duration::from_secs(2) {
                pending.swap_remove(i);
            }
        }
    }
    // Finish guest cleanup before pausing. Dropping a session on error also
    // releases any prepared blocks that the VMM did not unplug.
    for mut session in sessions {
        send(session.get_ref(), &())?;
        ensure!(
            matches!(recv(&mut session)?, Frame::Exit(0)),
            "guest memory cleanup failed"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compaction_preserves_headroom_and_rounds_up() {
        let target = |available: u64| {
            target_mib(
                &format!(
                    "MemTotal: 4194304 kB\nMemAvailable: {} kB\n",
                    available * 1024
                ),
                4170,
                512,
            )
        };
        // 2 GiB in use, 512 MiB reserve, plus 74 MiB outside MemTotal.
        assert_eq!(target(2048), Some(2688));
        assert_eq!(target(4096), Some(512));
        assert_eq!(target(512), None);
        assert_eq!(target(4097), None);
        assert_eq!(target_mib("MemFree: 4096 kB", 4170, 512), None);
    }
}

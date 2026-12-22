use super::*;
pub fn disk_usage(dir: &Path) -> Result<u64> {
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
        if meta.is_file() && !matches!(name, "block" | "block.next") {
            total += meta.blocks() * 512;
        } else if meta.is_dir() && (name.starts_with("checkpoint-") || name == "state") {
            total += disk_usage(&entry.path())?;
        }
    }
    Ok(total)
}
pub fn namespace(machines: &[Vm]) -> Result<Value> {
    let mut running = 0;
    let mut disk_bytes = 0;
    for v in machines {
        running += usize::from(v.live.observed.running);
        disk_bytes += disk_usage(&v.dir())?;
    }
    Ok(json!({"vms": machines.len(), "running_vms": running, "disk_bytes": disk_bytes}))
}
pub fn sample(v: &Vm) -> Result<Value> {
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
    if v.state == "paused" && !v.mode().firmware() {
        missing.push("untrusted_guest".into());
    } else if !v.mode().firmware() {
        match runtime::guest(v, Guest::Metrics) {
            Ok(s) => data["untrusted_guest"] = json!(s),
            Err(_) => missing.push("untrusted_guest".into()),
        }
    }
    data["actual_bytes"] = json!(runtime::memory::actual_mib(v)? << 20);
    data["missing"] = json!(missing);
    data["stale"] = json!(start.elapsed() > Duration::from_secs(2));
    Ok(data)
}

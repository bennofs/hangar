use super::*;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn offline(root: &Path, budget_mib: u64) -> Result<Vec<PathBuf>> {
    let size = fs::read_to_string(root.join("block_size_bytes"))?;
    let block = u64::from_str_radix(size.trim(), 16)?;
    ensure!(block > 0, "invalid memory block size");
    let limit = (budget_mib << 20) / block;
    let mut ids: Vec<u64> = fs::read_dir(root)?
        .flatten()
        .filter_map(|entry| {
            entry
                .file_name()
                .to_str()?
                .strip_prefix("memory")?
                .parse()
                .ok()
        })
        .collect();
    ids.sort_unstable_by(|a, b| b.cmp(a));
    let mut states = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    for id in ids {
        if states.len() as u64 >= limit || Instant::now() >= deadline {
            break;
        }
        let dir = root.join(format!("memory{id}"));
        let state = dir.join("state");
        // Only movable blocks belonging to online memory are candidates.
        // Leave boot memory and blocks already offline alone.
        if fs::read_to_string(&state).is_ok_and(|s| s.trim() == "online")
            && fs::read_to_string(dir.join("valid_zones")).is_ok_and(|s| s.trim() == "Movable")
            && fs::write(&state, "offline").is_ok()
        {
            states.push(state);
        }
    }
    Ok(states)
}

fn restore(states: Vec<PathBuf>) -> Result<()> {
    let mut failure = None;
    for state in states {
        // Unplugged blocks disappear. Linux will online them on replug.
        let result = fs::read_to_string(&state).and_then(|status| {
            if status.trim() == "offline" {
                fs::write(&state, "online_movable")?;
            }
            Ok(())
        });
        if let Err(e) = result
            && e.kind() != std::io::ErrorKind::NotFound
        {
            failure = Some(e);
        }
    }
    if let Some(e) = failure {
        return Err(e.into());
    }
    Ok(())
}

pub fn prepare(s: &UnixStream, r: &mut BufReader<UnixStream>, budget_mib: u64) -> Result<()> {
    // The host can still resize normally if the guest lacks the sysfs interface.
    let states = offline(Path::new("/sys/devices/system/memory"), budget_mib).unwrap_or_default();
    // Keep ownership of the offline blocks until the host finishes resizing.
    // Disconnect (including supervisor death) must run the same cleanup.
    let result = send(s, &states.len()).and_then(|_| recv::<()>(r));
    restore(states)?;
    result
}

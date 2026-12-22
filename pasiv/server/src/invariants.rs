#![cfg(feature = "fault-injection")]

//! Read persisted state independently of the broker, before a retry can repair it.
use super::*;

pub fn check() -> Result<()> {
    ensure!(
        env::var_os("PASIV_TEST_ROOT").is_some(),
        "missing test root"
    );
    let mut c = db()?;
    let t = c.transaction()?;
    let integrity: String = t.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    ensure!(integrity == "ok", "{integrity}");
    for table in ["pragma_foreign_key_check", "storage_journal"] {
        let count: i64 = t.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        ensure!(count == 0, "{count} unexpected rows in {table}");
    }
    let mut expected = BTreeSet::new();
    let mut resources = Vec::new();
    let mut leases = BTreeSet::new();
    for v in &all_vms(&t)? {
        v.validate()?;
        ensure!(
            matches!(v.state.as_str(), "running" | "stopped" | "paused"),
            "{} in {}",
            v.id,
            v.state
        );
        ensure!(expected.insert(v.dir()), "shared storage for {}", v.id);
        let files = volumes::files(&v.dir())?;
        ensure!(
            files.keys().eq(v.machine.volumes.keys()),
            "wrong volume set for {}",
            v.id
        );
        for (name, volume) in &v.machine.volumes {
            ensure!(
                volume.size_bytes.is_none_or(|size| size == files[name]),
                "wrong size for {name}"
            );
        }
        ensure!(
            (v.machine.uplink != Access::None) == v.lease.is_some(),
            "invalid uplink {}",
            v.id
        );
        if let Some(l) = v.lease {
            leases.insert((v.id.clone(), l.guest.to_string(), l.subnet.to_string()));
        }
        for slot in &v.checkpoints {
            ensure!(
                slot.dir(v).is_dir() && (slot.mode.is_none() || slot.dir(v).join("state").is_dir()),
                "missing checkpoint for {}",
                v.id
            );
        }
        let running = matches!(v.state.as_str(), "running" | "paused");
        ensure!(
            v.live.observed.running == running,
            "unexpected VM status for {}",
            v.id
        );
        ensure!(
            (runtime::pid(v)? != 0) == running,
            "unexpected VMM state for {}",
            v.id
        );
        ensure!(
            Path::new("/run/netns").join(v.iface()).exists() == running,
            "unexpected network namespace for {}",
            v.id
        );
        resources.push(v.resource());
    }
    let actual = t
        .prepare("SELECT vm,guest,subnet FROM leases")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<BTreeSet<(String, String, String)>>>()?;
    ensure!(leases == actual, "lease mismatch: {leases:?} vs {actual:?}");
    let mut dirs = BTreeSet::new();
    for entry in fs::read_dir(root())? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.file_name() != "templates" {
            dirs.insert(entry.path());
        }
    }
    ensure!(
        dirs == expected,
        "storage mismatch: {dirs:?} vs {expected:?}"
    );
    println!("{}", serde_json::to_string(&resources)?);
    Ok(())
}

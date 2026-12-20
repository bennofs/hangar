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
    for table in ["pragma_foreign_key_check", "storage_journal", "moving"] {
        let count: i64 = t.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        ensure!(count == 0, "{count} unexpected rows in {table}");
    }
    let mut expected = BTreeSet::new();
    let mut resources = Vec::new();
    let mut leases = BTreeSet::new();
    for p in all_pods(&t)? {
        p.validate()?;
        ensure!(
            matches!(p.state.as_str(), "running" | "stopped"),
            "{} in {}",
            p.id,
            p.state
        );
        for (i, v) in p.vms.iter().enumerate() {
            ensure!(v.index == i && v.pod == p.id, "invalid member {}", v.id);
            ensure!(expected.insert(v.dir()), "shared storage for {}", v.id);
            ensure!(v.dir().join("disk").is_file(), "missing disk for {}", v.id);
            ensure!(
                v.machine.uplink == v.lease.is_some(),
                "invalid uplink {}",
                v.id
            );
            if let Some(l) = v.lease {
                leases.insert((p.id.clone(), l.guest.to_string(), l.subnet.to_string()));
            }
            if let Some(slot) = v.checkpoint {
                ensure!(
                    slot.dir(v).join("disk").is_file(),
                    "missing checkpoint for {}",
                    v.id
                );
            }
            let running = p.state == "running";
            ensure!(
                v.live.running == running,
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
        }
        resources.push(p.resource());
    }
    let actual = t
        .prepare("SELECT pod,guest,subnet FROM leases")?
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

//! Failure injection and consistency checks for the fault suite.
macro_rules! fault_point {
    ($name:literal) => {
        #[cfg(feature = "fault-injection")]
        $crate::faults::fault_point($name, true)?;
    };
    ($name:literal, $on_error:expr) => {
        #[cfg(feature = "fault-injection")]
        if $crate::faults::fault_point($name, false).is_err() {
            $on_error
        }
    };
}

#[cfg(feature = "fault-injection")]
use super::*;

#[cfg(feature = "fault-injection")]
pub fn fault_point(name: &str, trace: bool) -> Result<()> {
    if cfg!(test) && env::var_os("PASIV_TEST_ROOT").is_none() {
        return Ok(());
    }
    // A trace exists only during a successful discovery request. Background
    // monitor hooks (the two-argument macro) run independently of requests.
    if trace {
        match File::options().append(true).open(root().join("trace")) {
            Ok(mut f) => f.write_all(format!("{name}\n").as_bytes())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    inject_fault(&root().join("fault"), name)
}

#[cfg(all(feature = "fault-injection", not(test)))]
pub fn test_root() -> Option<PathBuf> {
    env::var_os("PASIV_TEST_ROOT").map(PathBuf::from)
}

#[cfg(feature = "fault-injection")]
pub fn socket(default: PathBuf) -> PathBuf {
    env::var_os("PASIV_TEST_SOCKET")
        .map(PathBuf::from)
        .unwrap_or(default)
}

#[cfg(feature = "fault-injection")]
pub fn hold(path: PathBuf) -> Result<()> {
    if let Ok(gate) = File::open(path) {
        gate.lock_shared()?;
    }
    Ok(())
}

#[cfg(feature = "fault-injection")]
pub fn supervisor_env(command: &mut Command) {
    if env::var_os("PASIV_TEST_ROOT").is_some() {
        command.arg("--setenv=PASIV_TEST_ROOT");
        for key in ["PASIV_TEST_TABLE", "PASIV_TEST_MEMORY_MIB"] {
            if env::var_os(key).is_some() {
                command.arg(format!("--setenv={key}"));
            }
        }
    }
}

#[cfg(feature = "fault-injection")]
pub fn memory_limit(memory: u64) -> Result<u64> {
    match env::var("PASIV_TEST_MEMORY_MIB") {
        Ok(limit) => Ok(memory.min(limit.parse()?)),
        Err(_) => Ok(memory),
    }
}

#[cfg(feature = "fault-injection")]
pub fn network_rules(host: bool, rules: &str) -> Result<String> {
    let rules = if host && let Ok(table) = env::var("PASIV_TEST_TABLE") {
        ensure!(
            table
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "invalid test table"
        );
        rules
            .replace("inet pasiv", &format!("inet {table}"))
            .replace(r#"iifname "pz*" oifname != "pz*" masquerade"#, "")
    } else {
        rules.to_owned()
    };
    Ok(rules)
}

#[cfg(feature = "fault-injection")]
/// Read persisted state independently of the broker before a retry can repair it.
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
            matches!(v.state, State::Running | State::Stopped | State::Paused),
            "{} in {:?}",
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
            (v.machine.targets.uplink != Access::None) == v.lease.is_some(),
            "invalid uplink {}",
            v.id
        );
        if let Some(l) = v.lease {
            leases.insert((v.id.clone(), l.guest.to_string()));
        }
        for slot in &v.checkpoints {
            ensure!(
                slot.dir(v).is_dir() && (slot.mode.is_none() || slot.dir(v).join("state").is_dir()),
                "missing checkpoint for {}",
                v.id
            );
        }
        let running = matches!(v.state, State::Running | State::Paused);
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
        .prepare("SELECT vm,guest FROM leases")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<BTreeSet<(String, String)>>>()?;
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

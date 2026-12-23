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
pub(super) use enabled::*;

#[cfg(feature = "fault-injection")]
mod enabled {
    use crate::{Access, State, Vm, catalog, root, runtime, storage_root, volumes};
    use anyhow::{Context, Result, ensure};
    use pasiv_guest::inject_fault;
    use rusqlite::Connection;
    use std::collections::BTreeSet;
    use std::fs::File;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::{env, fs, io};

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

    pub fn hold(path: PathBuf) -> Result<()> {
        match File::open(&path) {
            Ok(gate) => gate.lock_shared()?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => {
                return Err(err).with_context(|| format!("opening gate {}", path.display()));
            }
        }
        Ok(())
    }

    /// Read persisted state independently of the broker before a retry can repair it.
    pub fn check() -> Result<()> {
        ensure!(
            env::var_os("PASIV_TEST_ROOT").is_some(),
            "missing test root"
        );
        let mut conn = catalog::db()?;
        let tx = conn.transaction()?;
        check_database(&tx)?;
        let mut expected = BTreeSet::new();
        let mut resources = Vec::new();
        let mut leases = BTreeSet::new();
        for vm in &catalog::all_vms(&tx)? {
            check_vm(vm)?;
            ensure!(expected.insert(vm.dir()), "shared storage for {}", vm.id);
            if let Some(lease) = vm.lease {
                leases.insert((vm.id.clone(), lease.guest.to_string()));
            }
            resources.push(vm.resource());
        }
        check_leases(&tx, leases)?;
        check_storage(expected)?;
        println!("{}", serde_json::to_string(&resources)?);
        Ok(())
    }

    fn check_database(tx: &Connection) -> Result<()> {
        let integrity: String = tx.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        ensure!(integrity == "ok", "{integrity}");
        for table in ["pragma_foreign_key_check", "storage_journal"] {
            let count: i64 =
                tx.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
            ensure!(count == 0, "{count} unexpected rows in {table}");
        }
        Ok(())
    }

    fn check_vm(vm: &Vm) -> Result<()> {
        vm.validate()?;
        ensure!(
            matches!(vm.state, State::Running | State::Stopped | State::Paused),
            "{} in {:?}",
            vm.id,
            vm.state
        );
        let files = volumes::files(&vm.dir())?;
        ensure!(
            files.keys().eq(vm.machine.volumes.keys()),
            "wrong volume set for {}",
            vm.id
        );
        for (name, volume) in &vm.machine.volumes {
            ensure!(
                volume.size_bytes.is_none_or(|size| size == files[name]),
                "wrong size for {name}"
            );
        }
        ensure!(
            (vm.machine.targets.uplink != Access::None) == vm.lease.is_some(),
            "invalid uplink {}",
            vm.id
        );
        for slot in &vm.checkpoints {
            ensure!(
                slot.dir(vm).is_dir()
                    && (slot.mode.is_none() || slot.dir(vm).join("state").is_dir()),
                "missing checkpoint for {}",
                vm.id
            );
        }
        let running = matches!(vm.state, State::Running | State::Paused);
        ensure!(
            (runtime::pid(vm)? != 0) == running,
            "unexpected VMM state for {}",
            vm.id
        );
        ensure!(
            Path::new("/run/netns").join(vm.iface()).exists() == running,
            "unexpected network namespace for {}",
            vm.id
        );
        Ok(())
    }

    fn check_leases(tx: &Connection, leases: BTreeSet<(String, String)>) -> Result<()> {
        let actual = tx
            .prepare("SELECT vm,guest FROM leases")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<BTreeSet<(String, String)>>>()?;
        ensure!(leases == actual, "lease mismatch: {leases:?} vs {actual:?}");
        Ok(())
    }

    fn check_storage(expected: BTreeSet<PathBuf>) -> Result<()> {
        let mut dirs = BTreeSet::new();
        for entry in fs::read_dir(storage_root())? {
            let entry = entry?;
            if entry.file_type()?.is_dir() && entry.file_name() != "templates" {
                dirs.insert(entry.path());
            }
        }
        ensure!(
            dirs == expected,
            "storage mismatch: {dirs:?} vs {expected:?}"
        );
        Ok(())
    }

    #[cfg(not(test))]
    pub fn test_root() -> Option<PathBuf> {
        env::var_os("PASIV_TEST_ROOT").map(PathBuf::from)
    }

    pub fn socket(default: PathBuf) -> PathBuf {
        env::var_os("PASIV_TEST_SOCKET")
            .map(PathBuf::from)
            .unwrap_or(default)
    }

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

    pub fn memory_limit(memory: u64) -> Result<u64> {
        match env::var("PASIV_TEST_MEMORY_MIB") {
            Ok(limit) => Ok(memory.min(limit.parse()?)),
            Err(env::VarError::NotPresent) => Ok(memory),
            Err(err) => Err(err).context("reading PASIV_TEST_MEMORY_MIB"),
        }
    }

    pub fn network_rules(host: bool, rules: &str) -> Result<String> {
        let rules = if host && let Some(table) = env::var_os("PASIV_TEST_TABLE") {
            let table = table.to_str().context("invalid test table")?;
            ensure!(
                !table.is_empty()
                    && table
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
}

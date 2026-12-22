//! Only the broker changes CPU policy. Systemd owns the units, but emergency
//! operations need neither a system bus round trip nor a supervisor RPC.
use super::*;
use std::os::fd::AsRawFd;

fn slice(v: &Vm) -> PathBuf {
    Path::new("/sys/fs/cgroup/pasiv.slice").join(format!("pasiv-{}.slice", v.id))
}

// Pin this boot's leaf before touching it. A restarted VM has the same
// systemd name but a new cgroup. Never signal a PID or reopen by unit name.
fn workload(v: &Vm) -> Result<File> {
    let dir = File::open(slice(v).join(v.unit()))?;
    ensure!(
        dir.metadata()?.ino() == v.live.observed.cgroup,
        "VM boot changed"
    );
    Ok(dir)
}

fn at(dir: &File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()))
}

pub fn launched(v: &mut Vm) -> Result<()> {
    v.live.observed.cgroup = fs::metadata(slice(v).join(v.unit()))?.ino();
    v.cpu_weight = cpu_weight(&db()?, &v.id)?;
    // The guest must finish its boot handshake before we can freeze it.
    if v.cpu_weight != 0 {
        apply(v)?;
    }
    Ok(())
}

pub fn frozen(v: &Vm) -> Result<bool> {
    Ok(fs::read_to_string(at(&workload(v)?, "cgroup.freeze"))?.trim() == "1")
}

pub fn apply(v: &Vm) -> Result<()> {
    let leaf = workload(v)?;
    if v.cpu_weight != 0 {
        fs::write(at(&leaf, "../cpu.weight"), v.cpu_weight.to_string())?;
    }
    fs::write(
        at(&leaf, "cgroup.freeze"),
        if v.cpu_weight == 0 { "1" } else { "0" },
    )?;
    Ok(())
}

pub fn reconcile(c: &mut Connection, v: &Vm) -> Result<()> {
    let t = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let current = load(&t, &v.namespace, &v.id)?;
    if current.live.observed.running
        && matches!(current.state.as_str(), "running" | "paused" | "stopping")
    {
        apply(&current)?;
    }
    Ok(())
}

fn restart_supervisor(id: &str) -> Result<()> {
    let path = format!("/sys/fs/cgroup/pasiv.slice/pasiv-supervisor-{id}.service/cgroup.kill");
    fs::write(path, "1")?;
    Ok(())
}

pub fn kill(c: &mut Connection, ns: &str, id: &str) -> Result<Value> {
    c.busy_timeout(Duration::from_millis(100))?;
    let v = load(c, ns, id)?;
    if matches!(v.state.as_str(), "starting" | "restoring") {
        // A boot can be waiting on a template lock or helper before there
        // is a VMM. Serialize cancellation with publication either way.
        let t = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut current = load(&t, ns, id)?;
        ensure!(
            current.state == v.state && current.live.boot_id == v.live.boot_id,
            "VM boot changed"
        );
        match fs::write(
            slice(&current).join(current.unit()).join("cgroup.kill"),
            "1",
        ) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        restart_supervisor(&v.id)?;
        // A boot completion may already be waiting on this transaction.
        // Fence the old reporter without releasing any of its pins.
        current.live.boot_id = random(12)?;
        t.execute(
            "UPDATE vms SET status=? WHERE id=?",
            params![vm_status(&current)?, id],
        )?;
        event(&t, ns, &current.resource())?;
        t.commit()?;
        coordination::wake(id);
        return Ok(current.resource());
    }
    ensure!(
        v.live.observed.running && matches!(v.state.as_str(), "running" | "paused" | "stopping"),
        "not running"
    );
    let leaf = match workload(&v) {
        Ok(leaf) => Some(leaf),
        // A previous kill may have lost its recovery worker on broker
        // restart. A repeat request can still rescue a stuck supervisor.
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            None
        }
        Err(e) => return Err(e),
    };
    if let Some(dir) = &leaf {
        fs::write(at(dir, "cgroup.kill"), "1")?;
    }
    schedule_recovery(&v, leaf)?;
    Ok(v.resource())
}

struct Recovery {
    id: String,
    cgroup: u64,
    due: Instant,
    // Pin the leaf until the identity check so its inode cannot be reused.
    _leaf: Option<File>,
}

static PENDING: Mutex<VecDeque<Recovery>> = Mutex::new(VecDeque::new());

fn schedule_recovery(v: &Vm, leaf: Option<File>) -> Result<()> {
    let mut pending = PENDING.lock().unwrap();
    if pending
        .iter()
        .any(|r| r.id == v.id && r.cgroup == v.live.observed.cgroup)
    {
        return Ok(());
    }
    // One worker per nonempty queue. Repeated kills cannot create more
    // threads or postpone the first check for this boot.
    if pending.is_empty() {
        thread::Builder::new().spawn(recovery_worker)?;
    }
    pending.push_back(Recovery {
        id: v.id.clone(),
        cgroup: v.live.observed.cgroup,
        due: Instant::now() + Duration::from_secs(1),
        _leaf: leaf,
    });
    Ok(())
}

fn recovery_worker() {
    loop {
        let (id, cgroup, due) = {
            let pending = PENDING.lock().unwrap();
            let Some(r) = pending.front() else { return };
            (r.id.clone(), r.cgroup, r.due)
        };
        thread::sleep(due.saturating_duration_since(Instant::now()));
        if let Err(e) = recover_killed(&id, cgroup) {
            eprintln!("recovering killed VM {id}: {e:#}");
        }
        let mut pending = PENDING.lock().unwrap();
        pending.pop_front();
        if pending.is_empty() {
            return;
        }
    }
}

fn recover_killed(id: &str, cgroup: u64) -> Result<()> {
    let mut c = db()?;

    // Restart a wedged supervisor through Restart=on-failure. Serialize the
    // final identity check with lifecycle publication so a newer boot cannot
    // be interrupted. Recovery cleans up the now absent VMM.
    let t = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if let Some(current) = global_vm(&t, id)?
        && current.live.observed.cgroup == cgroup
        && current.live.observed.running
        && matches!(current.state.as_str(), "running" | "paused" | "stopping")
    {
        restart_supervisor(id)?;
    }
    Ok(())
}

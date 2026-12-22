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
    ensure!(dir.metadata()?.ino() == v.live.cgroup, "VM boot changed");
    Ok(dir)
}

fn at(dir: &File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()))
}

pub fn launched(v: &mut Vm) -> Result<()> {
    v.live.cgroup = fs::metadata(slice(v).join(v.unit()))?.ino();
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
    if current.live.running && matches!(current.state.as_str(), "running" | "paused" | "stopping") {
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
        // This VMM already exists but its inode isn't in the catalog until
        // the guest handshake finishes. Pin it before checking publication
        // under the writer lock. Recovery rolls back the interrupted boot.
        let leaf = File::open(slice(&v).join(v.unit())).context("VMM not launched yet")?;
        let t = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current = load(&t, ns, id)?;
        ensure!(current.state == v.state, "VM boot changed");
        fs::write(at(&leaf, "cgroup.kill"), "1")?;
        restart_supervisor(&v.id)?;
        return Ok(current.resource());
    }
    ensure!(
        v.live.running && matches!(v.state.as_str(), "running" | "paused" | "stopping"),
        "not running"
    );
    fs::write(at(&workload(&v)?, "cgroup.kill"), "1")?;

    // A healthy supervisor observes its pidfd and finishes cleanup, including
    // outstanding graceful-stop replies. Bound the wait even under pressure.
    let start = Instant::now();
    loop {
        thread::sleep(Duration::from_millis(25));
        let current = load(c, ns, id)?;
        if current.live.cgroup != v.live.cgroup || current.state == "stopped" {
            return Ok(current.resource());
        }
        if start.elapsed() >= Duration::from_secs(1) {
            break;
        }
    }

    // Restart a wedged supervisor through Restart=on-failure. Serialize the
    // final identity check with lifecycle publication so a newer boot cannot
    // be interrupted. Recovery cleans up the now absent VMM.
    let t = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let current = load(&t, ns, id)?;
    if current.live.cgroup == v.live.cgroup
        && current.live.running
        && matches!(current.state.as_str(), "running" | "paused" | "stopping")
    {
        if let Err(e) = restart_supervisor(&v.id) {
            eprintln!("restarting supervisor {id}: {e}");
        }
    }
    Ok(current.resource())
}

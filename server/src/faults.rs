//! Test-only checkpoints enabled with the `fault-injection` feature.
//! Each checkpoint fires once per request. The controller directory lives
//! outside the store so a full filesystem cannot hide a hit.
use super::*;
use std::sync::OnceLock;

static CONTROLLER: OnceLock<PathBuf> = OnceLock::new();

pub fn ready() -> Result<()> {
    let dir =
        PathBuf::from(env::var_os("PASIV_FAULT_DIR").context("test broker needs PASIV_FAULT_DIR")?);
    ensure!(
        dir.is_absolute() && dir.metadata()?.uid() == 0 && dir.metadata()?.mode() & 0o077 == 0,
        "expected private root-owned fault directory"
    );
    fs::write(dir.join("ready"), std::process::id().to_string())?;
    CONTROLLER
        .set(dir)
        .expect("fault controller already initialized");
    Ok(())
}

pub fn hit(phase: &str) -> Result<()> {
    // Standalone unit tests never start a broker or install a controller.
    CONTROLLER.get().map_or(Ok(()), |dir| trigger(dir, phase))
}

// Match Command::output, but also cover the window in which systemd-run
// can outlive the requesting broker. Reap the child on nonfatal faults.
pub fn start_unit(cmd: &mut Command) -> Result<()> {
    use std::process::Stdio;
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let result = hit("unit.submitted");
    let output = child.wait_with_output()?;
    result?;
    check_output(&cmd.get_program().to_string_lossy(), &output)
}

fn trigger(dir: &Path, phase: &str) -> Result<()> {
    // Serialize the trace and claim a request in the same order. Keep the
    // request open while counting so a replacement cannot reuse its inode.
    static COUNTER: Mutex<Option<(File, usize)>> = Mutex::new(None);
    let mut counter = COUNTER.lock().unwrap();
    match File::options().append(true).open(dir.join("trace")) {
        Ok(mut trace) => writeln!(trace, "{phase}")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    let path = dir.join("armed");
    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            *counter = None;
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    let mut request = String::new();
    file.read_to_string(&mut request)?;
    let (target, action) = request.split_once(' ').context("invalid test fault")?;
    if phase != target {
        return Ok(());
    }
    // "phase action" targets the first hit. "phase action N" targets
    // the Nth hit since the controller atomically installed this request.
    let action = if let Some((action, nth)) = action.split_once(' ') {
        let nth = nth.parse::<usize>()?;
        ensure!(nth > 0, "test fault occurrence must be positive");
        let count = match counter.as_ref() {
            Some((prior, n)) if prior.metadata()?.ino() == file.metadata()?.ino() => n + 1,
            _ => 1,
        };
        if count < nth {
            *counter = Some((file, count));
            return Ok(());
        }
        action
    } else {
        action
    };
    *counter = None;
    fs::rename(path, dir.join("hit"))?;
    drop(counter);
    match action {
        "pause" => {
            let deadline = Instant::now() + Duration::from_secs(30);
            let release = dir.join("release");
            while !release.try_exists()? {
                ensure!(
                    Instant::now() < deadline,
                    "test checkpoint timed out: {phase}"
                );
                thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        }
        "kill" => {
            rustix::process::kill_process(
                rustix::process::getpid(),
                rustix::process::Signal::KILL,
            )?;
            bail!("SIGKILL failed")
        }
        "eio" => Err(std::io::Error::from_raw_os_error(libc::EIO).into()),
        "enospc" => Err(std::io::Error::from_raw_os_error(libc::ENOSPC).into()),
        _ => bail!("invalid test action"),
    }
}

#[test]
fn trace_and_target_repeated_checkpoints() -> Result<()> {
    let dir = env::temp_dir().join(format!("pasiv-test-{}", random(12)?));
    fs::create_dir(&dir)?;
    let armed = dir.join("armed");
    let hit = dir.join("hit");
    let trace = dir.join("trace");
    trigger(&dir, "idle")?;
    assert!(!trace.exists());
    File::create(&trace)?;
    fs::write(&armed, "unit.start eio 2")?;
    trigger(&dir, "unit.start")?;
    trigger(&dir, "unit.started")?;
    assert!(!hit.exists());
    // Replacing a request must reset the counter even with identical text.
    fs::write(dir.join("new"), "unit.start eio 2")?;
    fs::rename(dir.join("new"), &armed)?;
    trigger(&dir, "unit.start")?;
    let error = trigger(&dir, "unit.start").unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .raw_os_error(),
        Some(libc::EIO)
    );
    assert_eq!(fs::read_to_string(hit)?, "unit.start eio 2");
    trigger(&dir, "unit.start")?;
    assert_eq!(
        fs::read_to_string(trace)?,
        "unit.start\nunit.started\nunit.start\nunit.start\nunit.start\n"
    );
    fs::remove_dir_all(dir)?;
    Ok(())
}

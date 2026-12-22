//! Coordination with PID 1 supplied by the installed image.
use super::*;
use std::{io::ErrorKind, path::Path};

fn marker(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(value) => Ok(Some(value.trim().to_owned())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn watch(run: &Path) -> Result<std::os::fd::OwnedFd> {
    use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
    let changes = inotify::init(CreateFlags::CLOEXEC)?;
    inotify::add_watch(
        &changes,
        run,
        WatchFlags::CLOSE_WRITE | WatchFlags::MOVED_TO,
    )?;
    Ok(changes)
}

// Retry only a pending exit. The supervisor rebinds its listener on recovery
// and acknowledges the signed big-endian status after committing it.
pub fn report(code: i32) {
    fn attempt(code: i32) -> Result<()> {
        let mut s = Socket::new(Domain::VSOCK, Type::STREAM, None)?;
        let timeout = Duration::from_secs(3);
        s.connect_timeout(&SockAddr::vsock(2, EXIT_PORT.into()), timeout)?;
        s.set_read_timeout(Some(timeout))?;
        s.write_all(&code.to_be_bytes())?;
        let mut ack = [0];
        s.read_exact(&mut ack)?;
        ensure!(ack == [1], "invalid exit acknowledgment");
        Ok(())
    }
    while attempt(code).is_err() {
        thread::sleep(Duration::from_secs(1));
    }
}

pub fn ready(run: &Path) -> Result<()> {
    let changes = watch(run)?;
    fs::write(run.join("pasiv-start"), b"")?;
    let ready = run.join("pasiv-ready");
    loop {
        // Read exit first so a workload that exits immediately after
        // publishing readiness still gets its successful start reply.
        let exit = status(run);
        if let Some(result) = marker(&ready)?
            && !result.is_empty()
        {
            ensure!(result == "ok", "{result}");
            return Ok(());
        }
        if let Some(code) = exit? {
            anyhow::bail!("image exited before reporting readiness (status {code})");
        }
        rustix::io::read(&changes, &mut [0u8; 4096])?;
    }
}

pub fn status(run: &Path) -> Result<Option<i32>> {
    marker(&run.join("pasiv-exit"))?
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().context("invalid image exit status"))
        .transpose()
}

pub fn poweroff() -> Result<()> {
    let hook = "/run/pasiv-poweroff";
    if fs::metadata(hook).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0) {
        let mut child = Command::new(hook).spawn()?;
        thread::spawn(move || {
            let _ = child.wait();
        });
    } else {
        process::kill_process(Pid::INIT, Signal::USR2)?;
    }
    Ok(())
}

#[test]
fn readiness_and_exit_are_independent() -> Result<()> {
    let run = std::env::temp_dir().join(format!("pasiv-run-{}", std::process::id()));
    fs::create_dir(&run)?;
    fs::write(run.join("pasiv-ready"), "ok\n")?;
    ready(&run)?;
    assert!(run.join("pasiv-start").exists());
    assert_eq!(status(&run)?, None);
    fs::write(run.join("pasiv-exit"), "17\n")?;
    ready(&run)?;
    assert_eq!(status(&run)?, Some(17));
    fs::write(run.join("pasiv-ready"), "cannot launch")?;
    assert_eq!(ready(&run).unwrap_err().to_string(), "cannot launch");
    fs::remove_file(run.join("pasiv-ready"))?;
    assert!(ready(&run).unwrap_err().to_string().contains("status 17"));
    fs::remove_dir_all(run)?;
    Ok(())
}

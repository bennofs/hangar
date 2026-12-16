//! Test-only checkpoints enabled with the `fault-injection` feature.
//! Each checkpoint fires once per request. The controller directory lives
//! outside the store so a full filesystem cannot hide a hit.
use super::*;

pub fn ready() -> Result<()> {
    let dir =
        PathBuf::from(env::var_os("PASIV_FAULT_DIR").context("test broker needs PASIV_FAULT_DIR")?);
    ensure!(
        dir.is_absolute() && dir.metadata()?.uid() == 0 && dir.metadata()?.mode() & 0o077 == 0,
        "expected private root-owned fault directory"
    );
    fs::write(dir.join("ready"), std::process::id().to_string())?;
    Ok(())
}

pub fn hit(phase: &str) -> Result<()> {
    let dir = PathBuf::from(env::var_os("PASIV_FAULT_DIR").context("missing test controller")?);
    let path = dir.join("armed");
    let request = match fs::read_to_string(&path) {
        Ok(request) => request,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let (target, action) = request.split_once(' ').context("invalid test fault")?;
    if phase != target {
        return Ok(());
    }
    fs::rename(path, dir.join("hit"))?;
    match action {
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

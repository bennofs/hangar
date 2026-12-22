//! One gate per boot, independent of the lifetime of the VM supervisor.
use super::*;
mod gate;
pub use gate::serve;

pub(super) fn unit(v: &Vm) -> String {
    format!("pasiv-pmem-{}.service", v.id)
}

fn command(v: &Vm, cmd: u8) -> Result<[u8; 2]> {
    let mut socket = UnixStream::connect(v.dir().join("pmem.sock"))?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.write_all(&[cmd])?;
    let mut state = [0; 2];
    socket.read_exact(&mut state)?;
    Ok(state)
}

pub fn pending(v: &Vm) -> Result<bool> {
    Ok(command(v, b'?')?[1] == b'?')
}

pub fn complete(v: &Vm, success: bool) -> Result<()> {
    let result = if success { b'A' } else { b'E' };
    ensure!(command(v, result)?[1] == result, "unexpected pmem round");
    Ok(())
}

// Save the last page even for API snapshots. A restored VM may still be
// reading its result. Only the triggering round gets the restored byte.
pub fn snapshot(v: &Vm, requested: bool) -> Result<[u8; 2]> {
    let mut state = command(v, b'?')?;
    if requested {
        ensure!(state[1] == b'?', "missing guest request");
        state[1] = b'B';
    } else if state[1] == b'?' {
        state[1] = b'E';
    }
    Ok(state)
}

pub(super) fn start(v: &Vm, state: Option<&Path>) -> Result<()> {
    let initial = match state {
        Some(dir) => fs::read_to_string(dir.join("pmem"))?,
        None => "-E".into(),
    };
    fs::create_dir(v.dir().join("pmem"))?;
    let mut cmd = exec_unit(&unit(v));
    cmd.arg(format!("--slice=pasiv-{}.slice", v.id));
    cmd.arg(format!("--working-directory={}", v.dir().display()))
        .arg("--property=UMask=0077")
        .arg("--property=TimeoutStopSec=2s")
        .arg(env::current_exe()?)
        .arg("pmem")
        .arg(initial);
    start_unit(&mut cmd, "starting pmem")?;
    for _ in 0..150 {
        if pending(v).is_ok() {
            fault_point!("pmem.ready");
            return Ok(());
        }
        thread::sleep(Duration::from_millis(10));
    }
    bail!(
        "pmem service did not start. See journalctl -b -u {}",
        unit(v)
    )
}

pub(super) fn cleanup(v: &Vm) -> Result<()> {
    use rustix::mount::{UnmountFlags, unmount};
    let path = v.dir().join("pmem");
    match unmount(&path, UnmountFlags::DETACH) {
        Ok(()) | Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => (),
        Err(e) => return Err(e.into()),
    }
    for result in [
        fs::remove_dir(path),
        fs::remove_file(v.dir().join("pmem.sock")),
    ] {
        if let Err(e) = result
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
    }
    Ok(())
}

// Pass only the authorized file description. The unprivileged FUSE service
// cannot traverse the catalog or reopen a read-only grant for writing.
pub fn disk(v: &Vm, path: &Path, ro: bool) -> Result<()> {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use std::{io::IoSlice, mem::MaybeUninit, os::fd::AsFd};
    let file = File::options().read(true).write(!ro).open(path)?;
    let mut socket = UnixStream::connect(v.dir().join("pmem.sock"))?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [file.as_fd()];
    ensure!(
        control.push(SendAncillaryMessage::ScmRights(&fds)),
        "sending disk"
    );
    sendmsg(
        &socket,
        &[IoSlice::new(b"D")],
        &mut control,
        SendFlags::empty(),
    )?;
    let mut ack = [0];
    socket.read_exact(&mut ack)?;
    ensure!(ack == *b"D", "disk switch failed");
    Ok(())
}

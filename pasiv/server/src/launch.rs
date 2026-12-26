//! First process of a resettable VMM sandbox. It runs one VMM at a time and
//! replaces it on request, keeping the namespaces, cgroup, UID and seccomp
//! filter that systemd set up.
//!
//! A hostile guest may take over its VMM, which shares this process's UID.
//! Process 1 of a PID namespace ignores every signal sent from inside it, and
//! a process that is not dumpable cannot be traced or have its descriptors
//! opened by its own user. Only the supervisor holds the other end of `control`.
use anyhow::{Context, Result, bail, ensure};
use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use rustix::process::{PidfdFlags, pidfd_open};
use std::io::{IoSlice, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, id};

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let exe = args.next().context("usage: pasiv-launch VMM [ARG]...")?;
    let args: Vec<_> = args.collect();
    ensure!(id() == 1, "expected a private PID namespace");
    nix::sys::prctl::set_dumpable(false)?;
    let mut control = UnixStream::connect("/io/launch").context("connecting to supervisor")?;
    let mut current = None;
    loop {
        let mut op = [0];
        // Leaving takes the whole PID namespace down with the supervisor.
        if control.read(&mut op)? == 0 {
            return Ok(());
        }
        match &op {
            b"k" => control.write_all(&clear(current.take())?.to_be_bytes())?,
            b"s" => {
                ensure!(current.is_none(), "VMM already started");
                let child = Command::new(&exe).args(&args).spawn()?;
                let pid = child.id().try_into()?;
                current = Some(Pid::from_raw(pid));
                let pid = rustix::process::Pid::from_raw(pid).context("missing VMM PID")?;
                send_fd(&control, &pidfd_open(pid, PidfdFlags::empty())?)?;
            }
            _ => bail!("unknown request"),
        }
    }
}

/// Kill everything else in the sandbox. Returns how the VMM ended: its exit
/// code, or the negated signal number.
fn clear(vmm: Option<Pid>) -> Result<i32> {
    let mut status = 0;
    loop {
        // Repeat for processes forked while the previous signal was delivered.
        match kill(Pid::from_raw(-1), Signal::SIGKILL) {
            Ok(()) | Err(Errno::ESRCH) => (),
            Err(e) => return Err(e).context("clearing sandbox"),
        }
        match waitpid(None, None) {
            Ok(WaitStatus::Exited(pid, code)) if Some(pid) == vmm => status = code,
            Ok(WaitStatus::Signaled(pid, signal, _)) if Some(pid) == vmm => {
                status = -(signal as i32)
            }
            Ok(_) | Err(Errno::EINTR) => (),
            Err(Errno::ECHILD) => return Ok(status),
            Err(e) => return Err(e).context("reaping sandbox"),
        }
    }
}

fn send_fd(control: &UnixStream, fd: &impl AsFd) -> Result<()> {
    let fds = [fd.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    ensure!(
        ancillary.push(SendAncillaryMessage::ScmRights(&fds)),
        "missing descriptor space"
    );
    sendmsg(
        control,
        &[IoSlice::new(&[1])],
        &mut ancillary,
        SendFlags::NOSIGNAL,
    )?;
    Ok(())
}

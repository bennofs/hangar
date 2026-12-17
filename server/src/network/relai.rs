//! Bridge Relai's Ethernet port and its private IP injection socket.
use super::*;
use rustix::{
    io::{Errno, FdFlags, fcntl_setfd, read, write},
    process::{Pid, PidfdFlags, pidfd_open},
    thread::{CapabilitySet, CapabilitySets, set_capabilities},
};
use std::{
    io::pipe,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::net::UnixDatagram,
    },
};
use tappers::{Interface, Tap, Tun};

pub fn serve(slot: u32, ip: PathBuf, relai: PathBuf) -> Result<()> {
    let [guest, gateway, ..] = slot_addresses(slot);
    let tap = Tap::new_named(Interface::new("relai0")?).context("creating Relai TAP relai0")?;
    let mut tun =
        Tun::new_named(Interface::new("inject0")?).context("creating injection TUN inject0")?;
    tun.set_nonblocking(true)?;
    run(Command::new(&ip).args(["link", "set", "relai0", "master", "br0", "up"]))?;
    run(Command::new(&ip).args(["link", "set", "inject0", "up"]))?;
    run(Command::new(&ip).args([
        "addr",
        "add",
        &gateway,
        "peer",
        &format!("{guest}/32"),
        "dev",
        "inject0",
    ]))?;
    // Replies come from the guest address, also local on uplink. Trust
    // that source only on the private TUN.
    fs::write("/proc/sys/net/ipv4/conf/inject0/accept_local", "1")?;

    // These routes disappear with the TUN on worker exit or mode change.
    fs::write("/proc/sys/net/ipv6/conf/inject0/disable_ipv6", "0")?;
    for destination in [format!("{guest}/32"), prefix(slot)] {
        run(Command::new(&ip).args([
            "route",
            "add",
            &destination,
            "dev",
            "inject0",
            "table",
            "50",
        ]))?;
    }

    // DynamicUser may assign a different UID on each start. The broker
    // owns the mount points. Never follow links in worker-written stores.
    let uid = rustix::process::getuid().as_raw();
    for dir in ["relai-logs", "relai-pcap"] {
        std::os::unix::fs::chown(dir, Some(uid), Some(uid))?;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            ensure!(entry.file_type()?.is_file(), "invalid Relai segment");
            if entry.metadata()?.uid() != uid {
                std::os::unix::fs::lchown(entry.path(), Some(uid), Some(uid))?;
            }
        }
    }

    // This worker is single-threaded. Clearing permitted and inheritable
    // capabilities also clears the ambient grant before spawning Relai.
    set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        },
    )?;

    let (packets, inbound) = UnixDatagram::pair()?;
    packets.set_nonblocking(true)?;
    let (mut ready, signal) = pipe()?;
    fcntl_setfd(&signal, FdFlags::empty())?;
    let mut child = Command::new(relai)
        .args([
            "run",
            "--config",
            "policy/network.toml",
            "--ethernet-fd",
            "0",
            "--ready-fd",
        ])
        .arg(signal.as_raw_fd().to_string())
        .env("PASIV_MANAGED_RELAI", "1")
        .stdin(tap.as_fd().try_clone_to_owned()?)
        .stdout(OwnedFd::from(inbound))
        .spawn()
        .context("starting Relai packet processor")?;
    drop(signal);
    drop(tap);
    let pid = pidfd_open(Pid::from_child(&child), PidfdFlags::empty())?;
    let mut byte = [0];
    if ready.read(&mut byte)? == 0 {
        bail!("Relai exited before readiness: {}", child.wait()?);
    }
    ensure!(byte == *b"1", "invalid Relai readiness signal");
    drop(ready);
    UnixDatagram::unbound()?.send_to(
        b"READY=1",
        env::var_os("NOTIFY_SOCKET").context("missing NOTIFY_SOCKET")?,
    )?;

    let mut fds = [
        tunnel::readable(&tun),
        tunnel::readable(&packets),
        tunnel::readable(&pid),
    ];
    let mut buf = [0; 65535];
    loop {
        tunnel::poll(&mut fds, None)?;
        if !fds[2].revents().is_empty() {
            bail!("Relai exited with {}", child.wait()?);
        }
        if !fds[0].revents().is_empty() {
            forward(&tun, &packets, &mut buf)?;
        }
        if !fds[1].revents().is_empty() {
            forward(&packets, &tun, &mut buf)?;
        }
    }
}

// Both endpoints preserve packet boundaries. Drop on congestion.
fn forward(from: &impl AsFd, to: &impl AsFd, buf: &mut [u8]) -> Result<()> {
    match read(from, &mut *buf).and_then(|n| write(to, &buf[..n])) {
        Ok(_) | Err(Errno::AGAIN) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

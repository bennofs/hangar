//! Guest-only init and independent vsock sessions.
mod image;
mod memory;
mod modules;
mod sessions;
use anyhow::{Context, Result, ensure};
use pasiv_guest::*;
use rustix::{
    mount::{self, MountFlags},
    process::{self, Pid, Signal},
    pty::{self, OpenptFlags},
    system::{self, RebootCommand},
    termios::{Winsize, tcsetwinsize},
};
use signal_hook::consts::{SIGCHLD, SIGTERM, SIGUSR2};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufReader, Read, Write},
    os::{
        unix::fs::PermissionsExt,
        unix::{
            net::UnixStream,
            process::{CommandExt, ExitStatusExt},
        },
    },
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

fn mount(src: &str, target: &str, kind: &str, flags: MountFlags) -> Result<()> {
    fs::create_dir_all(target)?;
    mount::mount(src, target, kind, flags, None)?;
    Ok(())
}
fn listener(port: u32) -> Result<Socket> {
    let listener = Socket::new(Domain::VSOCK, Type::STREAM, None)?;
    listener.bind(&SockAddr::vsock(u32::MAX, port))?;
    listener.listen(128)?;
    Ok(listener)
}

fn init() -> Result<()> {
    for (s, p) in [("devtmpfs", "/dev"), ("proc", "/proc"), ("sysfs", "/sys")] {
        mount(s, p, s, MountFlags::empty())?
    }
    let cmdline = fs::read_to_string("/proc/cmdline")?;
    let disk = modules::preload(&cmdline)?;
    ensure!(
        !std::path::Path::new("/sys/block/vda").try_exists()?,
        "disk discovered before boot checkpoint"
    );
    let gate = listener(BOOT_PORT)?;
    eprintln!("{BOOT_READY}");
    let (connection, _) = gate.accept()?;
    drop(gate);
    let mut socket = UnixStream::from(std::os::fd::OwnedFd::from(connection));
    let identity: BootIdentity = recv(&mut BufReader::new(&socket))?;
    rustix::time::clock_settime(
        rustix::time::ClockId::Realtime,
        identity.realtime.try_into()?,
    )?;
    modules::resume(&identity.seed, &disk)?;
    if identity.init.is_none() {
        send(&mut socket, &None::<String>)?;
    }
    while !std::path::Path::new("/dev/vda").try_exists()? {
        thread::sleep(Duration::from_millis(1));
    }
    mount("devpts", "/dev/pts", "devpts", MountFlags::empty())?;
    let initrd = cmdline
        .split_whitespace()
        .any(|arg| arg == "pasiv.initrd=1");
    ensure!(initrd == identity.init.is_none(), "boot identity mismatch");
    let modules = if initrd {
        // Linux cannot pivot_root from the initial rootfs. Give sandboxed
        // Nix builds a regular mount of the same files, without touching vda.
        fs::create_dir_all("/root")?;
        mount::mount_bind("/", "/root")?;
        None
    } else {
        mount_root()?;
        File::create("/root/run/pasiv-agent")?;
        mount::mount_bind("/init", "/root/run/pasiv-agent")?;
        fs::remove_file("/init")?;
        Some(modules::open()?)
    };
    for p in ["/dev", "/proc", "/sys"] {
        let target = format!("/root{p}");
        fs::create_dir_all(&target)?;
        mount::mount_move(p, target)?;
    }
    std::env::set_current_dir("/root")?;
    process::chroot(".")?;
    if let Some(modules) = modules {
        modules::expose(modules)?;
    }
    if fs::create_dir("/tmp").is_ok() {
        fs::set_permissions("/tmp", fs::Permissions::from_mode(0o1777))?;
    }
    if let Some(init) = identity.init {
        // Report missing image setup through the boot socket, before the
        // supervisor starts waiting for an agent that cannot come up.
        let executable = fs::metadata("/.pasiv-init")
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
        let error = "linux boot requires executable /.pasiv-init on the guest disk";
        send(&mut socket, &(!executable).then_some(error))?;
        ensure!(executable, "{error}");
        drop(socket);
        return Err(Command::new("/.pasiv-init")
            .args(init.args)
            .env("PASIV_EXEC", if init.exec { "1" } else { "0" })
            .env("PASIV_TTY", if init.tty { "1" } else { "0" })
            .exec())
        .context("executing /.pasiv-init");
    }
    Ok(())
}
// Keep filesystem probing inside the VM, including for raw uploads.
fn mount_disk(device: &str, target: &str, flags: MountFlags) -> Result<()> {
    let hint = modules::filesystem(device);
    let mut drivers = ["ext4", "xfs", "btrfs"];
    drivers.sort_by_key(|name| Some(*name) != hint);
    let mut errors = Vec::new();
    for name in drivers {
        // mount requests fs-<name> through the initramfs modprobe helper.
        match mount(device, target, name, flags) {
            Ok(()) => return Ok(()),
            Err(e) => errors.push(format!("{name}: {e:#}")),
        }
    }
    anyhow::bail!("cannot mount {device}: {}", errors.join(", "))
}
fn mount_root() -> Result<()> {
    mount_disk("/dev/vda", "/root", MountFlags::empty())?;
    fs::create_dir_all("/root/run")?;
    mount::mount(
        "tmpfs",
        "/root/run",
        "tmpfs",
        MountFlags::empty(),
        Some(c"mode=0755"),
    )?;
    File::create("/root/run/busybox")?;
    mount::mount_bind("/bin/busybox", "/root/run/busybox")?;
    Ok(())
}
static DIRECT_CHILDREN: Mutex<BTreeSet<i32>> = Mutex::new(BTreeSet::new());

fn is_orphan_zombie(status: &str) -> bool {
    let mut zombie = false;
    let mut ppid1 = false;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            zombie = rest.trim_start().starts_with('Z');
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            ppid1 = rest.trim() == "1";
        }
    }
    zombie && ppid1
}

fn reap_orphans() {
    let direct = DIRECT_CHILDREN.lock().unwrap();
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(raw_pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if raw_pid <= 1 || direct.contains(&raw_pid) {
            continue;
        }
        let Ok(status) = fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        if is_orphan_zombie(&status)
            && let Some(pid) = Pid::from_raw(raw_pid)
        {
            let _ = process::waitpid(Some(pid), process::WaitOptions::NOHANG);
        }
    }
}

fn ip_command(args: &str) -> Result<String> {
    let output = if std::process::id() == 1 {
        let mut children = DIRECT_CHILDREN.lock().unwrap();
        let child = Command::new("/run/busybox")
            .arg("ip")
            .args(args.split_whitespace())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let pid = child.id() as i32;
        children.insert(pid);
        drop(children);
        let output = child.wait_with_output();
        DIRECT_CHILDREN.lock().unwrap().remove(&pid);
        output?
    } else {
        Command::new("/run/busybox")
            .arg("ip")
            .args(args.split_whitespace())
            .output()?
    };
    ensure!(
        output.status.success(),
        "ip {args} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn refresh_macs(macs: &[String]) -> Result<()> {
    // A copied snapshot resumes with the source NICs in guest memory.
    for (i, mac) in macs.iter().enumerate() {
        let dev = format!("eth{i}");
        let path = format!("/sys/class/net/{dev}");
        if let Ok(old) = fs::read_to_string(format!("{path}/address"))
            && old.trim() != mac
        {
            let flags = fs::read_to_string(format!("{path}/flags"))?;
            let up = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)? & 1 != 0;
            if up {
                ip_command(&format!("link set {dev} down"))?;
            }
            ip_command(&format!("link set {dev} address {mac}"))?;
            if up {
                ip_command(&format!("link set {dev} up"))?;
            }
        }
    }
    Ok(())
}

// Keep the client alive for renewals. A restored VM may have a new MAC,
// lease and peer even when its link still appears up to the guest.
static DHCP: Mutex<Option<std::process::Child>> = Mutex::new(None);

fn slaac_ready() -> Result<bool> {
    // /proc/net/if_inet6 lists address, index, prefix length, scope, flags and device.
    const TENTATIVE_OR_DAD_FAILED: u32 = 0x40 | 0x08;
    for line in fs::read_to_string("/proc/net/if_inet6")?.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if let [_, _, _, "00", flags, "eth0"] = fields.as_slice()
            && u32::from_str_radix(flags, 16)? & TENTATIVE_OR_DAD_FAILED == 0
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn managed_dns() -> bool {
    let path = std::path::Path::new("/etc/resolv.conf");
    !path.is_symlink()
        && fs::read_to_string(path)
            .map(|s| s.is_empty() || s.starts_with("# Pasiv DHCP\n"))
            .unwrap_or(true)
}

fn uplink(link: Uplink) -> Result<()> {
    let mut client = DHCP.lock().unwrap();
    if let Some(mut old) = client.take() {
        let pid = old.id() as i32;
        // Stop any in-flight lease hook as well as udhcpc itself.
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        );
        old.wait()?;
        DIRECT_CHILDREN.lock().unwrap().remove(&pid);
    }
    ip_command("link set eth0 down")?;
    ip_command("addr flush dev eth0")?;
    let _ = fs::remove_file("/run/pasiv-bound");
    if managed_dns()
        && fs::read_to_string("/etc/resolv.conf").is_ok_and(|s| s.starts_with("# Pasiv DHCP\n"))
    {
        let _ = fs::remove_file("/etc/resolv.conf");
    }
    if matches!(link, Uplink::Offline) {
        return Ok(());
    }
    if matches!(link, Uplink::Trunk) {
        ip_command("link set eth0 up")?;
        return Ok(());
    }
    let Uplink::Host {
        guest_v4,
        gateway_v4,
        bits,
        guest_v6,
    } = link
    else {
        return start_dhcp(&mut client, false);
    };

    // The host already allocated these addresses. Skip DAD only while
    // installing the lease, preserving the guest policy for later addresses.
    with_ipv6_setting_zero("accept_dad", || {
        let script = format!(
            "/run/busybox ip link set eth0 up\n\
             /run/busybox ip addr replace {guest_v4}/{bits} dev eth0\n\
             /run/busybox ip -6 addr replace {guest_v6}/64 dev eth0\n\
             /run/busybox ip -4 route replace default via {gateway_v4} dev eth0\n\
             /run/busybox ip -6 route replace default via fe80::1 dev eth0\n"
        );
        let output = Command::new("/run/busybox")
            .args(["sh", "-ec", &script])
            .output()?;
        ensure!(
            output.status.success(),
            "guest uplink setup failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    })?;
    if managed_dns() {
        fs::create_dir_all("/etc")?;
        fs::write(
            "/etc/resolv.conf",
            "# Pasiv DHCP\nnameserver 1.1.1.1\nnameserver 2606:4700:4700::1111\n",
        )?;
    }
    Ok(())
}

fn with_ipv6_setting_zero(setting: &str, run: impl FnOnce() -> Result<()>) -> Result<()> {
    let path = format!("/proc/sys/net/ipv6/conf/eth0/{setting}");
    let previous = fs::read(&path)?;
    fs::write(&path, "0")?;
    let result = run();
    fs::write(&path, previous)?;
    result
}

fn start_dhcp(client: &mut Option<std::process::Child>, host: bool) -> Result<()> {
    let script = "/run/pasiv-dhcp";
    fs::write(script, include_bytes!("dhcp.sh"))?;
    fs::set_permissions(script, fs::Permissions::from_mode(0o755))?;
    ip_command("link set eth0 up")?;
    let mut children = DIRECT_CHILDREN.lock().unwrap();
    let child = Command::new("/run/busybox")
        .args([
            "udhcpc", "-f", "-i", "eth0", "-T", "1", "-A", "2", "-s", script,
        ])
        .process_group(0)
        .spawn()?;
    children.insert(child.id() as i32);
    *client = Some(child);
    drop(children);
    // A peer may still be starting or offer only IPv6. Keep retrying in
    // the background instead of blocking startup on an absent DHCP server.
    let start = Instant::now();
    while host || start.elapsed() < Duration::from_secs(5) {
        if let Some(status) = client.as_mut().unwrap().try_wait()? {
            DIRECT_CHILDREN
                .lock()
                .unwrap()
                .remove(&(client.take().unwrap().id() as i32));
            anyhow::bail!("DHCP client exited: {status}");
        }
        if std::path::Path::new("/run/pasiv-bound").exists() && (!host || slaac_ready()?) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}

fn notify_restore(path: &std::path::Path, data: &[u8]) {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};
    let Ok(fd) = open(
        path,
        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return;
    };
    if !matches!(fstat(&fd), Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Fifo) {
        return;
    }
    if !data.is_empty() {
        // Server limits restore data to PIPE_BUF so a single non-blocking write suffices.
        let _ = rustix::io::write(&fd, data);
    }
}

fn serve(s: UnixStream, tools: bool) -> Result<()> {
    let mut r = BufReader::new(s.try_clone()?);
    let request = recv(&mut r)?;
    let response = match request {
        Guest::Identity(h, macs, reseed, restore) => {
            if let Some((seed, realtime)) = reseed {
                rustix::time::clock_settime(
                    rustix::time::ClockId::Realtime,
                    realtime.try_into()?,
                )?;
                modules::reseed(&seed)?;
            }
            refresh_macs(&macs)?;
            system::sethostname(h.as_bytes())?;
            ip_command("link set lo up")?;
            if let Some(data) = restore {
                notify_restore(std::path::Path::new(RESTORE_PIPE), &data);
            }
            Frame::Exit(0)
        }
        Guest::Uplink(link) => {
            uplink(link)?;
            Frame::Exit(0)
        }
        Guest::PmemScan(rescan) => {
            if rescan {
                fs::write("/sys/bus/pci/rescan", "1")?;
            }
            let mut ids = BTreeSet::new();
            for entry in fs::read_dir("/sys/bus/pci/devices")? {
                let entry = entry?;
                if fs::read_to_string(entry.path().join("device"))?.trim() == "0x105b" {
                    ids.insert(entry.file_name().to_string_lossy().into_owned());
                }
            }
            send(&s, &Frame::Data(serde_json::to_vec(&ids)?))?;
            Frame::Exit(0)
        }
        Guest::PmemRemove(id) => {
            ensure!(
                id.bytes()
                    .all(|c| c.is_ascii_hexdigit() || b":.".contains(&c))
                    && id.len() == 12,
                "invalid PCI address"
            );
            let path = format!("/sys/bus/pci/devices/{id}");
            ensure!(
                fs::read_to_string(format!("{path}/device"))?.trim() == "0x105b",
                "expected virtio pmem"
            );
            fs::write(format!("{path}/remove"), "1")?;
            Frame::Exit(0)
        }
        Guest::Poweroff => {
            if !tools {
                image::poweroff()?;
            } else {
                poweroff()?;
            }
            Frame::Exit(0)
        }
        Guest::Sync => {
            rustix::fs::sync();
            Frame::Exit(0)
        }
        Guest::Ready => {
            ensure!(!tools, "image init required");
            image::ready(std::path::Path::new("/run"))?;
            Frame::Exit(0)
        }
        Guest::OfflineMemory(mib) => {
            memory::prepare(&s, &mut r, mib)?;
            Frame::Exit(0)
        }
        Guest::Metrics => {
            for p in [
                "/proc/meminfo",
                "/proc/pressure/memory",
                "/proc/pressure/io",
            ] {
                send(&s, &Frame::Data(fs::read(p)?))?
            }
            Frame::Exit(0)
        }
    };
    send(&s, &response)
}
fn poweroff() -> Result<()> {
    // As init we own all guest processes. Allow termination handlers to
    // finish before syncing, ignoring unreaped zombies and kernel threads.
    use nix::{
        sys::signal::{Signal as Sig, kill},
        unistd::Pid as Target,
    };
    let all = Target::from_raw(-1);
    let _ = kill(all, Sig::SIGTERM);
    while user_tasks_running()? {
        thread::sleep(Duration::from_millis(25));
    }
    rustix::fs::sync();
    system::reboot(RebootCommand::PowerOff)?;
    Ok(())
}

fn user_tasks_running() -> Result<bool> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .parse::<u32>()
            .is_ok_and(|pid| pid > 1)
            && fs::read_link(entry.path().join("exe")).is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn main() -> Result<()> {
    let tools = std::process::id() == 1;
    if tools {
        init()?; // Disk boots exec the image and never return.
    } else if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--sessions")
    {
        let sessions = listener(SESSION_PORT)?;
        File::create("/run/pasiv-sessions")?;
        loop {
            accept(&sessions, sessions::serve)?;
        }
    }
    let control = listener(1024)?;
    let sessions = tools.then(|| listener(SESSION_PORT)).transpose()?;
    if tools {
        let mut signals = signal_hook::iterator::Signals::new([SIGUSR2, SIGTERM, SIGCHLD])?;
        thread::spawn(move || {
            for signal in signals.forever() {
                if signal == SIGCHLD {
                    reap_orphans();
                    continue;
                }
                rustix::fs::sync();
                let _ = system::reboot(if signal == SIGTERM {
                    RebootCommand::Restart
                } else {
                    RebootCommand::PowerOff
                });
            }
        });
    }
    use rustix::event::{PollFd, PollFlags};
    let run = std::path::Path::new("/run");
    let changes = image::watch(run)?;
    let mut check_exit = true;
    let mut fds = vec![
        PollFd::new(&control, PollFlags::IN),
        PollFd::new(&changes, PollFlags::IN),
    ];
    if let Some(socket) = &sessions {
        fds.push(PollFd::new(socket, PollFlags::IN));
    }
    loop {
        if check_exit {
            check_exit = false;
            if let Ok(Some(code)) = image::status(run) {
                thread::spawn(move || image::report(code));
                // Keep serving shutdown and readiness while the report is pending.
                loop {
                    accept(&control, move |s| serve(s, tools))?;
                }
            }
        }
        match rustix::event::poll(&mut fds, None) {
            Err(rustix::io::Errno::INTR) => continue,
            result => result?,
        };
        if !fds[0].revents().is_empty() {
            accept(&control, move |s| serve(s, tools))?;
        }
        if !fds[1].revents().is_empty() {
            rustix::io::read(&changes, &mut [0u8; 4096])?;
            check_exit = true;
        }
        if let Some(socket) = &sessions
            && !fds[2].revents().is_empty()
        {
            accept(socket, sessions::serve)?;
        }
    }
}

fn accept(
    listener: &Socket,
    handler: impl FnOnce(UnixStream) -> Result<()> + Send + 'static,
) -> Result<()> {
    let Ok((s, _)) = listener.accept() else {
        return Ok(());
    };
    let s = UnixStream::from(std::os::fd::OwnedFd::from(s));
    thread::Builder::new().spawn(move || {
        if let Ok(peer) = s.try_clone()
            && let Err(e) = handler(peer)
        {
            let _ = send(&s, &Frame::Error(format!("{e:#}").into_bytes()));
            let _ = send(&s, &Frame::Exit(127));
        }
        let _ = s.shutdown(std::net::Shutdown::Both);
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infrastructure_agent_rejects_workload_requests() -> Result<()> {
        for request in [
            serde_json::json!({"Run":{"args":["true"],"tty":false}}),
            serde_json::json!({"Main":{"args":["true"],"tty":false}}),
            serde_json::json!("Attach"),
        ] {
            for tools in [false, true] {
                let (client, server) = UnixStream::pair()?;
                send(&client, &request)?;
                assert!(serve(server, tools).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn orphan_zombie_detection() {
        assert!(is_orphan_zombie(
            "Name:\tsh\nState:\tZ (zombie)\nPPid:\t1\n"
        ));
        assert!(!is_orphan_zombie(
            "Name:\tsh\nState:\tS (sleeping)\nPPid:\t1\n"
        ));
        assert!(!is_orphan_zombie(
            "Name:\tsh\nState:\tZ (zombie)\nPPid:\t42\n"
        ));
    }

    #[test]
    fn restore_pipe_notifies_and_delivers_data() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("pasiv-restore-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;

        // Missing path is a no-op.
        let missing = dir.join("missing");
        notify_restore(&missing, b"ignored");

        // Regular files are never modified.
        let regular = dir.join("regular");
        fs::write(&regular, b"keep")?;
        notify_restore(&regular, b"overwrite");
        assert_eq!(fs::read(&regular)?, b"keep");

        // FIFO with no reader does not block.
        let fifo = dir.join("restore");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )?;
        notify_restore(&fifo, b"no-reader");

        // FIFO with a reader receives empty EOF notification and full-size binary data.
        let payload: Vec<u8> = (0..RESTORE_DATA_LIMIT).map(|i| (i % 251) as u8).collect();
        for expected in [Vec::new(), b"hello\0world".to_vec(), payload] {
            let rd = rustix::fs::open(
                &fifo,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )?;
            notify_restore(&fifo, &expected);
            let mut f = File::from(rd);
            let mut got = Vec::new();
            f.read_to_end(&mut got)?;
            assert_eq!(got, expected);
        }

        fs::remove_dir_all(&dir)?;
        Ok(())
    }
}

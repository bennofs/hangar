//! Guest-only init and independent vsock sessions.
mod image;
mod memory;
mod modules;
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

fn init() -> Result<(bool, bool)> {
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
    for _ in 0..200 {
        if fs::metadata("/dev/vda").is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(10))
    }
    mount("devpts", "/dev/pts", "devpts", MountFlags::empty())?;
    let initrd = cmdline
        .split_whitespace()
        .any(|arg| arg == "pasiv.initrd=1");
    let modules = if initrd {
        // Linux cannot pivot_root from the initial rootfs. Give sandboxed
        // Nix builds a regular mount of the same files, without touching vda.
        fs::create_dir_all("/root")?;
        mount::mount_bind("/", "/root")?;
        None
    } else {
        mount_root()?;
        if identity.init.is_some() {
            File::create("/root/run/pasiv-agent")?;
            mount::mount_bind("/init", "/root/run/pasiv-agent")?;
        }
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
    Ok((initrd, identity.systemd))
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
    if fs::read_to_string("/etc/resolv.conf").is_ok_and(|s| s.starts_with("# Pasiv DHCP\n")) {
        let _ = fs::remove_file("/etc/resolv.conf");
    }
    if matches!(link, Uplink::Offline) {
        return Ok(());
    }
    if matches!(link, Uplink::Trunk) {
        ip_command("link set eth0 up")?;
        return Ok(());
    }
    if !matches!(link, Uplink::Host) {
        return start_dhcp(&mut client, false);
    }

    // Only this NIC and the router share the tap. The guest's EUI-64
    // addresses cannot collide with the router's ::1. Skip DAD only while
    // configuring them, preserving the guest policy for later addresses.
    // There are no other guests whose router solicitations need staggering.
    with_ipv6_setting_zero("accept_dad", || {
        with_ipv6_setting_zero("router_solicitation_delay", || {
            start_dhcp(&mut client, true)
        })
    })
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
    let deadline = Instant::now() + Duration::from_secs(if host { 8 } else { 5 });
    while Instant::now() < deadline {
        if std::path::Path::new("/run/pasiv-bound").exists() && (!host || slaac_ready()?) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(25));
    }
    ensure!(!host, "host DHCP or IPv6 autoconfiguration timed out");
    Ok(())
}

fn ids(name: &str, file: &str) -> Result<(u32, u32)> {
    if name.is_empty() {
        return Ok((0, 0));
    }
    for line in fs::read_to_string(file).unwrap_or_default().lines() {
        let a: Vec<_> = line.split(':').collect();
        if a.len() >= 4 && (a[0] == name || a[2] == name) {
            return Ok((a[2].parse()?, a[3].parse()?));
        }
    }
    Ok((name.parse()?, 0))
}
// Keep a single byte budget across both streams, even for alternating
// one-byte writes. The tag preserves stderr without retaining frame allocations.
const DRAIN_BYTES: usize = 64 * 1024;
#[derive(Default)]
struct Drain(std::collections::VecDeque<(bool, u8)>);
impl Drain {
    fn push(&mut self, err: bool, bytes: &[u8]) {
        let bytes = &bytes[bytes.len().saturating_sub(DRAIN_BYTES)..];
        let discard = (self.0.len() + bytes.len()).saturating_sub(DRAIN_BYTES);
        self.0.drain(..discard);
        self.0.extend(bytes.iter().map(|&b| (err, b)));
    }
    fn replay(mut self, socket: &UnixStream) -> Result<()> {
        for run in self.0.make_contiguous().chunk_by(|a, b| a.0 == b.0) {
            for chunk in run.chunks(8192) {
                let bytes = chunk.iter().map(|&(_, b)| b).collect();
                send(socket, &output_frame(chunk[0].0, bytes))?;
            }
        }
        Ok(())
    }
}
fn output_frame(err: bool, data: Vec<u8>) -> Frame {
    if err {
        Frame::Error(data)
    } else {
        Frame::Data(data)
    }
}
struct Client {
    socket: Arc<UnixStream>,
    tx: std::sync::mpsc::SyncSender<Frame>,
}
#[derive(Default)]
struct ConsoleState {
    drain: Drain,
    client: Option<Client>,
}
#[derive(Default)]
struct Console(Mutex<ConsoleState>);
impl Console {
    fn subscribe(
        &self,
        socket: Arc<UnixStream>,
    ) -> Result<(Drain, std::sync::mpsc::Receiver<Frame>)> {
        let mut state = guest_lock!(self.0.lock().unwrap(), "lock.console.subscribe");
        ensure!(state.client.is_none(), "workload already attached");
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        state.client = Some(Client { socket, tx });
        // Switch to the live queue atomically. Replay outside the lock.
        Ok((std::mem::take(&mut state.drain), rx))
    }
    fn output(&self, err: bool, bytes: &[u8]) {
        let mut state = guest_lock!(self.0.lock().unwrap(), "lock.console.output", return);
        if let Some(client) = &state.client
            && client
                .tx
                .try_send(output_frame(err, bytes.to_vec()))
                .is_ok()
        {
            return;
        }
        state.drain.push(err, bytes);
        if let Some(client) = state.client.take() {
            // Never let a stalled vsock writer block the PTY reader.
            drop(state);
            let _ = client.socket.shutdown(std::net::Shutdown::Both);
        }
    }
    fn disconnect(&self, socket: &Arc<UnixStream>) -> Option<Client> {
        guest_lock!(
            self.0.lock().unwrap(),
            "lock.console.disconnect",
            return None
        )
        .client
        .take_if(|c| Arc::ptr_eq(&c.socket, socket))
    }
}
#[derive(Clone)]
enum Output {
    Exec(Arc<Mutex<UnixStream>>),
    Main(Arc<Console>),
}
fn pump(mut r: impl Read + Send + 'static, w: Output, err: bool) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut b = [0; 8192];
        while let Ok(n) = r.read(&mut b) {
            if n == 0 {
                break;
            }
            match &w {
                Output::Exec(s) => {
                    if send(
                        &*guest_lock!(s.lock().unwrap(), "lock.exec.output", break),
                        &output_frame(err, b[..n].to_vec()),
                    )
                    .is_err()
                    {
                        break;
                    }
                }
                Output::Main(console) => {
                    let _ = std::io::stdout().write_all(&b[..n]);
                    console.output(err, &b[..n])
                }
            }
        }
    })
}
fn command(args: &[String], tty: bool, defaults: &Defaults) -> Result<Command> {
    ensure!(!args.is_empty(), "no command configured");
    let mut cmd = if tty {
        // setsid execs the job in place, keeping its PID for group signals.
        let mut cmd = Command::new("/run/busybox");
        cmd.arg("setsid");
        cmd.arg("-c");
        cmd.arg("--").args(args);
        cmd
    } else {
        let mut cmd = Command::new(&args[0]);
        cmd.process_group(0).args(&args[1..]);
        cmd
    };
    cmd.env_clear();
    for item in &defaults.env {
        if let Some((k, v)) = item.split_once('=') {
            cmd.env(k, v);
        }
    }
    let (u, g) = defaults
        .user
        .split_once(':')
        .unwrap_or((&defaults.user, ""));
    let (uid, gid) = ids(u, "/etc/passwd")?;
    cmd.uid(uid)
        .gid(if g.is_empty() {
            gid
        } else {
            ids(g, "/etc/group")?.0
        })
        .current_dir(if defaults.dir.is_empty() {
            "/"
        } else {
            &defaults.dir
        });
    Ok(cmd)
}
struct Workload {
    pid: Pid,
    tty: bool,
    input: Mutex<Option<File>>,
    console: Arc<Console>,
}
enum Main {
    Running(Arc<Workload>),
    Exited {
        tty: bool,
        drain: Drain,
        exit: Frame,
    },
}
static MAIN: Mutex<Option<Main>> = Mutex::new(None);

fn read_input(job: &Workload, mut r: BufReader<UnixStream>, persistent: bool) -> bool {
    while let Ok(frame) = recv(&mut r) {
        match frame {
            Frame::Interrupt => {
                let _ = process::kill_process_group(job.pid, Signal::INT);
            }
            Frame::Size(rows, cols) if job.tty => {
                if let Some(f) =
                    &*guest_lock!(job.input.lock().unwrap(), "lock.input.size", continue)
                {
                    let _ = tcsetwinsize(
                        f,
                        Winsize {
                            ws_row: rows,
                            ws_col: cols,
                            ws_xpixel: 0,
                            ws_ypixel: 0,
                        },
                    );
                }
            }
            Frame::Data(b) => {
                if let Some(f) =
                    guest_lock!(job.input.lock().unwrap(), "lock.input.data", continue).as_mut()
                {
                    let _ = f.write_all(&b);
                }
            }
            Frame::Eof => {
                let mut input = guest_lock!(job.input.lock().unwrap(), "lock.input.eof", continue);
                if job.tty {
                    if let Some(f) = input.as_mut() {
                        let _ = f.write_all(&[4]);
                    }
                } else {
                    input.take();
                }
            }
            Frame::Detach if persistent => return true,
            _ => break,
        }
    }
    false
}

fn attach(
    r: BufReader<UnixStream>,
    socket: Arc<UnixStream>,
    mut main: std::sync::MutexGuard<'_, Option<Main>>,
) -> Result<Frame> {
    let (job, drain, rx) = {
        match main.as_ref().context("no running main workload")? {
            Main::Running(job) => {
                let (drain, rx) = job.console.subscribe(socket.clone())?;
                (job.clone(), drain, rx)
            }
            Main::Exited { .. } => {
                let Some(Main::Exited { tty, drain, exit }) = main.take() else {
                    unreachable!()
                };
                drop(main);
                send(&*socket, &Frame::Attached(tty))?;
                drain.replay(&socket)?;
                return Ok(exit);
            }
        }
    };
    drop(main);
    let console = job.console.clone();
    let result = (|| {
        send(&*socket, &Frame::Attached(job.tty))?;
        drain.replay(&socket)?;
        let peer = socket.clone();
        thread::spawn(move || {
            let detach = read_input(&job, r, true);
            if let Some(client) = job.console.disconnect(&peer)
                && detach
            {
                let _ = client.tx.send(Frame::Detached);
            }
        });
        for frame in rx {
            if matches!(
                frame,
                Frame::Exit(_) | Frame::ShellExit(_) | Frame::Detached
            ) {
                return Ok(frame);
            }
            send(&*socket, &frame)?;
        }
        anyhow::bail!("workload disconnected")
    })();
    console.disconnect(&socket);
    result
}

type Connection = (BufReader<UnixStream>, UnixStream);
enum Launch {
    Exec(Connection),
    Main(Option<Connection>),
}

fn launch(job: Job, defaults: &Defaults, mode: Launch) -> Result<Frame> {
    // Reserve the single main slot before spawning, including concurrent exec requests.
    let slot = if matches!(mode, Launch::Main(_)) {
        let main = guest_lock!(MAIN.lock().unwrap(), "lock.main.launch");
        ensure!(
            main.is_none() && guest_lock!(EXIT.lock().unwrap(), "lock.exit.launch").is_none(),
            "main workload already exists"
        );
        Some(main)
    } else {
        None
    };
    let console = Arc::new(Console::default());
    let mut exec_input = None;
    let mut attachment = None;
    let w = match mode {
        Launch::Exec((r, s)) => {
            exec_input = Some(r);
            Output::Exec(Arc::new(Mutex::new(s)))
        }
        Launch::Main(connection) => {
            attachment = connection;
            Output::Main(console.clone())
        }
    };
    let args = if job.args.is_empty() {
        &defaults.args
    } else {
        &job.args
    };
    let mut cmd = command(args, job.tty, defaults)?;
    // Only classify a shell with no script or command as interactive.
    let shell = job.tty
        && matches!(
            args[0].rsplit('/').next().unwrap(),
            "sh" | "ash" | "bash" | "dash" | "zsh" | "ksh" | "fish" | "nu"
        )
        && args[1..]
            .iter()
            .all(|arg| matches!(arg.as_str(), "-i" | "-l" | "-il" | "-li" | "--login"));
    let mut master = None;
    if job.tty {
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
        let pty = pty::openpt(flags)?;
        pty::unlockpt(&pty)?;
        let slave = pty::ioctl_tiocgptpeer(&pty, flags)?;
        master = Some(File::from(pty));
        cmd.stdin(slave.try_clone()?)
            .stdout(slave.try_clone()?)
            .stderr(slave);
    } else {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    let tty = job.tty;
    let (mut child, pid) = if std::process::id() == 1 {
        let mut children = DIRECT_CHILDREN.lock().unwrap();
        let child = cmd.spawn().context("starting guest workload")?;
        let pid = Pid::from_child(&child);
        children.insert(pid.as_raw_nonzero().get());
        (child, pid)
    } else {
        let child = cmd.spawn().context("starting guest workload")?;
        let pid = Pid::from_child(&child);
        (child, pid)
    };
    drop(cmd);
    let pidfd = process::pidfd_open(pid, process::PidfdFlags::empty()).ok();
    let reaped = Arc::new(Mutex::new(false));
    let mut pumps = vec![];
    let input: Option<File> = Some(if let Some(m) = master {
        pumps.push(pump(m.try_clone()?, w, false));
        m
    } else {
        pumps.push(pump(child.stdout.take().unwrap(), w.clone(), false));
        pumps.push(pump(child.stderr.take().unwrap(), w, true));
        File::from(std::os::fd::OwnedFd::from(child.stdin.take().unwrap()))
    });
    let job = Arc::new(Workload {
        pid,
        tty,
        input: Mutex::new(input),
        console: console.clone(),
    });
    let wait_reaped = reaped.clone();
    let wait = move || -> Result<i32> {
        if let Some(fd) = pidfd {
            let mut fds = [rustix::event::PollFd::new(
                &fd,
                rustix::event::PollFlags::IN,
            )];
            while let Err(rustix::io::Errno::INTR) = rustix::event::poll(&mut fds, None) {}
        }
        *wait_reaped.lock().unwrap() = true;
        let status = child.wait();
        if std::process::id() == 1 {
            DIRECT_CHILDREN
                .lock()
                .unwrap()
                .remove(&pid.as_raw_nonzero().get());
        }
        let status = status?;
        for t in pumps {
            let _ = t.join();
        }
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or_default()))
    };
    if let Some(r) = exec_input {
        thread::spawn(move || {
            read_input(&job, r, false);
            let reaped = reaped.lock().unwrap();
            if !*reaped {
                let _ = process::kill_process_group(pid, Signal::HUP);
            }
        });
        return Ok(Frame::Exit(wait()?));
    }
    let mut slot = slot.unwrap();
    *slot = Some(Main::Running(job));
    thread::spawn(move || {
        let code = wait().unwrap_or(127);
        let exit = if shell {
            Frame::ShellExit(code)
        } else {
            Frame::Exit(code)
        };
        let mut main = guest_lock!(MAIN.lock().unwrap(), "lock.main.exit", return);
        let mut state = guest_lock!(console.0.lock().unwrap(), "lock.console.exit", return);
        // Give the attached stream a chance to write its final frame before
        // the supervisor powers off. A broken client must not delay it forever.
        let deadline = state
            .client
            .as_ref()
            .map(|_| Instant::now() + Duration::from_secs(2));
        *guest_lock!(EXIT.lock().unwrap(), "lock.exit.write", return) = Some((code, deadline));
        if let Some(client) = state.client.take() {
            *main = None;
            drop(state);
            drop(main);
            let _ = client.tx.send(exit);
        } else {
            // A short command can finish before the first attach. Keep only
            // its output and final frame, never a handle to an exited PID.
            *main = Some(Main::Exited {
                tty,
                drain: std::mem::take(&mut state.drain),
                exit,
            });
        }
    });
    // Register the caller before another attach or the exit handler can take the slot.
    if let Some((r, s)) = attachment {
        return attach(r, Arc::new(s), slot);
    }
    Ok(Frame::Exit(0))
}
static EXIT: Mutex<Option<(i32, Option<Instant>)>> = Mutex::new(None);
// Only enrolled disks opt in. In particular the tools initrd contains
// the helper too, but doesn't have a client until prepare starts one.
fn nix_boot(action: &str) -> Result<()> {
    let mut children = DIRECT_CHILDREN.lock().unwrap();
    let mut child = Command::new("/bin/pasiv-nix-boot")
        .arg(action)
        .stdin(Stdio::null())
        .spawn()?;
    let pid = child.id() as i32;
    children.insert(pid);
    drop(children);
    let status = child.wait();
    DIRECT_CHILDREN.lock().unwrap().remove(&pid);
    ensure!(status?.success(), "pasiv-nix-boot {action} failed");
    Ok(())
}

fn shutdown_nix() {
    if std::path::Path::new("/run/pasiv-nix-active").exists()
        && let Err(error) = nix_boot("shutdown")
    {
        eprintln!("pasiv: failed to report final Nix roots: {error:#}");
    }
}

fn serve(s: UnixStream, defaults: Option<&Defaults>, systemd_error: &str) -> Result<()> {
    let mut r = BufReader::new(s.try_clone()?);
    let request = recv(&mut r)?;
    let workload = || defaults.context("workload RPC unavailable on infrastructure agent");
    let attached = matches!(request, Guest::Main(_) | Guest::Attach);
    let response = match request {
        Guest::Identity(h, macs) => {
            refresh_macs(&macs)?;
            system::sethostname(h.as_bytes())?;
            ip_command("link set lo up")?;
            Frame::Exit(0)
        }
        Guest::Uplink(link) => {
            uplink(link)?;
            // The broker has attached PMEM and configured the NIC, but
            // image init is still waiting for the Ready handshake.
            if std::path::Path::new("/etc/pasiv-nix-client").exists()
                && !std::path::Path::new("/run/pasiv-nix-active").exists()
            {
                nix_boot("restore")?;
            }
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
            shutdown_nix();
            if defaults.is_none() {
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
            ensure!(defaults.is_none(), "image init required");
            image::ready(std::path::Path::new("/run"))?;
            Frame::Exit(0)
        }
        Guest::Status => {
            let code = if defaults.is_none() {
                image::status(std::path::Path::new("/run"))?
            } else {
                guest_lock!(EXIT.lock().unwrap(), "lock.exit.status").and_then(
                    |(code, deadline)| deadline.is_none_or(|t| Instant::now() >= t).then_some(code),
                )
            };
            send(&s, &Frame::Data(serde_json::to_vec(&code)?))?;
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
        Guest::Main(job) => {
            ensure!(std::process::id() == 1, "Pasiv init required");
            launch(job, workload()?, Launch::Main(Some((r, s.try_clone()?))))?
        }
        Guest::Run(job) => launch(job, workload()?, Launch::Exec((r, s.try_clone()?)))?,
        Guest::Attach => {
            workload()?;
            attach(
                r,
                Arc::new(s.try_clone()?),
                guest_lock!(MAIN.lock().unwrap(), "lock.main.attach"),
            )?
        }
        Guest::Launch { tty } => {
            let defaults = workload()?;
            if defaults.args.is_empty() {
                return send(&s, &Frame::Exit(0));
            }
            launch(Job { tty, args: vec![] }, defaults, Launch::Main(None))?
        }
        Guest::Systemd => {
            workload()?;
            ensure!(systemd_error.is_empty(), "{systemd_error}");
            ensure!(
                fs::read_to_string("/proc/1/comm")?.trim() == "systemd",
                "systemd did not start"
            );
            Frame::Exit(0)
        }
    };
    let result = send(&s, &response);
    if attached
        && matches!(response, Frame::Exit(_) | Frame::ShellExit(_))
        && let Some((_, deadline)) = &mut *guest_lock!(EXIT.lock().unwrap(), "lock.exit.delivered")
    {
        *deadline = None;
    }
    result
}
fn poweroff() -> Result<()> {
    if std::process::id() != 1 {
        // The agent runs as a child when systemd takes over PID 1. Ask it to
        // start poweroff.target so units can run their normal stop jobs.
        // Use systemd's glibc SIGRTMIN (34), not the static agent's
        // musl SIGRTMIN (35), which would request a reboot instead.
        const SYSTEMD_POWEROFF: i32 = 34 + 4;
        use rustix_libc_wrappers::process::SignalExt;
        process::kill_process(
            Pid::INIT,
            Signal::from_raw(SYSTEMD_POWEROFF).context("invalid poweroff signal")?,
        )?;
        return Ok(());
    }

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
    if std::path::Path::new("/run/pasiv-nix-disk").exists() {
        // Release StoreFS (or the coordinator overlay) before its backing
        // filesystem. The tools VM keeps these mounts across exec calls.
        for path in [
            "/nix/store",
            "/tmp",
            "/nix/var",
            "/var/lib/pasiv-nix/nix-state/profiles",
            "/var/lib/pasiv-nix/nix-state/gcroots",
            "/var/lib",
            "/mnt",
        ] {
            if !std::path::Path::new(path).exists() {
                continue;
            }
            if let Err(error) = mount::unmount(path, mount::UnmountFlags::empty()) {
                eprintln!("pasiv: unmount {path}: {error}");
            }
        }
    }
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

fn start_systemd() -> Result<()> {
    // The agent must not report readiness before PID 1 has exec'd systemd.
    // The pipe closes on a successful exec. On failure keep PID 1 alive
    // while the agent returns the cause to the broker over vsock.
    let mut agent = Command::new("/proc/self/exe")
        .arg("--agent")
        .stdin(Stdio::piped())
        .spawn()?;
    let bin = [
        "/usr/lib/systemd/systemd",
        "/lib/systemd/systemd",
        "/sbin/init",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).exists());
    let error = match bin {
        Some(bin) => {
            // This is a VM with a writable root disk. In container mode
            // systemd skips the final filesystem sync and unmount.
            let error = Command::new(bin).exec();
            format!("cannot start {bin}: {error}")
        }
        None => {
            "systemd is missing from the guest disk. Install systemd before booting in systemd mode"
                .into()
        }
    };
    agent.stdin.take().unwrap().write_all(error.as_bytes())?;
    agent.wait()?;
    anyhow::bail!("{error}")
}

fn main() -> Result<()> {
    if std::process::id() != 1 && std::env::args_os().len() == 1 {
        return listen(None, String::new());
    }
    let mut systemd_error = String::new();
    let initrd = if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--agent")
    {
        process::setsid()?;
        std::io::stdin().read_to_string(&mut systemd_error)?;
        false
    } else {
        let (initrd, systemd) = init()?;
        if systemd {
            return start_systemd();
        }
        // BusyBox sends SIGTERM for reboot and SIGUSR2 for poweroff.
        let mut signals = signal_hook::iterator::Signals::new([SIGUSR2, SIGTERM])?;
        thread::spawn(move || {
            for signal in signals.forever() {
                shutdown_nix();
                rustix::fs::sync();
                let _ = system::reboot(if signal == SIGTERM {
                    RebootCommand::Restart
                } else {
                    RebootCommand::PowerOff
                });
            }
        });
        if std::process::id() == 1 {
            let mut chld = signal_hook::iterator::Signals::new([SIGCHLD])?;
            thread::spawn(move || {
                for _ in chld.forever() {
                    reap_orphans();
                }
            });
        }
        initrd
    };
    let defaults = if initrd {
        Defaults {
            env: vec![
                "PATH=/root/.nix-profile/bin:/bin".into(),
                "HOME=/root".into(),
                "USER=root".into(),
                "SHELL=/bin/sh".into(),
                "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt".into(),
            ],
            ..Defaults::default()
        }
    } else {
        match File::open("/.pasiv.json") {
            Ok(file) => serde_json::from_reader(file.take(4 << 20))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Defaults {
                env: vec![DEFAULT_PATH.into()],
                ..Defaults::default()
            },
            Err(e) => return Err(e.into()),
        }
    };
    listen(Some(defaults), systemd_error)
}

fn listen(defaults: Option<Defaults>, systemd_error: String) -> Result<()> {
    let defaults = defaults.map(Arc::new);
    let systemd_error = Arc::new(systemd_error);
    let listener = listener(1024)?;
    loop {
        let Ok((s, _)) = listener.accept() else {
            continue;
        };
        let s = UnixStream::from(std::os::fd::OwnedFd::from(s));
        let defaults = defaults.clone();
        let systemd_error = systemd_error.clone();
        thread::spawn(move || {
            if let Ok(peer) = s.try_clone()
                && let Err(e) = serve(peer, defaults.as_deref(), &systemd_error)
            {
                let _ = send(&s, &Frame::Error(format!("{e:#}").into_bytes()));
                let _ = send(&s, &Frame::Exit(127));
            }
            let _ = s.shutdown(std::net::Shutdown::Both);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infrastructure_agent_rejects_workload_requests() -> Result<()> {
        for request in [
            Guest::Run(Job::default()),
            Guest::Main(Job::default()),
            Guest::Attach,
            Guest::Launch { tty: false },
            Guest::Systemd,
        ] {
            let (client, server) = UnixStream::pair()?;
            send(&client, &request)?;
            assert!(serve(server, None, "").is_err());
        }
        Ok(())
    }

    #[test]
    fn drain_keeps_newest_bytes_across_streams() {
        let mut drain = Drain::default();
        drain.push(false, &vec![0; DRAIN_BYTES + 10]);
        drain.push(true, b"err");
        drain.push(false, b"out");
        assert_eq!(drain.0.len(), DRAIN_BYTES);
        assert!(
            drain
                .0
                .iter()
                .take(DRAIN_BYTES - 6)
                .all(|x| *x == (false, 0))
        );
        assert!(drain.0.iter().skip(DRAIN_BYTES - 6).copied().eq([
            (true, b'e'),
            (true, b'r'),
            (true, b'r'),
            (false, b'o'),
            (false, b'u'),
            (false, b't')
        ]));
    }

    #[test]
    fn replay_precedes_live_output_and_consumes_only_detached_bytes() -> Result<()> {
        let console = Console::default();
        let (writer, reader) = UnixStream::pair()?;
        let socket = Arc::new(writer);
        let mut reader = BufReader::new(reader);
        console.output(false, b"first");
        console.output(true, b"second");
        let (drain, rx) = console.subscribe(socket.clone())?;
        console.output(false, b"live");
        drain.replay(&socket)?;
        assert!(matches!(recv(&mut reader)?, Frame::Data(d) if d==b"first"));
        assert!(matches!(recv(&mut reader)?, Frame::Error(d) if d==b"second"));
        assert!(matches!(rx.try_recv()?, Frame::Data(d) if d==b"live"));
        console.disconnect(&socket);
        console.output(false, b"next");
        let (drain, _) = console.subscribe(socket.clone())?;
        drain.replay(&socket)?;
        assert!(matches!(recv(&mut reader)?, Frame::Data(d) if d==b"next"));
        console.disconnect(&socket);
        assert!(console.subscribe(socket)?.0.0.is_empty());
        Ok(())
    }

    #[test]
    fn ids_rejects_invalid_gid() -> Result<()> {
        let path = std::env::temp_dir().join(format!("pasiv-ids-{}", std::process::id()));
        fs::write(&path, "good:x:1000:1001\nbad:x:1002:notanumber\n")?;
        let file = path.to_str().unwrap();
        assert_eq!(ids("good", file)?, (1000, 1001));
        assert!(ids("bad", file).is_err());
        let _ = fs::remove_file(&path);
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
}

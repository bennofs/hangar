//! Guest-only init and independent vsock sessions.
mod memory;
use anyhow::{Context, Result, ensure};
use pasiv_guest::*;
use rustix::{
    mount::{self, MountFlags, UnmountFlags},
    process::{self, Pid, Signal},
    pty::{self, OpenptFlags},
    system::{self, RebootCommand},
    termios::{Winsize, tcsetwinsize},
};
use signal_hook::consts::{SIGTERM, SIGUSR2};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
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
    time::Duration,
};

fn mount(src: &str, target: &str, kind: &str, flags: MountFlags) -> Result<()> {
    fs::create_dir_all(target)?;
    mount::mount(src, target, kind, flags, None)?;
    Ok(())
}
fn init() -> Result<bool> {
    for (s, p) in [("devtmpfs", "/dev"), ("proc", "/proc"), ("sysfs", "/sys")] {
        mount(s, p, s, MountFlags::empty())?
    }
    let mut modules = fs::read_dir("/mods")?.collect::<std::io::Result<Vec<_>>>()?;
    modules.sort_by_key(|e| e.file_name());
    for m in modules {
        let data = fs::read(m.path())?;
        system::init_module(&data, c"")?;
    }
    for _ in 0..200 {
        if fs::metadata("/dev/vda").is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(10))
    }
    mount("devpts", "/dev/pts", "devpts", MountFlags::empty())?;
    let initrd = fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|arg| arg == "pasiv.initrd=1");
    if initrd {
        // Linux cannot pivot_root from the initial rootfs. Give sandboxed
        // Nix builds a regular mount of the same files, without touching vda.
        fs::create_dir_all("/root")?;
        mount::mount_bind("/", "/root")?;
    } else {
        mount_root()?;
    }
    for p in ["/dev", "/proc", "/sys"] {
        let target = format!("/root{p}");
        fs::create_dir_all(&target)?;
        mount::mount_move(p, target)?
    }
    std::env::set_current_dir("/root")?;
    process::chroot(".")?;
    if fs::create_dir("/tmp").is_ok() {
        fs::set_permissions("/tmp", fs::Permissions::from_mode(0o1777))?;
    }
    Ok(initrd)
}
// Keep filesystem probing inside the VM, including for raw uploads.
fn mount_disk(device: &str, target: &str, flags: MountFlags) -> Result<()> {
    mount(device, target, "ext4", flags)
        .or_else(|_| mount(device, target, "xfs", flags))
        .or_else(|_| mount(device, target, "btrfs", flags))
        .with_context(|| format!("cannot mount {device} as ext4, XFS or Btrfs"))
}
fn mount_root() -> Result<()> {
    mount_disk("/dev/vda", "/root", MountFlags::empty())?;
    mount("tmpfs", "/root/run", "tmpfs", MountFlags::empty())?;
    fs::copy("/bin/busybox", "/root/run/busybox")?;
    Ok(())
}
fn trim(path: &str) -> Result<()> {
    let output = Command::new("/run/busybox")
        .args(["fstrim", path])
        .output()?;
    ensure!(
        output.status.success(),
        "fstrim {path} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

// The maintenance initrd has no mounted workload or secondary disks.
fn trim_disk() -> Result<()> {
    let mut devices = Vec::new();
    for entry in fs::read_dir("/sys/block/vda")? {
        let entry = entry?;
        if entry.path().join("partition").is_file() {
            devices.push(format!("/dev/{}", entry.file_name().to_string_lossy()));
        }
    }
    if devices.is_empty() {
        devices.push("/dev/vda".into());
    }
    let mut trimmed = false;
    for device in devices {
        let flags = MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC;
        // A partitioned disk may also contain swap or an EFI system partition.
        if mount_disk(&device, "/mnt", flags).is_err() {
            continue;
        }
        let result = trim("/mnt");
        mount::unmount("/mnt", UnmountFlags::empty()).context("unmount after trim")?;
        result.with_context(|| format!("FITRIM failed on {device}"))?;
        trimmed = true;
    }
    ensure!(
        trimmed,
        "no mountable ext4, XFS or Btrfs filesystem on /dev/vda"
    );
    Ok(())
}
fn ip_command(args: &str) -> Result<String> {
    let output = Command::new("/run/busybox")
        .arg("ip")
        .args(args.split_whitespace())
        .output()?;
    ensure!(
        output.status.success(),
        "ip {args} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn identity(host: String, net: [String; 4], bits: u8) -> Result<()> {
    if net[0].is_empty() {
        system::sethostname(host.as_bytes())?;
        ip_command("link set lo up")?;
        return Ok(());
    }
    system::sethostname(host.as_bytes())?;
    let [ip, gw, ip6, gw6] = net;
    for args in [
        "link set lo up".to_string(),
        "link set eth0 down".into(),
        "link set eth0 up".into(),
        "addr flush dev eth0".into(),
        format!("addr add {ip}/{bits} dev eth0"),
        format!("-6 addr add {ip6}/64 dev eth0"),
    ] {
        ip_command(&args)?;
    }
    ip_command(&format!("-4 route replace default via {gw}"))?;
    ip_command(&format!("-6 route replace default via {gw6} dev eth0"))?;
    let _ = fs::create_dir_all("/etc");
    if !std::path::Path::new("/etc/resolv.conf").exists() {
        let _ = fs::write("/etc/resolv.conf", "nameserver 1.1.1.1\n");
    }
    Ok(())
}
fn ids(name: &str, file: &str) -> Result<(u32, u32)> {
    if name.is_empty() {
        return Ok((0, 0));
    }
    for line in fs::read_to_string(file).unwrap_or_default().lines() {
        let a: Vec<_> = line.split(':').collect();
        if a.len() >= 4 && (a[0] == name || a[2] == name) {
            return Ok((a[2].parse()?, a[3].parse().unwrap_or(0)));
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
        let mut state = self.0.lock().unwrap();
        ensure!(state.client.is_none(), "workload already attached");
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        state.client = Some(Client { socket, tx });
        // Switch to the live queue atomically. Replay outside the lock.
        Ok((std::mem::take(&mut state.drain), rx))
    }
    fn output(&self, err: bool, bytes: &[u8]) {
        let mut state = self.0.lock().unwrap();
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
        self.0
            .lock()
            .unwrap()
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
                    if send(&*s.lock().unwrap(), &output_frame(err, b[..n].to_vec())).is_err() {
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
                if let Some(f) = &*job.input.lock().unwrap() {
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
            Frame::Input(n) if !persistent => {
                let mut input = job.input.lock().unwrap();
                let Some(f) = input.as_mut() else { break };
                if std::io::copy(&mut r.by_ref().take(n.into()), f).ok() != Some(n.into()) {
                    break;
                }
            }
            Frame::Data(b) => {
                if let Some(f) = job.input.lock().unwrap().as_mut() {
                    let _ = f.write_all(&b);
                }
            }
            Frame::Eof => {
                let mut input = job.input.lock().unwrap();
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

fn attach(r: BufReader<UnixStream>, socket: Arc<UnixStream>) -> Result<Frame> {
    let (job, drain, rx) = {
        let mut main = MAIN.lock().unwrap();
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
    Detached,
}

fn launch(job: Job, defaults: &Defaults, mode: Launch) -> Result<Frame> {
    let console = Arc::new(Console::default());
    let mut exec_input = None;
    let w = match mode {
        Launch::Exec((r, s)) => {
            exec_input = Some(r);
            Output::Exec(Arc::new(Mutex::new(s)))
        }
        Launch::Detached => Output::Main(console.clone()),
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
    let mut child = cmd.spawn().context("starting guest workload")?;
    drop(cmd);
    let pid = Pid::from_child(&child);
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
    let wait = move || -> Result<i32> {
        let status = child.wait()?;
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
            let _ = process::kill_process_group(pid, Signal::HUP);
        });
        return Ok(Frame::Exit(wait()?));
    }
    *MAIN.lock().unwrap() = Some(Main::Running(job));
    thread::spawn(move || {
        let code = wait().unwrap_or(127);
        let exit = if shell {
            Frame::ShellExit(code)
        } else {
            Frame::Exit(code)
        };
        let mut main = MAIN.lock().unwrap();
        let mut state = console.0.lock().unwrap();
        *EXIT.lock().unwrap() = Some(code);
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
    Ok(Frame::Exit(0))
}
static EXIT: Mutex<Option<i32>> = Mutex::new(None);
fn serve(s: UnixStream, defaults: &Defaults, systemd_error: &str) -> Result<()> {
    let mut r = BufReader::new(s.try_clone()?);
    let response = match recv(&mut r)? {
        Guest::Identity(h, n, bits) => {
            identity(h, n, bits)?;
            Frame::Exit(0)
        }
        Guest::Poweroff => {
            poweroff()?;
            Frame::Exit(0)
        }
        Guest::TrimRoot => {
            trim("/")?;
            Frame::Exit(0)
        }
        Guest::TrimDisk => {
            trim_disk()?;
            Frame::Exit(0)
        }
        Guest::Sync => {
            rustix::fs::sync();
            Frame::Exit(0)
        }
        Guest::Status => {
            send(
                &s,
                &Frame::Data(serde_json::to_vec(&*EXIT.lock().unwrap())?),
            )?;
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
        Guest::Run(job) => launch(job, defaults, Launch::Exec((r, s.try_clone()?)))?,
        Guest::Attach => attach(r, Arc::new(s.try_clone()?))?,
        Guest::Launch(job) => {
            if job.args.is_empty() && defaults.args.is_empty() {
                return send(&s, &Frame::Exit(0));
            }
            launch(job, defaults, Launch::Detached)?
        }
        Guest::Systemd => {
            ensure!(systemd_error.is_empty(), "{systemd_error}");
            ensure!(
                fs::read_to_string("/proc/1/comm")?.trim() == "systemd",
                "systemd did not start"
            );
            Frame::Exit(0)
        }
    };
    send(&s, &response)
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
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(5) && user_tasks_running()? {
        thread::sleep(Duration::from_millis(25));
    }
    let _ = kill(all, Sig::SIGKILL);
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
    let mut systemd_error = String::new();
    let initrd = if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--agent")
    {
        process::setsid()?;
        std::io::stdin().read_to_string(&mut systemd_error)?;
        false
    } else {
        let initrd = init()?;
        if fs::read_to_string("/proc/cmdline")?
            .split_whitespace()
            .any(|a| a == "pasiv.systemd=1")
        {
            return start_systemd();
        }
        // BusyBox sends SIGTERM for reboot and SIGUSR2 for poweroff.
        let mut signals = signal_hook::iterator::Signals::new([SIGUSR2, SIGTERM])?;
        thread::spawn(move || {
            for signal in signals.forever() {
                rustix::fs::sync();
                let _ = system::reboot(if signal == SIGTERM {
                    RebootCommand::Restart
                } else {
                    RebootCommand::PowerOff
                });
            }
        });
        initrd
    };
    let defaults = Arc::new(if initrd {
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
    });
    let systemd_error = Arc::new(systemd_error);
    let listener = Socket::new(Domain::VSOCK, Type::STREAM, None)?;
    listener.bind(&SockAddr::vsock(u32::MAX, 1024))?;
    listener.listen(128)?;
    loop {
        let Ok((s, _)) = listener.accept() else {
            continue;
        };
        let s = UnixStream::from(std::os::fd::OwnedFd::from(s));
        let defaults = defaults.clone();
        let systemd_error = systemd_error.clone();
        thread::spawn(move || {
            if let Ok(peer) = s.try_clone()
                && let Err(e) = serve(peer, &defaults, &systemd_error)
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
}

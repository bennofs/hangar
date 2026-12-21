//! Guest-only init and independent vsock sessions.
mod protocol;
use anyhow::{Context, Result, ensure};
use protocol::*;
use rustix::{
    process::{self, Pid, Signal},
    pty::{self, OpenptFlags},
    system::{self, RebootCommand},
    termios::{Winsize, tcsetwinsize},
};
use serde::{Deserialize, Serialize};
use signal_hook::consts::{SIGCHLD, SIGTERM, SIGUSR2};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        net::UnixStream,
        process::{CommandExt, ExitStatusExt},
    },
    process::{Command, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

fn listener(port: u32) -> Result<Socket> {
    let listener = Socket::new(Domain::VSOCK, Type::STREAM, None)?;
    listener.bind(&SockAddr::vsock(u32::MAX, port))?;
    listener.listen(128)?;
    Ok(listener)
}

pub fn send(mut w: impl Write, msg: &impl Serialize) -> Result<()> {
    w.write_all(&serde_cbor::to_vec(msg)?)?;
    Ok(())
}

pub fn recv<T: serde::de::DeserializeOwned>(r: &mut impl BufRead) -> Result<T> {
    recv_limited(r, 4 << 20)
}

// Deserialize exactly one item. Keep the buffered reader across calls so
// bytes from the next item survive read-ahead. Limit each item independently.
pub fn recv_limited<T: serde::de::DeserializeOwned>(r: &mut impl BufRead, limit: u64) -> Result<T> {
    let mut decoder = serde_cbor::Deserializer::from_reader(r.take(limit));
    Ok(T::deserialize(&mut decoder)?)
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

fn ids(name: &str, file: &str) -> Result<(u32, u32)> {
    if name.is_empty() {
        return Ok((0, 0));
    }
    for line in fs::read_to_string(file).unwrap_or_default().lines() {
        let a: Vec<_> = line.split(':').collect();
        if a.len() >= 4 && (a[0] == name || a[2] == name) {
            let id = a[2].parse()?;
            // The fourth group field lists members, while passwd stores a GID.
            return Ok((
                id,
                if file == "/etc/group" {
                    id
                } else {
                    a[3].parse()?
                },
            ));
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
    let mut argv = defaults.entrypoint.iter().chain(args);
    let mut cmd = if tty {
        // setsid execs the job in place, keeping its PID for group signals.
        let mut cmd = Command::new("/run/busybox");
        cmd.arg("setsid");
        cmd.arg("-c");
        cmd.arg("--").args(argv);
        cmd
    } else {
        let mut cmd = Command::new(argv.next().unwrap());
        cmd.process_group(0).args(argv);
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
        let main = MAIN.lock().unwrap();
        ensure!(
            main.is_none() && !EXITED.load(Ordering::Acquire),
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
        let mut main = MAIN.lock().unwrap();
        let mut state = console.0.lock().unwrap();
        // Give the attached stream a chance to write its final frame before
        // the supervisor powers off. A broken client must not delay it forever.
        EXITED.store(true, Ordering::Release);
        if let Some(client) = state.client.take() {
            *main = None;
            let _ = client.tx.send(exit);
        } else {
            *main = Some(Main::Exited {
                tty,
                drain: std::mem::take(&mut state.drain),
                exit,
            });
        }
        drop(state);
        drop(main);
        let _guard = DELIVERED_SIGNAL
            .wait_timeout_while(DELIVERED.lock().unwrap(), Duration::from_secs(2), |sent| {
                !*sent
            })
            .unwrap();
        if let Err(e) = publish("exit", &code.to_string()) {
            eprintln!("pasiv: cannot publish workload exit: {e}");
        }
    });
    // Register the caller before another attach or the exit handler can take the slot.
    if let Some((r, s)) = attachment {
        return attach(r, Arc::new(s), slot);
    }
    Ok(Frame::Exit(0))
}

static EXITED: AtomicBool = AtomicBool::new(false);
static DELIVERED: Mutex<bool> = Mutex::new(false);
static DELIVERED_SIGNAL: Condvar = Condvar::new();
fn serve(s: UnixStream, defaults: &Defaults) -> Result<()> {
    let mut r = BufReader::new(s.try_clone()?);
    let request = recv(&mut r)?;
    let attached = matches!(request, Guest::Main(_) | Guest::Attach);
    let response = match request {
        Guest::Main(job) => {
            ensure!(std::process::id() == 1, "Pasiv init required");
            launch(job, defaults, Launch::Main(Some((r, s.try_clone()?))))?
        }
        Guest::Run(job) => launch(job, defaults, Launch::Exec((r, s.try_clone()?)))?,
        Guest::Attach => attach(r, Arc::new(s.try_clone()?), MAIN.lock().unwrap())?,
    };
    let result = send(&s, &response);
    if attached && matches!(response, Frame::Exit(_) | Frame::ShellExit(_)) {
        *DELIVERED.lock().unwrap() = true;
        DELIVERED_SIGNAL.notify_one();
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

fn nix_active() -> bool {
    std::path::Path::new("/run/pasiv-nix-active").exists()
}

// The failed VM may be discarded as soon as the server reads our error.
// Only forward a bounded diagnostic from the Nix client, never the full log.
fn nix_startup_error(log: impl Read) -> Option<String> {
    let mut text = String::new();
    log.take(2048).read_to_string(&mut text).ok()?;
    text.lines().rev().find_map(|line| {
        let detail = line
            .strip_prefix("pasiv-nix-client: ")
            .or_else(|| line.strip_prefix("pasiv-nix-boot: "))?
            .trim();
        (!detail.is_empty() && !detail.contains(char::is_control)).then(|| detail.to_owned())
    })
}

fn nix_boot(action: &str) -> Result<()> {
    // Keep the orphan reaper from collecting our helper before wait().
    let mut direct = DIRECT_CHILDREN.lock().unwrap();
    let mut command = Command::new("/bin/pasiv-nix-boot");
    if action == "restore" {
        command.stderr(Stdio::piped());
    }
    let mut child = command.arg(action).spawn()?;
    let pid = child.id() as i32;
    direct.insert(pid);
    drop(direct);
    // Restore can fail before the daemon creates its log. Drain the pipe
    // even after the diagnostic limit so a verbose helper can exit.
    let boot_error = child.stderr.take().and_then(|mut stderr| {
        let detail = nix_startup_error(&mut stderr);
        let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        detail
    });
    let result = child.wait();
    DIRECT_CHILDREN.lock().unwrap().remove(&pid);
    let status = result?;
    if !status.success() {
        if action == "restore"
            && let Ok(log) = File::open("/run/pasiv-nix.log")
            && let Some(detail) = nix_startup_error(log)
        {
            anyhow::bail!("Nix restore failed: {detail}");
        }
        if let Some(detail) = boot_error {
            anyhow::bail!("Nix {action} failed: {detail}");
        }
        anyhow::bail!("Nix {action} failed ({status})");
    }
    Ok(())
}

fn start_systemd() -> Result<()> {
    // The agent must not report readiness before PID 1 has exec'd systemd.
    // The pipe closes on a successful exec. On failure keep PID 1 alive
    // while the agent writes the cause to the readiness file.
    let mut agent = Command::new("/proc/self/exe")
        .arg("--agent")
        .stdin(Stdio::piped())
        .spawn()?;
    // NixOS must run stage 2 before it execs systemd.
    let bin = if nix_active() {
        Some("/sbin/init")
    } else {
        [
            "/usr/lib/systemd/systemd",
            "/lib/systemd/systemd",
            "/sbin/init",
        ]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    };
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

fn publish(name: &str, value: &str) -> Result<()> {
    let path = format!("/run/pasiv-{name}");
    let tmp = format!("{path}.tmp");
    fs::write(&tmp, value)?;
    fs::rename(tmp, path)?;
    Ok(())
}

fn main() -> Result<()> {
    if std::env::args_os()
        .next()
        .is_some_and(|p| std::path::Path::new(&p).ends_with("pasiv-poweroff"))
    {
        return poweroff();
    }
    if let Err(e) = boot() {
        eprintln!("pasiv: {e:#}");
        publish("ready", &format!("{e:#}"))?;
        // Keep PID 1 alive until the server has read the error.
        loop {
            thread::park();
        }
    }
    Ok(())
}

fn boot() -> Result<()> {
    let mode = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "container".into());
    let temporary = std::env::var("PASIV_EXEC").as_deref() == Ok("1");
    if mode == "--agent" {
        process::setsid()?;
        let mut error = String::new();
        std::io::stdin().read_to_string(&mut error)?;
        ensure!(error.is_empty(), "{error}");
        // exec changes /proc/1/comm before systemd sets up signal handling.
        // An immediate stop can otherwise lose the poweroff request. Wait
        // for the manager's private control socket, not for individual units.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !std::path::Path::new("/run/systemd/private").try_exists()? {
            ensure!(
                std::time::Instant::now() < deadline,
                "systemd did not create its private control socket"
            );
            thread::sleep(Duration::from_millis(10));
        }
        ensure!(
            fs::read_to_string("/proc/1/comm")?.trim() == "systemd",
            "systemd did not start"
        );
    } else {
        ensure!(std::process::id() == 1, "expected PID 1");
        ensure!(
            matches!(mode.as_str(), "container" | "systemd"),
            "unknown init mode"
        );
        let systemd = mode == "systemd" && !temporary;
        if systemd {
            std::os::unix::fs::symlink("/.pasiv-init", "/run/pasiv-poweroff")?;
        } else {
            let mut signals = signal_hook::iterator::Signals::new([SIGUSR2, SIGTERM])?;
            thread::spawn(move || {
                for signal in signals.forever() {
                    if nix_active() {
                        if let Err(error) = nix_boot("shutdown") {
                            eprintln!("pasiv: {error:#}");
                        }
                        // Interactive Bash ignores SIGTERM. Hang up the Nix
                        // console on explicit poweroff, including detached shells.
                        if signal == SIGUSR2
                            && let Some(Main::Running(job)) = MAIN.lock().unwrap().as_ref()
                            && job.tty
                        {
                            let _ = process::kill_process(job.pid, Signal::HUP);
                        }
                    }
                    if signal == SIGUSR2 {
                        let _ = poweroff();
                    } else {
                        rustix::fs::sync();
                        let _ = system::reboot(RebootCommand::Restart);
                    }
                }
            });
            let mut chld = signal_hook::iterator::Signals::new([SIGCHLD])?;
            thread::spawn(move || {
                for _ in chld.forever() {
                    reap_orphans();
                }
            });
        }
        Command::new("/run/pasiv-agent")
            .stdin(Stdio::null())
            .spawn()?;
        while !std::path::Path::new("/run/pasiv-start").try_exists()? {
            thread::sleep(Duration::from_millis(10));
        }
        // The guest agent has brought up networking. Restore the shared
        // store before launching stage 2 or any installed workload.
        if std::path::Path::new("/etc/pasiv-nix-client").try_exists()? {
            nix_boot("restore")?;
        }
        if systemd {
            return start_systemd();
        }
    }
    let defaults: Arc<Defaults> = Arc::new(match File::open("/.pasiv.json") {
        Ok(file) => serde_json::from_reader(file.take(4 << 20))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Defaults {
            env: vec![DEFAULT_PATH.into()],
            ..Defaults::default()
        },
        Err(e) => return Err(e.into()),
    });
    let listener = listener(PORT)?;
    if mode == "container" && !temporary && !defaults.args.is_empty() {
        let tty = std::env::var("PASIV_TTY").as_deref() == Ok("1");
        launch(Job { tty, args: vec![] }, &defaults, Launch::Main(None))?;
    }
    publish("ready", "ok")?;
    loop {
        let Ok((s, _)) = listener.accept() else {
            continue;
        };
        let s = UnixStream::from(std::os::fd::OwnedFd::from(s));
        let defaults = defaults.clone();
        thread::spawn(move || {
            if let Ok(peer) = s.try_clone()
                && let Err(e) = serve(peer, &defaults)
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
    fn report_only_nix_startup_errors() {
        assert_eq!(
            nix_startup_error(&b"pasiv-nix-boot: missing store PMEM\n"[..]).as_deref(),
            Some("missing store PMEM")
        );
        let log = b"unrelated output\npasiv-nix-client: invalid store path\n";
        assert_eq!(
            nix_startup_error(&log[..]).as_deref(),
            Some("invalid store path")
        );
        assert_eq!(
            nix_startup_error(&b"pasiv-nix-client: bad\x1b[0m"[..]),
            None
        );
        assert_eq!(nix_startup_error(&b"other log output"[..]), None);
    }

    #[test]
    fn entrypoint_wraps_commands_without_reparsing_arguments() -> Result<()> {
        let defaults: Defaults =
            serde_json::from_str(r#"{"entrypoint":["/bin/bash","-c","exec \"$@\"","nix"]}"#)?;
        let args = ["printf".into(), "a b;$HOME".into()];
        for tty in [false, true] {
            let command = command(&args, tty, &defaults)?;
            let argv: Vec<_> = std::iter::once(command.get_program())
                .chain(command.get_args())
                .collect();
            let expected: Vec<_> = defaults
                .entrypoint
                .iter()
                .chain(&args)
                .map(std::ffi::OsStr::new)
                .collect();
            assert!(argv.ends_with(&expected));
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

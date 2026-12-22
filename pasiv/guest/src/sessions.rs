//! Tools workload protocol, independent of the private infrastructure RPCs.
use super::*;
use serde::Deserialize;

#[derive(Deserialize)]
struct Job {
    args: Vec<String>,
    tty: bool,
}
#[derive(Deserialize)]
enum Session {
    Run(Job),
    Main(Job),
    Attach,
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
fn command(args: &[String], tty: bool) -> Result<Command> {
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
    cmd.env("PATH", "/root/.nix-profile/bin:/bin")
        .env("HOME", "/root")
        .env("USER", "root")
        .env("SHELL", "/bin/sh")
        .env("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt");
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
    Main(Connection),
}

fn launch(job: Job, mode: Launch) -> Result<Frame> {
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
    let (r, socket, output) = match mode {
        Launch::Exec((r, s)) => (r, None, Output::Exec(Arc::new(Mutex::new(s)))),
        Launch::Main((r, s)) => (r, Some(s), Output::Main(console.clone())),
    };
    let args = &job.args;
    let mut cmd = command(args, job.tty)?;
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
        pumps.push(pump(m.try_clone()?, output, false));
        m
    } else {
        pumps.push(pump(child.stdout.take().unwrap(), output.clone(), false));
        pumps.push(pump(child.stderr.take().unwrap(), output, true));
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
    let Some(socket) = socket else {
        thread::spawn(move || {
            read_input(&job, r, false);
            let reaped = reaped.lock().unwrap();
            if !*reaped {
                let _ = process::kill_process_group(pid, Signal::HUP);
            }
        });
        return Ok(Frame::Exit(wait()?));
    };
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
        let attached = state.client.is_some();
        *guest_lock!(EXIT.lock().unwrap(), "lock.exit.write", return) = Some(attached);
        if let Some(client) = state.client.take() {
            *main = None;
            drop(state);
            drop(main);
            if client.tx.try_send(exit).is_err() {
                let _ = client.socket.shutdown(std::net::Shutdown::Both);
            }
        } else {
            // A reconnect racing shutdown can still replay detached output.
            *main = Some(Main::Exited {
                tty,
                drain: std::mem::take(&mut state.drain),
                exit,
            });
            drop(state);
            drop(main);
        }
        if attached {
            let _delivery = DELIVERED.wait_timeout_while(
                EXIT.lock().unwrap(),
                Duration::from_secs(2),
                |pending| *pending == Some(true),
            );
        }
        if let Err(e) = fs::write("/run/pasiv-exit", code.to_string()) {
            eprintln!("reporting exit: {e}");
        }
    });
    // Register the caller before another attach or the exit handler can take the slot.
    attach(r, Arc::new(socket), slot)
}
static EXIT: Mutex<Option<bool>> = Mutex::new(None);
static DELIVERED: std::sync::Condvar = std::sync::Condvar::new();

pub fn serve(s: UnixStream) -> Result<()> {
    let mut r = BufReader::new(s.try_clone()?);
    let request: Session = recv(&mut r)?;
    let attached = !matches!(request, Session::Run(_));
    let peer = s.try_clone()?;
    let response = match request {
        Session::Main(job) => launch(job, Launch::Main((r, peer)))?,
        Session::Run(job) => launch(job, Launch::Exec((r, peer)))?,
        Session::Attach => attach(
            r,
            Arc::new(peer),
            guest_lock!(MAIN.lock().unwrap(), "lock.main.attach"),
        )?,
    };
    let result = send(&s, &response);
    if attached && matches!(response, Frame::Exit(_) | Frame::ShellExit(_)) {
        *guest_lock!(EXIT.lock().unwrap(), "lock.exit.delivered") = Some(false);
        DELIVERED.notify_one();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tools_accept_the_image_protocol_and_reject_control_requests() -> Result<()> {
        for tag in ["Run", "Main"] {
            let bytes =
                serde_cbor::to_vec(&serde_json::json!({(tag): {"args":["true"], "tty":false}}))?;
            let request: Session = serde_cbor::from_slice(&bytes)?;
            assert!(matches!(
                (tag, request),
                ("Run", Session::Run(_)) | ("Main", Session::Main(_))
            ));
        }
        let attach = serde_cbor::to_vec(&"Attach")?;
        assert!(matches!(
            serde_cbor::from_slice::<Session>(&attach)?,
            Session::Attach
        ));
        for request in [Guest::Sync, Guest::Poweroff, Guest::Ready] {
            assert!(serde_cbor::from_slice::<Session>(&serde_cbor::to_vec(&request)?).is_err());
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
}

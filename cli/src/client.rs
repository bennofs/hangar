//! Unprivileged frontend. No catalog or jail access.
use super::*;
use std::io::{self, BufRead, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
static INTERRUPT: AtomicBool = AtomicBool::new(false);
static RESIZE: AtomicBool = AtomicBool::new(true);
extern "C" fn signal(sig: i32) {
    if sig == libc::SIGINT {
        INTERRUPT.store(true, Ordering::Relaxed)
    } else {
        RESIZE.store(true, Ordering::Relaxed)
    }
}
struct Terminal(libc::termios);
impl Drop for Terminal {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
    }
}
fn interactive(mut r: BufReader<UnixStream>, tty: bool) -> Result<i32> {
    let _terminal = unsafe {
        libc::signal(libc::SIGINT, signal as *const () as _);
        libc::signal(libc::SIGWINCH, signal as *const () as _);
        if tty && libc::isatty(0) == 1 {
            let mut term = std::mem::zeroed();
            cvt(libc::tcgetattr(0, &mut term))?;
            let guard = Terminal(term);
            libc::cfmakeraw(&mut term);
            cvt(libc::tcsetattr(0, libc::TCSANOW, &term))?;
            Some(guard)
        } else {
            None
        }
    };
    let w = ArcWriter::new(Mutex::new(r.get_ref().try_clone()?));
    let input = w.clone();
    thread::spawn(move || {
        let mut b = [0; 8192];
        while let Ok(n) = io::stdin().read(&mut b) {
            if send(
                &*input.lock().unwrap(),
                &if n == 0 {
                    Frame::Eof
                } else {
                    Frame::Data(b[..n].to_vec())
                },
            )
            .is_err()
                || n == 0
            {
                break;
            }
        }
    });
    thread::spawn(move || {
        loop {
            if INTERRUPT.swap(false, Ordering::Relaxed) {
                let _ = send(&*w.lock().unwrap(), &Frame::Interrupt);
            }
            if tty && RESIZE.swap(false, Ordering::Relaxed) {
                unsafe {
                    let mut ws: libc::winsize = std::mem::zeroed();
                    if libc::ioctl(0, libc::TIOCGWINSZ, &mut ws) == 0 {
                        let _ = send(&*w.lock().unwrap(), &Frame::Size(ws.ws_row, ws.ws_col));
                    }
                }
            }
            thread::sleep(Duration::from_millis(30))
        }
    });
    loop {
        ensure!(
            !r.fill_buf()?.is_empty(),
            "guest session ended before reporting an exit status"
        );
        match recv(&mut r)? {
            Frame::Data(d) => {
                io::stdout().write_all(&d)?;
                io::stdout().flush()?
            }
            Frame::Error(d) => io::stderr().write_all(&d)?,
            Frame::Exit(n) => return Ok(n),
            _ => bail!("unexpected guest frame"),
        }
    }
}
type ArcWriter = std::sync::Arc<Mutex<UnixStream>>;
pub fn connect(q: &mut Request) -> Result<UnixStream> {
    q.token = match env::var("PASIV_TOKEN") {
        Ok(token) => Some(token),
        Err(env::VarError::NotPresent) => login::saved()?,
        Err(e) => return Err(e.into()),
    };
    let endpoint = if q.token.is_some() { "api" } else { "local" };
    UnixStream::connect(sockets().join(endpoint)).context("cannot connect to pasiv service")
}
pub fn request(mut q: Request) -> Result<()> {
    if let Op::Run {
        initrd: true,
        command,
        tty,
        detach: false,
        ..
    } = &mut q.op
        && command.is_empty()
        && io::stdin().is_terminal()
    {
        *tty = true;
    }
    let mut s = connect(&mut q)?;
    let mut archive = None;
    if let Op::Image(ImageOp::Import {
        source,
        client_pull,
        raw,
        ..
    }) = &q.op
        && !server_fetch(source, *raw, *client_pull)?
    {
        archive = Some(if *raw {
            let disk = File::open(source)?;
            check_raw_size(disk.metadata()?.len())?;
            disk
        } else if *client_pull {
            let d = env::temp_dir().join(random(16)?);
            fs::create_dir(&d)?;
            let path = d.join("archive");
            let result = run(Command::new("skopeo").args([
                "copy",
                "--preserve-digests",
                source,
                &format!("oci-archive:{}", path.display()),
            ]))
            .and_then(|_| Ok(File::open(&path)?));
            fs::remove_dir_all(d)?;
            result?
        } else {
            File::open(source)?
        });
    }
    let sent = (|| -> Result<()> {
        send(&s, &q)?;
        if let Some(f) = archive {
            let size = f.metadata()?.len();
            send(&s, &size)?;
            ensure!(io::copy(&mut f.take(size), &mut s)? == size, "short upload");
        } else if matches!(q.op, Op::Image(ImageOp::Import { .. })) {
            s.shutdown(std::net::Shutdown::Write)?;
        }
        Ok(())
    })();
    // An early rejection can interrupt the body. Prefer the broker's
    // explanation, but preserve local errors if no response is available.
    if sent.is_err() {
        let _ = s.shutdown(std::net::Shutdown::Write);
    }
    let mut r = BufReader::new(s);
    let response: Result<Value> = recv(&mut r);
    if let Ok(v) = &response
        && let Some(e) = v["error"].as_str()
    {
        bail!("{e}")
    }
    sent?;
    let response = response?;
    if response["stream"] == true {
        let tty = matches!(q.op, Op::Run { tty: true, .. } | Op::Exec { tty: true, .. });
        std::process::exit(interactive(r, tty)?);
    }
    if let Op::Image(ImageOp::Export { path, .. }) = q.op {
        let n = response["bytes"].as_u64().context("missing archive")?;
        let tmp = path.with_file_name(format!(".pasiv-{}", random(12)?));
        let mut out = File::create_new(&tmp)?;
        let result = (|| -> Result<()> {
            if response["raw"] == true {
                copy_raw(r, &mut out, n, None)?;
            } else {
                ensure!(io::copy(&mut r.take(n), &mut out)? == n, "short export");
            }
            out.sync_all()?;
            // Publish a complete file without replacing an existing path.
            let from = std::ffi::CString::new(tmp.as_os_str().as_encoded_bytes())?;
            let to = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
            unsafe {
                cvt(libc::renameat2(
                    libc::AT_FDCWD,
                    from.as_ptr(),
                    libc::AT_FDCWD,
                    to.as_ptr(),
                    libc::RENAME_NOREPLACE,
                ))?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        return result;
    }
    match &response["ok"] {
        Value::Null => {}
        Value::String(s) => println!("{s}"),
        v => println!("{}", serde_json::to_string_pretty(v)?),
    }
    Ok(())
}

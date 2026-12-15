//! Unprivileged frontend. No catalog or jail access.
use super::*;
use rustix::termios::{self, OptionalActions, Termios};
use std::io::{self, BufRead, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
static INTERRUPT: AtomicBool = AtomicBool::new(false);
static RESIZE: AtomicBool = AtomicBool::new(true);

struct Terminal(Termios);
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(io::stdin(), OptionalActions::Now, &self.0);
    }
}
fn interactive(mut r: BufReader<UnixStream>, tty: bool) -> Result<i32> {
    signal_hook::flag::register(libc::SIGINT, &INTERRUPT)?;
    signal_hook::flag::register(libc::SIGWINCH, &RESIZE)?;
    let _terminal = if tty && io::stdin().is_terminal() {
        let mut term = termios::tcgetattr(io::stdin())?;
        let guard = Terminal(term.clone());
        term.make_raw();
        termios::tcsetattr(io::stdin(), OptionalActions::Now, &term)?;
        Some(guard)
    } else {
        None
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
            if tty
                && RESIZE.swap(false, Ordering::Relaxed)
                && let Ok(ws) = termios::tcgetwinsize(io::stdin())
            {
                let _ = send(&*w.lock().unwrap(), &Frame::Size(ws.ws_row, ws.ws_col));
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
    if matches!(q.op, Op::Image(ImageOp::Import { .. })) {
        return crate::import::run_import(q);
    }
    let (mut r, response) = exchange(&mut q)?;
    if response["stream"] == true {
        let tty = matches!(q.op, Op::Run { tty: true, .. } | Op::Exec { tty: true, .. });
        std::process::exit(interactive(r, tty)?);
    }
    if let Op::Image(ImageOp::Export { path, .. }) = q.op {
        let n = response["bytes"].as_u64().context("missing disk size")?;
        let tmp = path.with_file_name(format!(".pasiv-{}", random(12)?));
        let mut out = File::create_new(&tmp)?;
        let result = (|| -> Result<()> {
            use std::io::{Seek, SeekFrom};
            out.set_len(n)?;
            let mut end = 0;
            loop {
                let (offset, len): (u64, u64) = recv(&mut r)?;
                if (offset, len) == (n, 0) {
                    break;
                }
                ensure!(
                    offset >= end && offset < n && len > 0 && len <= n - offset,
                    "invalid disk extent"
                );
                out.seek(SeekFrom::Start(offset))?;
                ensure!(
                    io::copy(&mut r.by_ref().take(len), &mut out)? == len,
                    "short export"
                );
                end = offset + len;
            }
            out.sync_all()?;
            // Publish a complete file without replacing an existing path.
            use rustix::fs::{CWD, RenameFlags, renameat_with};
            renameat_with(CWD, &tmp, CWD, path, RenameFlags::NOREPLACE)?;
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
pub fn exchange(q: &mut Request) -> Result<(BufReader<UnixStream>, Value)> {
    let s = connect(q)?;
    let mut r = BufReader::new(s);
    if let Err(error) = send(r.get_ref(), q) {
        // Under descriptor pressure the broker can reject us before we write.
        if error
            .downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
            && let Ok(response) = recv::<Value>(&mut r)
            && let Some(message) = response["error"].as_str()
        {
            bail!("{message}");
        }
        return Err(error);
    }
    let response: Value = recv(&mut r)?;
    if let Some(e) = response["error"].as_str() {
        bail!("{e}")
    }
    Ok((r, response))
}

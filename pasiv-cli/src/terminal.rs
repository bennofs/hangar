use super::*;
use rustix::termios::{self, OptionalActions, Termios};
use std::io::{self, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
static INTERRUPT: AtomicBool = AtomicBool::new(false);
static RESIZE: AtomicBool = AtomicBool::new(true);

struct Terminal(Termios);
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(io::stdin(), OptionalActions::Now, &self.0);
    }
}
pub fn interactive(
    mut r: BufReader<UnixStream>,
    tty: bool,
    target: Option<(Api, Value)>,
) -> Result<Option<i32>> {
    let target = target.filter(|_| tty || io::stdin().is_terminal());
    let detachable = target.is_some();
    signal_hook::flag::register(libc::SIGINT, &INTERRUPT)?;
    signal_hook::flag::register(libc::SIGWINCH, &RESIZE)?;
    let _terminal = if (tty || detachable) && io::stdin().is_terminal() {
        let mut term = termios::tcgetattr(io::stdin())?;
        let guard = Terminal(term.clone());
        if tty {
            term.make_raw();
        } else {
            // Pass the detach keys immediately, keeping local echo and signals.
            term.input_modes.remove(termios::InputModes::IXON);
            term.local_modes.remove(termios::LocalModes::ICANON);
            term.special_codes[termios::SpecialCodeIndex::VMIN] = 1;
            term.special_codes[termios::SpecialCodeIndex::VTIME] = 0;
        }
        termios::tcsetattr(io::stdin(), OptionalActions::Now, &term)?;
        Some(guard)
    } else {
        None
    };
    let writer = std::sync::Arc::new(Mutex::new(Writer {
        socket: Some(r.get_ref().try_clone()?),
        detach: false,
        eof: false,
    }));
    let w = writer.clone();
    let input = w.clone();

    thread::spawn(move || {
        let mut b = [0; 8192];
        // Ctrl-P can start a detach even offline, but must never be replayed.
        let mut prefix = None;
        while let Ok(n) = io::stdin().read(&mut b) {
            let mut w = input.lock().unwrap();
            let mut data = Vec::with_capacity(n + 1);
            let mut detach = false;
            let mut eof = n == 0;
            for &byte in &b[..n] {
                if let Some(forward) = prefix {
                    if byte == 17 {
                        detach = true;
                        break;
                    }
                    if forward {
                        data.push(16);
                    }
                }
                if w.socket.is_none() {
                    prefix = (byte == 16).then_some(false);
                    continue;
                }
                if detachable && !tty && byte == 4 {
                    eof = true;
                    break;
                }
                prefix = (detachable && byte == 16).then_some(true);
                if prefix.is_none() {
                    data.push(byte);
                }
            }
            if n == 0 && prefix == Some(true) {
                data.push(16);
            }
            w.detach = detach;
            w.eof = eof;
            if !data.is_empty() {
                w.send(Frame::Data(data));
            }
            if detach || eof {
                w.send(if detach { Frame::Detach } else { Frame::Eof });
                break;
            }
        }
    });
    thread::spawn(move || {
        loop {
            if INTERRUPT.swap(false, Ordering::Relaxed) {
                w.lock().unwrap().send(Frame::Interrupt);
            }
            if tty
                && RESIZE.swap(false, Ordering::Relaxed)
                && let Ok(ws) = termios::tcgetwinsize(io::stdin())
            {
                w.lock().unwrap().send(Frame::Size(ws.ws_row, ws.ws_col));
            }
            thread::sleep(Duration::from_millis(30))
        }
    });
    loop {
        let frame = match recv(&mut r) {
            Ok(frame) => frame,
            Err(err) if error::temporary(&err) => {
                let Some(target) = &target else {
                    return Err(err);
                };
                let _ = r.get_ref().shutdown(std::net::Shutdown::Both);
                let Some(next) = reconnect(&writer, target, tty)? else {
                    return Ok(None);
                };
                r = next;
                continue;
            }
            Err(err) => return Err(err),
        };
        match frame {
            Frame::Data(d) => {
                io::stdout().write_all(&d)?;
                io::stdout().flush()?
            }
            Frame::Error(d) => io::stderr().write_all(&d)?,
            Frame::Detached => return Ok(None),
            Frame::Exit(n) | Frame::ShellExit(n) => return Ok(Some(n)),
            _ => bail!("The VM sent an unexpected message during the session"),
        }
    }
}

struct Writer {
    socket: Option<UnixStream>,
    detach: bool,
    eof: bool,
}

impl Writer {
    // Never queue keystrokes across connections. Wake the reader on write failure.
    fn send(&self, frame: Frame) {
        if let Some(s) = &self.socket
            && send(s, &frame).is_err()
        {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

fn reconnect(
    writer: &Mutex<Writer>,
    target: &(Api, Value),
    tty: bool,
) -> Result<Option<BufReader<UnixStream>>> {
    {
        let mut w = writer.lock().unwrap();
        w.socket = None;
        if w.detach {
            return Ok(None);
        }
    }
    eprintln!(
        "\r\npasiv: Connection lost. Reconnecting... Input will be ignored. Ctrl-P Ctrl-Q to detach.\r"
    );
    // Keep detach responsive even while a network request is blocked.
    let (api, vm) = target.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(retry_attach(&api, &vm));
    });
    let (reader, mode) = loop {
        if writer.lock().unwrap().detach {
            return Ok(None);
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(result) => break result.context("Could not reconnect to the VM")?,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => bail!("Could not reconnect to the VM"),
        }
    };
    ensure!(
        mode == tty,
        "The workload changed terminal mode. Run pasiv attach again"
    );
    let mut w = writer.lock().unwrap();
    if w.detach {
        return Ok(None);
    }
    w.socket = Some(reader.get_ref().try_clone()?);
    RESIZE.store(true, Ordering::Relaxed);
    if w.eof {
        w.send(Frame::Eof);
    }
    eprintln!("pasiv: Reconnected.\r");
    Ok(Some(reader))
}

fn retry_attach(api: &Api, vm: &Value) -> Result<(BufReader<UnixStream>, bool)> {
    let mut delay = Duration::from_millis(250);
    loop {
        thread::sleep(delay);
        let result = match api.transport.as_ref() {
            Transport::Weirwall(client) => client.resume(&api.namespace),
            Transport::Local { .. } => Ok(()),
        }
        .and_then(|_| api.session(vm, &Guest::Attach));
        match result {
            Err(err) if error::temporary(&err) => {}
            // The guest may still be releasing the previous attachment.
            Err(err) if err.is::<error::Busy>() && delay < Duration::from_secs(2) => {}
            other => return other,
        }
        delay = (delay * 2).min(Duration::from_secs(5));
    }
}

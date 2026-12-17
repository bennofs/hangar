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
    detachable: bool,
) -> Result<Option<i32>> {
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
    let w = ArcWriter::new(Mutex::new(r.get_ref().try_clone()?));
    let input = w.clone();

    thread::spawn(move || {
        let mut b = [0; 8192];
        let mut prefix = false;
        while let Ok(n) = io::stdin().read(&mut b) {
            let mut data = Vec::with_capacity(n + 1);
            let mut detach = false;
            let mut eof = n == 0;
            for &byte in &b[..n] {
                if prefix {
                    if byte == 17 {
                        detach = true;
                        break;
                    }
                    data.push(16);
                }
                if detachable && !tty && byte == 4 {
                    eof = true;
                    break;
                }
                prefix = detachable && byte == 16;
                if !prefix {
                    data.push(byte);
                }
            }
            if n == 0 && prefix {
                data.push(16);
            }
            let w = input.lock().unwrap();
            if !data.is_empty() && send(&w, &Frame::Data(data)).is_err() {
                break;
            }
            if detach || eof {
                let _ = send(&w, &if detach { Frame::Detach } else { Frame::Eof });
                break;
            }
        }
    });
    thread::spawn(move || {
        loop {
            if INTERRUPT.swap(false, Ordering::Relaxed) {
                let _ = send(&w.lock().unwrap(), &Frame::Interrupt);
            }
            if tty
                && RESIZE.swap(false, Ordering::Relaxed)
                && let Ok(ws) = termios::tcgetwinsize(io::stdin())
            {
                let _ = send(&w.lock().unwrap(), &Frame::Size(ws.ws_row, ws.ws_col));
            }
            thread::sleep(Duration::from_millis(30))
        }
    });
    loop {
        let frame = recv(&mut r)?;
        match frame {
            Frame::Data(d) => {
                io::stdout().write_all(&d)?;
                io::stdout().flush()?
            }
            Frame::Error(d) => io::stderr().write_all(&d)?,
            Frame::Detached => return Ok(None),
            Frame::Exit(n) | Frame::ShellExit(n) => return Ok(Some(n)),
            _ => bail!("unexpected guest frame"),
        }
    }
}
type ArcWriter = std::sync::Arc<Mutex<UnixStream>>;

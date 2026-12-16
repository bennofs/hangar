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
fn interactive(mut r: BufReader<UnixStream>, tty: bool, detachable: bool) -> Result<i32> {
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
            if !data.is_empty() && send(&*w, &Frame::Data(data)).is_err() {
                break;
            }
            if detach || eof {
                let _ = send(&*w, &if detach { Frame::Detach } else { Frame::Eof });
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
            Frame::Detached => {
                let _ = r.fill_buf();
                return Ok(0);
            }
            Frame::Exit(n) | Frame::ShellExit(n) => {
                // Let the bridge finish the WebSocket close before process exit.
                let _ = r.fill_buf();
                return Ok(n);
            }
            _ => bail!("unexpected guest frame"),
        }
    }
}
type ArcWriter = std::sync::Arc<Mutex<UnixStream>>;
pub fn exchange(q: &mut Request) -> Result<http::Reply> {
    q.token = match env::var("PASIV_TOKEN") {
        Ok(token) => Some(token),
        Err(env::VarError::NotPresent) => login::saved()?,
        Err(e) => return Err(e.into()),
    };
    http::call(q)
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
    if matches!(q.op, Op::Import { .. }) {
        return crate::import::run_import(q);
    }
    let response = exchange(&mut q)?;
    if matches!(response, http::Reply::Stream(_)) && !matches!(q.op, Op::Export { .. }) {
        let mut stream = response.stream()?;
        let tty = match q.op {
            Op::Run { .. } | Op::Attach { .. } => match recv(&mut stream)? {
                Frame::Attached(tty) => tty,
                Frame::Error(e) => bail!("{}", String::from_utf8_lossy(&e)),
                _ => bail!("expected workload attachment"),
            },
            Op::Exec { tty, .. } => tty,
            _ => false,
        };
        let detachable = matches!(q.op, Op::Run { .. } | Op::Attach { .. })
            && (tty || io::stdin().is_terminal());
        std::process::exit(interactive(stream, tty, detachable)?);
    }
    if let Op::Export { path, .. } = q.op {
        let mut r = response.stream()?;
        let meta: Value = recv(&mut r)?;
        let n = meta["bytes"].as_u64().context("missing disk size")?;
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
    if let Op::List { filter, json } = q.op {
        return list(response.json()?, filter, json);
    }
    match &response.json()? {
        Value::Null => {}
        Value::String(s) => println!("{s}"),
        v => println!("{}", serde_json::to_string_pretty(v)?),
    }
    Ok(())
}
fn list(mut result: Value, filter: Option<InstanceKind>, json: bool) -> Result<()> {
    let rows = result.as_array_mut().context("invalid instance list")?;
    if let Some(kind) = filter {
        let kind = match kind {
            InstanceKind::Vm => "vm",
            InstanceKind::Image => "image",
        };
        rows.retain(|r| r["kind"] == kind);
    }
    fn sort_key(row: &Value) -> (bool, &str, &str) {
        (
            row["kind"] == "image",
            row["name"].as_str().unwrap_or_default(),
            row["id"].as_str().unwrap_or_default(),
        )
    }
    rows.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
    if json {
        println!("{}", serde_json::to_string_pretty(rows)?);
        return Ok(());
    }
    let names: Vec<_> = rows
        .iter()
        .map(|r| {
            let name = r["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| r["id"].as_str())
                .unwrap_or("-");
            format!("{}/{name}", r["kind"].as_str().unwrap_or("-"))
        })
        .collect();
    let width = names.iter().map(String::len).max().unwrap_or(0).max(4);
    println!(
        "{:<width$}  {:<8}  {:>10}  {:>4}  DEFAULT",
        "NAME", "STATE", "MEMORY", "CPUS"
    );
    for (row, name) in rows.iter().zip(names) {
        let memory = match row["memory"].as_u64() {
            Some(m) if m % 1024 == 0 => format!("{} GiB", m / 1024),
            Some(m) => format!("{m} MiB"),
            None => "-".into(),
        };
        let cpus = row["cpus"]
            .as_u64()
            .map_or_else(|| "-".into(), |n| n.to_string());
        let default = match (row["default"] == true, row["global_default"] == true) {
            (true, true) => "scope,global",
            (true, false) => "scope",
            (false, true) => "global",
            _ => "-",
        };
        println!(
            "{name:<width$}  {:<8}  {memory:>10}  {cpus:>4}  {default}",
            row["state"].as_str().unwrap_or("-")
        );
    }
    Ok(())
}

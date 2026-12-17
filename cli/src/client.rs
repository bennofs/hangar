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
fn reconnect(q: &Request, target: &TerminalSession) -> Result<BufReader<UnixStream>> {
    let q = Request {
        scope: q.scope.clone(),
        token: q.token.clone(),
        op: Op::Attach {
            vm: target.vm.clone(),
            resume: Some(target.clone()),
        },
    };
    eprintln!("pasiv: terminal disconnected, reconnecting…\r");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let attempt = http::reconnect(&q, deadline).and_then(|mut stream| {
            stream
                .get_ref()
                .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
            ensure!(
                matches!(recv(&mut stream)?, Frame::Terminal(session) if session == *target),
                "unexpected terminal after reconnect"
            );
            stream.get_ref().set_read_timeout(None)?;
            Ok(stream)
        });
        match attempt {
            Ok(stream) => {
                eprintln!("pasiv: terminal reconnected\r");
                return Ok(stream);
            }
            Err(e)
                if Instant::now() >= deadline
                    || matches!(
                        e.to_string().as_str(),
                        "VM stopped"
                            | "original VM boot has ended"
                            | "exec terminal has ended"
                            | "no running main workload"
                            | "not found or access denied"
                            | "invalid OIDC token"
                    ) =>
            {
                return Err(e).context("could not reconnect to terminal");
            }
            Err(_) => thread::sleep(Duration::from_millis(250)),
        }
    }
}

fn interactive(
    mut r: BufReader<UnixStream>,
    tty: bool,
    detachable: bool,
    q: &Request,
    target: Option<TerminalSession>,
) -> Result<i32> {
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
    let resumable = target.is_some();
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
            if !data.is_empty() && send(&*w, &Frame::Data(data)).is_err() && !resumable {
                break;
            }
            if detach || eof {
                let _ = send(&*w, &if detach { Frame::Detach } else { Frame::Eof });
                break;
            }
        }
    });
    let writer = w.clone();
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
        let frame = match recv(&mut r) {
            Ok(frame) => frame,
            Err(e) => {
                let Some(target) = &target else {
                    return Err(e).context("guest session ended before reporting an exit status");
                };
                // Pause the single stdin reader while replacing the connection.
                // Never replay previously sent input or repeat run/exec.
                let mut socket = writer.lock().unwrap();
                r = reconnect(q, target)?;
                *socket = r.get_ref().try_clone()?;
                RESIZE.store(true, Ordering::Relaxed);
                continue;
            }
        };
        match frame {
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
        tty.get_or_insert(true);
    }
    if matches!(q.op, Op::Import { .. }) {
        return crate::import::run_import(q);
    }
    if let Op::List {
        filter: Some(target),
        ..
    } = &q.op
        && !matches!(target.as_str(), "vm" | "image" | "scope")
    {
        q.scope = Some(target.strip_prefix("scope/").unwrap_or(target).to_owned());
    }
    let response = exchange(&mut q)?;
    if matches!(q.op, Op::Relai(RelaiOp::Get { raw: true, .. })) {
        let value = response.json()?;
        let settings = value["settings"]
            .as_str()
            .context("missing Relai settings")?;
        io::stdout().write_all(settings.as_bytes())?;
        return Ok(());
    }
    if matches!(q.op, Op::Relai(RelaiOp::Logs { .. } | RelaiOp::Pcap { .. })) {
        let mut reader = response.stream()?;
        let mut out = io::stdout().lock();
        loop {
            let bytes = reader.fill_buf()?;
            if bytes.is_empty() {
                return Ok(());
            }
            out.write_all(bytes)?;
            out.flush()?;
            let n = bytes.len();
            reader.consume(n);
        }
    }
    if matches!(response, http::Reply::Stream(_)) && !matches!(q.op, Op::Export { .. }) {
        let mut stream = response.stream()?;
        let mut target = None;
        let tty = match q.op {
            Op::Run { .. } | Op::Attach { .. } | Op::Exec { tty: true, .. } => {
                match recv(&mut stream)? {
                    Frame::Terminal(session) => {
                        target = Some(session);
                        true
                    }
                    Frame::Attached(tty) => tty,
                    Frame::Error(e) => bail!("{}", String::from_utf8_lossy(&e)),
                    _ => bail!("expected workload attachment"),
                }
            }
            Op::Exec { tty, .. } => tty,
            _ => false,
        };
        let detachable = matches!(q.op, Op::Run { .. } | Op::Attach { .. })
            && (tty || io::stdin().is_terminal());
        std::process::exit(interactive(stream, tty, detachable, &q, target)?);
    }
    if let Op::Export { path, .. } = q.op {
        return export(&mut response.stream()?, &path)
            .with_context(|| format!("exporting to {}", path.display()));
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
fn list(mut result: Value, filter: Option<String>, json: bool) -> Result<()> {
    let rows = result.as_array_mut().context("invalid instance list")?;
    match filter.as_deref() {
        Some(kind @ ("vm" | "image" | "scope")) => rows.retain(|r| r["kind"] == kind),
        Some(_) => rows.retain(|r| r["kind"] != "scope"),
        None => {}
    }
    fn sort_key(row: &Value) -> (u8, &str, &str) {
        let rank = match row["kind"].as_str() {
            Some("scope") => 0,
            Some("image") => 1,
            Some("vm") => 2,
            _ => 3,
        };
        (
            rank,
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
        "{:<width$}  {:<8}  {:>10}  {:>4}",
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
        println!(
            "{name:<width$}  {:<8}  {memory:>10}  {cpus:>4}",
            row["state"].as_str().unwrap_or("-")
        );
    }
    Ok(())
}

fn receive_sparse(r: &mut impl BufRead, mut out: File, n: u64) -> Result<()> {
    use std::io::{Seek, SeekFrom};
    out.set_len(n)?;
    let mut end = 0;
    loop {
        let (offset, len): (u64, u64) = recv(r)?;
        if (offset, len) == (n, 0) {
            break;
        }
        ensure!(
            offset >= end && offset < n && len > 0 && len <= n - offset,
            "invalid export extent"
        );
        out.seek(SeekFrom::Start(offset))?;
        ensure!(
            io::copy(&mut r.by_ref().take(len), &mut out)? == len,
            "short export"
        );
        end = offset + len;
    }
    out.sync_all()?;
    Ok(())
}

fn export(r: &mut impl BufRead, path: &Path) -> Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use std::os::unix::fs::DirBuilderExt;
    let header: ExportHeader = recv(r)?;
    let tmp = path.with_file_name(format!(".pasiv-{}", random(12)?));
    let directory = header.snapshot.is_some();
    let disk = if directory {
        fs::DirBuilder::new().mode(0o700).create(&tmp)?;
        None
    } else {
        Some(File::create_new(&tmp)?)
    };
    let result = (|| -> Result<()> {
        if let Some(snapshot) = header.snapshot {
            receive_sparse(r, File::create_new(tmp.join("disk"))?, header.bytes)?;
            let settings = File::create_new(tmp.join("settings.json"))?;
            serde_json::to_writer_pretty(&settings, &snapshot.settings)?;
            settings.sync_all()?;
            let state = tmp.join("state");
            fs::create_dir(&state)?;
            ensure!(!snapshot.state.is_empty(), "missing snapshot state");
            for (name, bytes) in snapshot.state {
                ensure!(
                    Path::new(&name).file_name() == Some(name.as_ref()),
                    "invalid snapshot filename"
                );
                receive_sparse(r, File::create_new(state.join(name))?, bytes)?;
            }
            File::open(state)?.sync_all()?;
            File::open(&tmp)?.sync_all()?;
        } else {
            receive_sparse(r, disk.unwrap(), header.bytes)?;
        }
        renameat_with(CWD, &tmp, CWD, path, RenameFlags::NOREPLACE)?;
        Ok(())
    })();
    if result.is_err() {
        if directory {
            let _ = fs::remove_dir_all(tmp);
        } else {
            let _ = fs::remove_file(tmp);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_snapshot_export_leaves_no_files() -> Result<()> {
        let dir = env::temp_dir().join(format!("pasiv-export-{}", random(12)?));
        fs::create_dir(&dir)?;
        let dest = dir.join("snapshot");
        let mut data = Vec::new();
        send(
            &mut data,
            &ExportHeader {
                bytes: 512,
                snapshot: Some(SnapshotHeader {
                    settings: serde_json::json!({"resume":true}),
                    state: vec![("ram".into(), 4096)],
                }),
            },
        )?;
        send(&mut data, &(512, 0))?;
        send(&mut data, &(0, 3))?;
        data.extend_from_slice(b"ram");
        assert!(export(&mut data.as_slice(), &dest).is_err());
        assert_eq!(fs::read_dir(&dir)?.count(), 0);

        send(&mut data, &(4096, 0))?;
        export(&mut data.as_slice(), &dest)?;
        assert_eq!(fs::metadata(dest.join("disk"))?.len(), 512);
        assert_eq!(&fs::read(dest.join("state/ram"))?[..3], b"ram");
        assert!(export(&mut data.as_slice(), &dest).is_err());
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}

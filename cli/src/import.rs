//! Image import is a CLI workflow over ordinary VM and image operations.
use super::*;
use clap::ValueEnum;
use std::io::{self, BufRead, Cursor};
use std::net::Shutdown;
use std::sync::atomic::{AtomicBool, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

fn upload(mut w: &UnixStream, mut input: impl Read) -> Result<()> {
    let mut buf = vec![0; 256 << 10];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            return send(w, &Frame::Eof);
        }
        send(w, &Frame::Input(n as u32))?;
        w.write_all(&buf[..n])?;
    }
}
fn receive(mut r: BufReader<UnixStream>) -> Result<Vec<u8>> {
    let mut output = vec![];
    loop {
        match recv(&mut r)? {
            Frame::Data(bytes) => {
                ensure!(
                    output.len() + bytes.len() <= api::LIMIT,
                    "unexpected importer output"
                );
                output.extend(bytes);
            }
            Frame::Error(bytes) => io::stderr().write_all(&bytes)?,
            Frame::Exit(code) => {
                let _ = r.fill_buf();
                ensure!(code == 0, "import helper failed ({code})");
                return Ok(output);
            }
            _ => bail!("unexpected guest frame"),
        }
    }
}

struct Builder {
    scope: Option<String>,
    vm: String,
}
impl Builder {
    fn request(&self, op: Op) -> Request {
        Request {
            scope: self.scope.clone(),
            token: None,
            op,
        }
    }
    fn call(&self, op: Op) -> Result<Value> {
        client::exchange(&mut self.request(op))?.json()
    }
    fn exec(&self, args: &[&str], input: impl Read + Send) -> Result<Vec<u8>> {
        let mut command = vec!["/bin/pasiv-import".into()];
        command.extend(args.iter().map(|s| s.to_string()));
        let r = client::exchange(&mut self.request(Op::Exec {
            vm: self.vm.clone(),
            tty: false,
            command,
        }))?
        .stream()?;
        let socket = r.get_ref().try_clone()?;
        thread::scope(|scope| {
            let sender = scope.spawn(|| {
                let sent = upload(&socket, input);
                if sent.is_err() {
                    let _ = socket.shutdown(Shutdown::Both);
                }
                sent
            });
            // Wake blocked readers and writers on cancellation, including during
            // registry pulls where the client has already sent EOF.
            let (done, wait) = std::sync::mpsc::channel::<()>();
            let socket = &socket;
            scope.spawn(move || {
                while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                    wait.recv_timeout(Duration::from_millis(100))
                {
                    if INTERRUPTED.load(Ordering::Relaxed) {
                        let _ = socket.shutdown(Shutdown::Both);
                        break;
                    }
                }
            });
            let result = receive(r);
            drop(done);
            let _ = socket.shutdown(Shutdown::Both);
            let sent = sender.join().unwrap();
            ensure!(!INTERRUPTED.load(Ordering::Relaxed), "import interrupted");
            let data = result?;
            sent?;
            Ok(data)
        })
    }
}
fn local_pull(source: &str) -> Result<File> {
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
    result
}
pub fn run_import(q: Request) -> Result<()> {
    let Op::Import {
        name,
        source,
        fs,
        raw,
        client_pull,
        public,
        digest,
    } = q.op
    else {
        unreachable!()
    };
    let registry = source.starts_with("docker://");
    let https = source.starts_with("https://");
    ensure!(!client_pull || registry, "--client-pull requires docker://");
    ensure!(
        !registry || !raw && source.len() > 9,
        "invalid registry import"
    );
    ensure!(
        !https || raw && source.len() < 65536,
        "HTTPS requires --raw and a URL shorter than 64 KiB"
    );
    ensure!(!source.starts_with("http://"), "disk URLs require HTTPS");
    let online = https || registry && !client_pull;
    let input = if online {
        None
    } else if client_pull {
        Some(local_pull(&source)?)
    } else {
        let file = File::open(&source).with_context(|| format!("opening import file {source}"))?;
        ensure!(file.metadata()?.is_file(), "expected a local file");
        Some(file)
    };
    let size = if raw && !https {
        let n = input.as_ref().unwrap().metadata()?.len();
        ensure!(
            valid_size(n),
            "raw disk size must be a positive multiple of 512 bytes"
        );
        Some(n)
    } else {
        None
    };
    let global = q.scope.as_deref() == Some("global");
    let public = public || global;
    let mut builder = Builder {
        scope: if global { None } else { q.scope },
        vm: format!("import-{}", random(12)?),
    };
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        signal_hook::flag::register(signal, &INTERRUPTED)?;
    }
    let id = builder.call(Op::Run {
        name: builder.vm.clone(),
        from: None,
        fresh: false,
        blank: Some(size.unwrap_or(1 << 40)),
        initrd: true,
        linux: false,
        uefi: false,
        windows: false,
        no_create: false,
        backend: Some(Backend::Firecracker),
        cpus: Some(1),
        memory: Some(512),
        max_memory: Some(512),
        balloon: None,
        online,
        relai: false,
        relai_config: None,
        relai_settings: None,
        systemd: false,
        detach: true,
        tty: None,
        command: vec![],
    })?;
    builder.vm = id.as_str().context("missing VM ID")?.into();
    let vm = builder.vm.clone();
    let result = (|| -> Result<Value> {
        let kind = fs.unwrap_or_default().to_possible_value().unwrap();
        let data = if https {
            builder.exec(&["https"], Cursor::new(source.as_bytes()))?
        } else if raw {
            builder.exec(&["raw"], input.unwrap())?
        } else {
            if let Some(file) = input {
                builder.exec(&["prepare", kind.get_name()], file)?;
            } else {
                builder.exec(&["prepare", kind.get_name(), &source], io::empty())?;
                builder.call(Op::Network {
                    vm: vm.clone(),
                    mode: Mode::Relai,
                    config: None,
                })?;
            }
            builder.exec(&["unpack"], io::empty())?
        };
        let report: Value =
            serde_json::from_slice(&data).context("decoding guest import report")?;
        let hash = report["digest"].as_str().context("missing digest")?;
        ensure!(
            digest.as_deref().is_none_or(|d| d == hash),
            "digest mismatch"
        );
        let length = if raw {
            let n = report["size"].as_u64().context("missing raw disk size")?;
            ensure!(size.is_none_or(|s| s == n), "short raw disk");
            Some(n)
        } else {
            None
        };
        builder.call(Op::Stop {
            vm: vm.clone(),
            timeout: 60.try_into().unwrap(),
        })?;
        ensure!(!INTERRUPTED.load(Ordering::Relaxed), "import interrupted");
        let id = builder.call(Op::Copy {
            from: vm.clone(),
            name,
            fresh: true,
            import_command: Some(if raw {
                vec![]
            } else {
                serde_json::from_value(report["command"].clone()).context("invalid OCI command")?
            }),
            public,
            replace: true,
            size: length,
            digest: Some(hash.into()),
            filesystem: (!raw).then(|| kind.get_name().into()),
        })?;
        Ok(serde_json::json!({"digest":hash,"id":id}))
    })();
    if result.is_err() {
        let _ = builder.call(Op::Kill { vm: vm.clone() });
    }
    if let Err(e) = builder.call(Op::Delete { vm: vm.clone() }) {
        eprintln!("could not delete import VM {vm}: {e:#}");
    }
    println!("{}", serde_json::to_string_pretty(&result?)?);
    Ok(())
}

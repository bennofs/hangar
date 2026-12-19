//! Import builds a frozen pod using a temporary tools VM.
use super::*;

use std::io::Cursor;
use std::net::Shutdown;
use std::sync::atomic::{AtomicBool, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

fn upload(w: &UnixStream, mut input: impl Read) -> Result<()> {
    let mut buf = vec![0; 256 << 10];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            return send(w, &Frame::Eof);
        }
        send(w, &Frame::Data(buf[..n].to_vec()))?;
    }
}
fn receive(r: UnixStream) -> Result<Vec<u8>> {
    let mut r = BufReader::new(r);
    let mut output = vec![];
    loop {
        match recv(&mut r)? {
            Frame::Data(bytes) => {
                ensure!(
                    output.len() + bytes.len() <= 4 << 20,
                    "The import helper returned too much data"
                );
                output.extend(bytes);
            }
            Frame::Error(bytes) => io::stderr().write_all(&bytes)?,
            Frame::Exit(code) => {
                ensure!(code == 0, "The import helper stopped with exit code {code}");
                return Ok(output);
            }
            _ => bail!("The VM sent an unexpected message during import"),
        }
    }
}

#[derive(Args)]
pub struct Import {
    name: String,
    source: String,
    /// Root filesystem for OCI images (default ext4)
    #[arg(long, value_enum, conflicts_with = "raw")]
    fs: Option<RootFs>,
    /// Import a local or HTTPS raw disk
    #[arg(long, conflicts_with = "client_pull")]
    raw: bool,
    /// Use local Skopeo to pull a registry image
    #[arg(long)]
    client_pull: bool,
    /// Verify the SHA-256 digest before freezing
    #[arg(long)]
    digest: Option<String>,
}
#[derive(Clone, Copy, Default, ValueEnum)]
enum RootFs {
    #[default]
    Ext4,
    Xfs,
}
struct Builder<'a> {
    api: &'a Api,
    pod: &'a Value,
}
impl Builder<'_> {
    fn exec(&self, args: &[&str], input: impl Read + Send) -> Result<Vec<u8>> {
        let mut command = vec!["/bin/pasiv-import"];
        command.extend_from_slice(args);
        let r = self.api.open(
            "exec",
            json!({"vm":self.pod["vms"][0]["vm"],"args":command}),
        )?;
        let socket = r.try_clone()?;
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
    let d = tempfile::tempdir()?;
    let path = d.path().join("archive");
    ensure!(
        Command::new("skopeo")
            .env_remove("INLET_TOKEN")
            .args([
                "copy",
                "--preserve-digests",
                source,
                &format!("oci-archive:{}", path.display())
            ])
            .status()
            .context("Could not start skopeo. Install it or omit --client-pull")?
            .success(),
        "skopeo copy failed"
    );
    Ok(File::open(path)?)
}
enum Source {
    Archive(File),
    Registry(String),
    Raw(File, u64),
    Https(String),
}
impl Source {
    fn resolve(source: String, raw: bool, client_pull: bool) -> Result<Self> {
        if source.starts_with("docker://") {
            ensure!(
                !raw && source.len() > 9,
                "Use docker:// followed by an image name and omit --raw"
            );
            return if client_pull {
                Ok(Self::Archive(local_pull(&source)?))
            } else {
                Ok(Self::Registry(source))
            };
        }
        ensure!(!client_pull, "--client-pull requires docker://");
        if source.starts_with("https://") {
            ensure!(
                raw && source.len() < 65536,
                "HTTPS requires --raw and a URL shorter than 64 KiB"
            );
            return Ok(Self::Https(source));
        }
        ensure!(!source.starts_with("http://"), "disk URLs require HTTPS");
        let file =
            File::open(&source).with_context(|| format!("Could not open import file {source}"))?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "Select a regular file to import");
        if raw {
            ensure!(
                meta.len() > 0 && meta.len().is_multiple_of(512),
                "raw disk size must be a positive multiple of 512 bytes"
            );
            Ok(Self::Raw(file, meta.len()))
        } else {
            Ok(Self::Archive(file))
        }
    }
}

impl Import {
    pub fn run(self, c: &Catalog) -> Result<()> {
        let Self {
            name,
            source,
            fs,
            raw,
            client_pull,
            digest,
        } = self;
        let name = c.destination(&name)?;
        let source = Source::resolve(source, raw, client_pull)?;
        let raw = matches!(source, Source::Raw(..) | Source::Https(_));
        let online = matches!(source, Source::Https(_) | Source::Registry(_));
        let size = match source {
            Source::Raw(_, n) => Some(n),
            _ => None,
        };

        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            signal_hook::flag::register(signal, &INTERRUPTED)?;
        }
        let api = c.api;
        let pod = api.create(&json!({"uplink":online}))?;
        let builder = Builder { api, pod: &pod };
        let result = (|| -> Result<Value> {
            api.mutate("start", &pod, json!({}))?;
            let kind = fs.unwrap_or_default().to_possible_value().unwrap();
            let data = match source {
                Source::Https(url) => builder.exec(&["https"], Cursor::new(url.as_bytes()))?,
                Source::Raw(file, _) => builder.exec(&["raw"], file)?,
                Source::Archive(file) => {
                    builder.exec(&["prepare", kind.get_name()], file)?;
                    builder.exec(&["unpack"], io::empty())?
                }
                Source::Registry(reference) => {
                    builder.exec(&["prepare", kind.get_name(), &reference], io::empty())?;

                    builder.exec(&["unpack"], io::empty())?
                }
            };
            let report: Value = serde_json::from_slice(&data)
                .context("Could not read the import result from the VM")?;
            let hash = report["digest"]
                .as_str()
                .context("The import result did not include a SHA-256 digest")?;
            ensure!(
                digest.as_deref().is_none_or(|d| d == hash),
                "The imported image does not match the SHA-256 digest you supplied"
            );
            let length = if raw {
                let n = report["size"]
                    .as_u64()
                    .context("The import result did not include the disk size")?;
                ensure!(
                    size.is_none_or(|s| s == n),
                    "The imported disk size differs from the original"
                );
                Some(n)
            } else {
                None
            };

            api.mutate("stop", &pod, json!({}))?;
            ensure!(!INTERRUPTED.load(Ordering::Relaxed), "import interrupted");
            let args = if raw {
                vec![]
            } else {
                serde_json::from_value::<Vec<String>>(report["command"].clone())
                    .context("Could not read the startup command from the imported image")?
            };
            let config = json!({"mode":"container","args":args,"stop_on_exit":true});
            api.mutate("update", &pod["vms"][0], json!({"spec":config}))?;
            let details = json!({"digest":hash,"fs":(!raw).then(||kind.get_name()),"size":length});
            Ok(details)
        })();
        let details = match result {
            Ok(details) => details,
            Err(e) => {
                let _ = api.mutate("kill", &pod, json!({}));
                if let Err(cleanup) = api.mutate("delete", &pod, json!({})) {
                    eprintln!(
                        "pasiv: Could not delete temporary import pod {}: {}",
                        pod["pod"],
                        error::message(&cleanup)
                    );
                }
                return Err(e);
            }
        };
        let report = json!({"id":pod["pod"],"digest":details["digest"]});
        c.finish_import(&pod, name, details)?;
        print_json(report)
    }
}

//! Import builds a frozen VM using a temporary tools VM.
use super::*;

use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::io::{Cursor, Seek};
use std::net::Shutdown;
use std::sync::atomic::{AtomicBool, Ordering};

const WORK: &str = "/mnt/.pasiv-build";
use protocol::{DEFAULT_PATH, Defaults};

const RAW_SCRIPT: &str = r#"set -eu
sectors=$(cat /sys/block/vda/size)
cap=$((sectors * 512))
tmp=$(mktemp -d)
hp=
sp=
trap 'kill ${hp:-} ${sp:-} 2>/dev/null || true; rm -rf "$tmp"' EXIT
mkfifo "$tmp/h" "$tmp/s"
sha256sum "$tmp/h" > "$tmp/hash" &
hp=$!
wc -c < "$tmp/s" > "$tmp/size" &
sp=$!
tee "$tmp/h" "$tmp/s" | dd of=/dev/vda bs=65536 conv=sparse,fsync status=none
wait "$hp"; hp=
wait "$sp"; sp=
size=$(tr -d ' \t\n' < "$tmp/size")
hash=$(cut -d' ' -f1 < "$tmp/hash")
[ "$size" -gt 0 ] || { echo "invalid raw disk length" >&2; exit 1; }
[ $((size % 512)) -eq 0 ] || { echo "invalid raw disk length" >&2; exit 1; }
[ "$size" -le "$cap" ] || { echo "input exceeds blank disk capacity" >&2; exit 1; }
printf '%s %s\n' "$size" "$hash"
"#;

const HTTPS_SCRIPT: &str = r#"set -eu
IFS= read -r url || [ -n "$url" ]
sectors=$(cat /sys/block/vda/size)
cap=$((sectors * 512))
tmp=$(mktemp -d)
curl_pid=
hp=
sp=
trap 'kill ${curl_pid:-} ${hp:-} ${sp:-} 2>/dev/null || true; rm -rf "$tmp"' EXIT
mkfifo "$tmp/in" "$tmp/h" "$tmp/s"
printf 'url = "%s"\n' "$url" | curl --disable --globoff --proto =https --proto-redir =https --location --fail --silent --show-error --max-time 3600 --cacert /etc/ssl/certs/ca-certificates.crt --write-out "%output{$tmp/status}%{response_code}" --config - > "$tmp/in" &
curl_pid=$!
sha256sum "$tmp/h" > "$tmp/hash" &
hp=$!
wc -c < "$tmp/s" > "$tmp/size" &
sp=$!
tee "$tmp/h" "$tmp/s" < "$tmp/in" | dd of=/dev/vda bs=65536 conv=sparse,fsync status=none
wait "$curl_pid"; curl_pid=
wait "$hp"; hp=
wait "$sp"; sp=
status=$(cat "$tmp/status")
[ "$status" = "200" ] || { echo "HTTPS download failed (HTTP $status)" >&2; exit 1; }
size=$(tr -d ' \t\n' < "$tmp/size")
hash=$(cut -d' ' -f1 < "$tmp/hash")
[ "$size" -gt 0 ] || { echo "invalid raw disk length" >&2; exit 1; }
[ $((size % 512)) -eq 0 ] || { echo "invalid raw disk length" >&2; exit 1; }
[ "$size" -le "$cap" ] || { echo "input exceeds blank disk capacity" >&2; exit 1; }
printf '%s %s\n' "$size" "$hash"
"#;

const PREPARE_SCRIPT: &str = r#"set -eu
case "$1" in
  ext4) mkfs.ext4 -q -F -m 0 -i 262144 -J size=64 -E nodiscard,assume_storage_prezeroed=1,lazy_journal_init=1 /dev/vda >&2 ;;
  xfs) mkfs.xfs -q -f -K -l size=64m /dev/vda >&2 ;;
  *) echo "unknown filesystem" >&2; exit 1 ;;
esac
mount -t "$1" /dev/vda /mnt >&2
mkdir /mnt/.pasiv-build
cd /mnt/.pasiv-build
if [ -z "${2:-}" ]; then
  cat > archive
  src=oci-archive:archive
else
  case "$2" in
    docker://*) src="$2" ;;
    *) echo "expected registry reference" >&2; exit 1 ;;
  esac
fi
TMPDIR=/mnt/.pasiv-build skopeo --tmpdir /mnt/.pasiv-build --insecure-policy --command-timeout 10m copy --src-no-creds --src-tls-verify=true --preserve-digests "$src" oci:oci:root >&2
cat oci/index.json
"#;

const VERIFY_LAYERS_SCRIPT: &str = r#"set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
: > "$tmp/sums"
while read -r size hex; do
  path="/mnt/.pasiv-build/oci/blobs/sha256/$hex"
  actual=$(stat -c %s "$path")
  [ "$actual" = "$size" ] || { echo "layer size mismatch for sha256:$hex" >&2; exit 1; }
  printf '%s  %s\n' "$hex" "$path" >> "$tmp/sums"
done
[ ! -s "$tmp/sums" ] || sha256sum -c - < "$tmp/sums" >&2
"#;

const UNPACK_SCRIPT: &str = r#"set -eu
cd /mnt/.pasiv-build
TMPDIR=/mnt/.pasiv-build umoci raw unpack --image oci:root rootfs >&2
for e in rootfs/* rootfs/.[!.]* rootfs/..?*; do
  [ -e "$e" ] || [ -L "$e" ] || continue
  name=${e#rootfs/}
  case "$name" in
    .pasiv-build|.pasiv.json|.pasiv-init) echo "image contains reserved path $name" >&2; exit 1 ;;
  esac
  if [ -e "/mnt/$name" ] || [ -L "/mnt/$name" ]; then
    echo "target path already exists: $name" >&2
    exit 1
  fi
  mv -- "$e" "/mnt/$name"
done
cat > /mnt/.pasiv.json
cd /
rm -rf /mnt/.pasiv-build
sync
(fstrim /mnt >&2 || true)
umount /mnt >&2
"#;

struct GuestPlatform {
    oci_arch: &'static str,
    init: &'static [u8],
}

// Only mount the root ourselves for a manual installation. During an OCI
// import the freshly formatted filesystem is already mounted at /mnt.
const INSTALL_INIT: &str = r#"set -eu
if [ "$1" = manual ]; then
  mount /dev/vda /mnt
fi
tmp=
cleanup() {
  if [ -n "$tmp" ]; then rm -f "$tmp"; fi
  if [ "$1" = manual ]; then umount /mnt; fi
}
trap 'cleanup "$1"' EXIT
tmp=$(mktemp /mnt/.pasiv-init.XXXXXX)
cat > "$tmp"
test "$(stat -c %s "$tmp")" = "$2"
chmod 755 "$tmp"
mv -fT "$tmp" /mnt/.pasiv-init
sync
"#;

pub(super) fn install_init(api: &Api, vm: &Value) -> Result<()> {
    ensure!(
        vm["status"]["boot"] == "initrd" && vm["status"]["state"] == "running",
        "Start the VM with pasiv run VM --initrd -d before installing init"
    );
    let builder = Builder { api, vm };
    builder.install("manual", builder.platform()?.init)
}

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

fn exec_stream(r: UnixStream, input: impl Read + Send) -> Result<Vec<u8>> {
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
        let sent = sender
            .join()
            .map_err(|_| anyhow::anyhow!("Upload thread panicked during import"))?;
        ensure!(!INTERRUPTED.load(Ordering::Relaxed), "import interrupted");
        match (sent, result) {
            (Err(send_err), Err(recv_err))
                if send_err.is::<error::Disconnected>()
                    && !recv_err.is::<error::Disconnected>() =>
            {
                Err(recv_err)
            }
            (Err(send_err), _) => Err(send_err),
            (Ok(()), result) => result,
        }
    })
}

fn parse_sha256(digest: &str) -> Result<&str> {
    digest
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .with_context(|| {
            format!("Invalid SHA-256 digest {digest:?}: expected sha256:<64 hex chars>")
        })
}

fn check_digest(expected: Option<&str>, computed: &str) -> Result<()> {
    if let Some(expected) = expected {
        ensure!(
            expected == computed,
            "The imported image does not match the SHA-256 digest you supplied (expected {expected}, got {computed})"
        );
    }
    Ok(())
}

fn parse_raw_report(data: &[u8]) -> Result<(u64, String)> {
    let text = std::str::from_utf8(data)
        .context("Could not read the import result from the VM")?
        .trim();
    let (size_str, hex) = text
        .split_once(' ')
        .context("The import result did not include size and digest")?;
    let size: u64 = size_str
        .parse()
        .context("The import result did not include a valid disk size")?;
    let digest = format!("sha256:{hex}");
    parse_sha256(&digest)?;
    Ok((size, digest))
}

fn is_index_media_type(media_type: Option<&str>) -> bool {
    matches!(
        media_type,
        Some(
            "application/vnd.oci.image.index.v1+json"
                | "application/vnd.docker.distribution.manifest.list.v2+json"
        )
    )
}

fn parse_descriptor(desc: &Value) -> Result<(&str, u64)> {
    let digest = desc["digest"]
        .as_str()
        .context("OCI descriptor is missing a digest")?;
    let hex = parse_sha256(digest)?;
    let size = desc["size"]
        .as_u64()
        .context("OCI descriptor is missing a valid size")?;
    Ok((hex, size))
}

fn verify_blob_bytes(bytes: &[u8], expected_hex: &str, expected_size: u64) -> Result<()> {
    ensure!(
        bytes.len() as u64 == expected_size,
        "OCI blob size mismatch for sha256:{expected_hex}"
    );
    let actual = format!("{:x}", Sha256::digest(bytes));
    ensure!(
        actual == expected_hex,
        "OCI blob digest mismatch (expected sha256:{expected_hex}, got sha256:{actual})"
    );
    Ok(())
}

fn build_defaults(config: &Value) -> Result<Defaults> {
    let cfg = &config["config"];
    let list = |k: &str| -> Result<Vec<String>> {
        Ok(if cfg[k].is_null() {
            vec![]
        } else {
            serde_json::from_value(cfg[k].clone())?
        })
    };
    let mut args = list("Entrypoint")?;
    args.extend(list("Cmd")?);
    let mut env = list("Env")?;
    if !env.iter().any(|e| e.starts_with("PATH=")) {
        env.push(DEFAULT_PATH.into());
    }
    Ok(Defaults {
        args,
        env,
        dir: cfg["WorkingDir"].as_str().unwrap_or("/").into(),
        user: cfg["User"].as_str().unwrap_or("").into(),
    })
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
    vm: &'a Value,
}
impl Builder<'_> {
    fn exec(&self, args: &[&str], input: impl Read + Send) -> Result<Vec<u8>> {
        let r = self
            .api
            .open("exec", json!({"vm":self.vm["vm"],"args":args,"main":false}))?;
        exec_stream(r, input)
    }

    fn platform(&self) -> Result<GuestPlatform> {
        let arch = self.exec(&["uname", "-m"], io::empty())?;
        match std::str::from_utf8(&arch)?.trim() {
            "x86_64" => Ok(GuestPlatform {
                oci_arch: "amd64",
                init: include_bytes!(env!("PASIV_CLI_INIT_X86_64")),
            }),
            "aarch64" => Ok(GuestPlatform {
                oci_arch: "arm64",
                init: include_bytes!(env!("PASIV_CLI_INIT_AARCH64")),
            }),
            other => bail!("Unsupported guest architecture: {other}"),
        }
    }

    fn install(&self, mode: &str, init: &[u8]) -> Result<()> {
        self.exec(
            &[
                "sh",
                "-c",
                INSTALL_INIT,
                "sh",
                mode,
                &init.len().to_string(),
            ],
            init,
        )
        .context("Could not install /.pasiv-init")?;
        Ok(())
    }

    fn fetch_blob(&self, desc: &Value) -> Result<Vec<u8>> {
        let (hex, size) = parse_descriptor(desc)?;
        let path = format!("{WORK}/oci/blobs/sha256/{hex}");
        let bytes = self.exec(&["cat", &path], io::empty())?;
        verify_blob_bytes(&bytes, hex, size)?;
        Ok(bytes)
    }

    fn import_oci(
        &self,
        platform: GuestPlatform,
        fs_kind: &str,
        source_arg: &str,
        input: impl Read + Send,
        expected_digest: Option<&str>,
    ) -> Result<(String, Value)> {
        let index_bytes = self.exec(
            &["sh", "-c", PREPARE_SCRIPT, "sh", fs_kind, source_arg],
            input,
        )?;
        let index: Value = serde_json::from_slice(&index_bytes)
            .context("Could not parse OCI index.json from the VM")?;
        let first = index["manifests"]
            .get(0)
            .context("OCI index.json did not contain any manifests")?;
        let desc = if is_index_media_type(first["mediaType"].as_str()) {
            let nested_bytes = self.fetch_blob(first)?;
            let nested: Value = serde_json::from_slice(&nested_bytes)
                .context("Could not parse nested OCI image index")?;
            nested["manifests"]
                .get(0)
                .cloned()
                .context("Nested OCI image index did not contain any manifests")?
        } else {
            first.clone()
        };
        let manifest_digest = desc["digest"]
            .as_str()
            .context("OCI manifest descriptor is missing a digest")?
            .to_owned();
        parse_sha256(&manifest_digest)?;
        check_digest(expected_digest, &manifest_digest)?;

        let manifest_bytes = self.fetch_blob(&desc)?;
        let manifest: Value = serde_json::from_slice(&manifest_bytes)
            .context("Could not parse OCI manifest from the VM")?;

        let config_bytes = self.fetch_blob(&manifest["config"])?;
        let config: Value = serde_json::from_slice(&config_bytes)
            .context("Could not parse OCI config from the VM")?;
        if let Some(arch) = config["architecture"].as_str() {
            ensure!(
                arch == platform.oci_arch,
                "OCI image architecture {arch} does not match guest {}",
                platform.oci_arch
            );
        }
        let defaults = build_defaults(&config)?;

        let layers = manifest["layers"]
            .as_array()
            .context("OCI manifest is missing layers")?;
        if !layers.is_empty() {
            let mut checks = String::new();
            for layer in layers {
                let (hex, size) = parse_descriptor(layer)?;
                let _ = writeln!(checks, "{size} {hex}");
            }
            self.exec(
                &["sh", "-c", VERIFY_LAYERS_SCRIPT],
                Cursor::new(checks.into_bytes()),
            )?;
        }

        self.install("oci", platform.init)?;
        let defaults_json = serde_json::to_vec(&defaults)?;
        self.exec(&["sh", "-c", UNPACK_SCRIPT], Cursor::new(defaults_json))?;
        Ok((manifest_digest, json!(defaults.args)))
    }
}
fn local_pull(source: &str, arch: &str) -> Result<File> {
    let d = tempfile::tempdir()?;
    let path = d.path().join("archive");
    ensure!(
        Command::new("skopeo")
            .env_remove("WEIRWALL_TOKEN")
            .args([
                "--override-os",
                "linux",
                "--override-arch",
                arch,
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
    ClientPull(String),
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
                Ok(Self::ClientPull(source))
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
            ensure!(
                !source.contains(['"', '\\']) && !source.chars().any(char::is_control),
                "Invalid HTTPS URL"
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
        if let Some(ref expected) = digest {
            parse_sha256(expected)?;
        }
        let name = c.destination(&name)?;
        let mut source = Source::resolve(source, raw, client_pull)?;
        if let Source::Raw(ref mut file, _) = source
            && let Some(expected) = digest.as_deref()
        {
            let mut hasher = Sha256::new();
            io::copy(file, &mut hasher)?;
            let computed = format!("sha256:{:x}", hasher.finalize());
            check_digest(Some(expected), &computed)?;
            file.rewind()?;
        }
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
        let mut vm = api.create(&json!({"mode":"linux","init_args":["container"],"uplink":if online {"outbound"} else {"none"}}))?;

        let result = (|| -> Result<Value> {
            api.start(&vm, true, false)?;
            let builder = Builder { api, vm: &vm };
            let kind = fs.unwrap_or_default().to_possible_value().unwrap();
            let (hash, length, command) = match source {
                Source::Https(url) => {
                    let data =
                        builder.exec(&["sh", "-c", HTTPS_SCRIPT], Cursor::new(url.into_bytes()))?;
                    let (n, hash) = parse_raw_report(&data)?;
                    check_digest(digest.as_deref(), &hash)?;
                    (hash, Some(n), Value::Null)
                }
                Source::Raw(file, _) => {
                    let data = builder.exec(&["sh", "-c", RAW_SCRIPT], file)?;
                    let (n, hash) = parse_raw_report(&data)?;
                    check_digest(digest.as_deref(), &hash)?;
                    ensure!(
                        size.is_none_or(|s| s == n),
                        "The imported disk size differs from the original"
                    );
                    (hash, Some(n), Value::Null)
                }
                Source::ClientPull(reference) => {
                    let platform = builder.platform()?;
                    let file = local_pull(&reference, platform.oci_arch)?;
                    let (hash, command) = builder.import_oci(
                        platform,
                        kind.get_name(),
                        "",
                        file,
                        digest.as_deref(),
                    )?;
                    (hash, None, command)
                }
                Source::Archive(file) => {
                    let (hash, command) = builder.import_oci(
                        builder.platform()?,
                        kind.get_name(),
                        "",
                        file,
                        digest.as_deref(),
                    )?;
                    (hash, None, command)
                }
                Source::Registry(reference) => {
                    let (hash, command) = builder.import_oci(
                        builder.platform()?,
                        kind.get_name(),
                        &reference,
                        io::empty(),
                        digest.as_deref(),
                    )?;
                    (hash, None, command)
                }
            };

            api.mutate("stop", &vm, json!({}))?;
            ensure!(!INTERRUPTED.load(Ordering::Relaxed), "import interrupted");
            if online {
                let mut spec = vm["spec"].clone();
                spec["uplink"] = json!("none");
                vm = api.mutate("update", &vm, json!({"spec":spec}))?;
            }
            let details = json!({"digest":hash,"fs":(!raw).then(||kind.get_name()),"size":length,"command":command});
            Ok(details)
        })();
        let details = match result {
            Ok(details) => details,
            Err(e) => {
                let _ = api.mutate("kill", &vm, json!({}));
                if let Err(cleanup) = api.mutate("delete", &vm, json!({})) {
                    eprintln!(
                        "pasiv: Could not delete temporary import VM {}: {}",
                        vm["vm"],
                        error::message(&cleanup)
                    );
                }
                return Err(e);
            }
        };
        let report = json!({"id":vm["vm"],"digest":details["digest"]});
        c.finish_import(&vm, name, details)?;
        print_json(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_validation_and_mismatch_message() {
        let valid = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let other = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        assert_eq!(
            parse_sha256(valid).unwrap(),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        for bad in [
            "sha256:short",
            "sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(parse_sha256(bad).is_err(), "{bad}");
        }
        let err = check_digest(Some(valid), other).unwrap_err().to_string();
        assert!(err.contains(valid) && err.contains(other), "{err}");
    }

    #[test]
    fn https_url_validation_rejects_injection_chars() {
        for bad in [
            "https://example.test/a\"b",
            "https://example.test/a\\b",
            "https://example.test/a\nb",
            "http://example.test/disk",
        ] {
            assert!(Source::resolve(bad.into(), true, false).is_err(), "{bad}");
        }
        assert!(Source::resolve("https://example.test/disk".into(), true, false).is_ok());
    }

    #[test]
    fn exec_stream_surfaces_local_read_error_over_disconnect() {
        struct FailingReader;
        impl Read for FailingReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("local disk read failed"))
            }
        }
        let (client, server) = UnixStream::pair().unwrap();
        drop(server);
        let err = exec_stream(client, FailingReader).unwrap_err();
        let msg = error::message(&err);
        assert!(msg.contains("local disk read failed"), "{msg}");
        assert!(!msg.contains("Lost the connection"), "{msg}");
    }

    #[test]
    fn exec_stream_preserves_remote_exit_code_during_upload() {
        struct EndlessReader;
        impl Read for EndlessReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                buf.fill(b'x');
                Ok(buf.len())
            }
        }
        let (client, server) = UnixStream::pair().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let peer = thread::spawn(move || {
            let _ = send(&server, &Frame::Exit(7));
            let _ = done_rx.recv();
        });
        let err = exec_stream(client, EndlessReader).unwrap_err();
        let _ = done_tx.send(());
        peer.join().unwrap();
        let msg = error::message(&err);
        assert!(msg.contains("exit code 7"), "{msg}");
    }

    #[test]
    fn defaults_and_raw_report_parsing() {
        let d = build_defaults(&json!({
            "config": {
                "Entrypoint": ["/app"],
                "Cmd": ["--serve"],
                "Env": ["FOO=bar"]
            }
        }))
        .unwrap();
        assert_eq!(d.args, vec!["/app", "--serve"]);
        assert_eq!(d.env, vec!["FOO=bar", DEFAULT_PATH]);
        assert_eq!(d.dir, "/");
        assert_eq!(d.user, "");

        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let (size, digest) = parse_raw_report(format!("512 {hex}\n").as_bytes()).unwrap();
        assert_eq!(size, 512);
        assert_eq!(digest, format!("sha256:{hex}"));
    }
}

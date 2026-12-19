//! Runs only inside the tools initrd. Input arrives over an ordinary exec session.
use anyhow::{Context, Result, bail, ensure};
use pasiv_guest::{DEFAULT_PATH, Defaults};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const DISK: &str = "/dev/vda";
const WORK: &str = "/mnt/.pasiv-build";
fn tool(name: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(name)
        .env(
            "TMPDIR",
            if Path::new(WORK).exists() {
                WORK
            } else {
                "/tmp"
            },
        )
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(io::stderr()))
        .status()
        .with_context(|| name.to_owned())?;
    ensure!(status.success(), "{name} failed: {status}");
    Ok(())
}

fn raw(mut input: impl Read) -> Result<Value> {
    let mut disk = File::options().write(true).open(DISK)?;
    let capacity = disk.seek(SeekFrom::End(0))?;
    disk.rewind()?;
    let mut hash = Sha256::new();
    let mut buf = [0; 65536];
    let mut size = 0u64;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        ensure!(size <= capacity, "input exceeds blank disk capacity");
        hash.update(&buf[..n]);
        // The CLI always supplies a fresh, zero-filled disk.
        if buf[..n].iter().all(|&b| b == 0) {
            disk.seek(SeekFrom::Current(n as i64))?;
        } else {
            disk.write_all(&buf[..n])?;
        }
    }
    ensure!(
        size > 0 && size.is_multiple_of(512),
        "invalid raw disk length"
    );
    disk.sync_all()?;
    Ok(json!({"size":size,"digest":format!("sha256:{:x}", hash.finalize())}))
}

fn https() -> Result<Value> {
    let url = io::read_to_string(io::stdin().take(65536))?;
    ensure!(
        url.starts_with("https://")
            && !url.contains(['"', '\\'])
            && !url.chars().any(char::is_control),
        "invalid URL"
    );
    // Signed URLs must stay out of command lines and VM metadata.
    File::create_new("/run/status")?;
    let mut child = Command::new("curl")
        .args([
            "--disable",
            "--globoff",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--location",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "3600",
            "--cacert",
            "/etc/ssl/certs/ca-certificates.crt",
            "--write-out",
            "%output{/run/status}%{response_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    writeln!(child.stdin.take().unwrap(), "url = \"{url}\"")?;
    let result = raw(child.stdout.take().unwrap());
    ensure!(
        child.wait()?.success() && fs::read_to_string("/run/status")? == "200",
        "HTTPS download failed"
    );
    result
}

fn prepare(kind: &str, source: Option<&String>) -> Result<()> {
    match kind {
        "ext4" => tool(
            "mkfs.ext4",
            &[
                "-q",
                "-F",
                "-m",
                "0",
                "-i",
                "262144",
                "-J",
                "size=64",
                "-E",
                "nodiscard,assume_storage_prezeroed=1,lazy_journal_init=1",
                DISK,
            ],
        )?,
        "xfs" => tool("mkfs.xfs", &["-q", "-f", "-K", "-l", "size=64m", DISK])?,
        _ => bail!("unknown filesystem"),
    }
    tool("mount", &["-t", kind, DISK, "/mnt"])?;
    fs::create_dir(WORK)?;
    env::set_current_dir(WORK)?;
    let src = if let Some(reference) = source {
        ensure!(
            reference.starts_with("docker://"),
            "expected registry reference"
        );
        reference.as_str()
    } else {
        io::copy(
            &mut pasiv_guest::guest_lock!(io::stdin().lock(), "lock.import.archive"),
            &mut File::create_new("archive")?,
        )?;
        "oci-archive:archive"
    };
    tool(
        "skopeo",
        &[
            // Skopeo uses /var/tmp for image data independently of TMPDIR.
            "--tmpdir",
            WORK,
            "--insecure-policy",
            "--command-timeout",
            "10m",
            "copy",
            "--src-no-creds",
            "--src-tls-verify=true",
            "--preserve-digests",
            src,
            "oci:oci:root",
        ],
    )
}

fn blob(desc: &Value) -> Result<PathBuf> {
    let digest = desc["digest"]
        .as_str()
        .and_then(|d| d.strip_prefix("sha256:"))
        .context("expected SHA-256")?;
    ensure!(
        digest.len() == 64 && hex::decode(digest).is_ok(),
        "bad digest"
    );
    let path = Path::new("oci/blobs/sha256").join(digest);
    let mut f = File::open(&path)?;
    let mut h = Sha256::new();
    ensure!(
        Some(std::io::copy(&mut f, &mut h)?) == desc["size"].as_u64()
            && hex::encode(h.finalize()) == digest,
        "digest mismatch"
    );
    Ok(path)
}
fn unpack() -> Result<Value> {
    env::set_current_dir(WORK)?;
    let index: Value = serde_json::from_slice(&fs::read("oci/index.json")?)?;
    let desc = &index["manifests"][0];
    let manifest: Value = serde_json::from_slice(&fs::read(blob(desc)?)?)?;
    for layer in manifest["layers"].as_array().context("missing layers")? {
        blob(layer)?;
    }
    let config: Value = serde_json::from_slice(&fs::read(blob(&manifest["config"])?)?)?;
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
    let defaults = Defaults {
        args,
        env,
        dir: cfg["WorkingDir"].as_str().unwrap_or("/").into(),
        user: cfg["User"].as_str().unwrap_or("").into(),
    };
    tool("umoci", &["raw", "unpack", "--image", "oci:root", "rootfs"])?;
    // Move within the target filesystem, including hard links and xattrs.
    for entry in fs::read_dir("rootfs")? {
        let entry = entry?;
        fs::rename(entry.path(), Path::new("/mnt").join(entry.file_name()))?;
    }
    serde_json::to_writer(File::create_new("/mnt/.pasiv.json")?, &defaults)?;
    env::set_current_dir("/")?;
    fs::remove_dir_all(WORK)?;
    tool("sync", &[])?;
    let _ = tool("fstrim", &["/mnt"]);
    tool("umount", &["/mnt"])?;
    Ok(json!({"digest":desc["digest"],"command":defaults.args}))
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("raw") => raw(pasiv_guest::guest_lock!(
            io::stdin().lock(),
            "lock.import.raw"
        ))?,
        Some("https") => https()?,
        Some("prepare") => {
            prepare(args.get(1).context("missing filesystem")?, args.get(2))?;
            return Ok(());
        }
        Some("unpack") => unpack()?,
        _ => bail!("expected raw, https, prepare or unpack"),
    };
    println!("{result}");
    Ok(())
}

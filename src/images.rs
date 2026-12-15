//! Image downloads and offline extraction use separate transient workers.
use super::*;
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
fn worker(jail: &Path, closure: &str) -> Result<Command> {
    let mut c = Command::new("systemd-run");
    c.args([
        "--quiet",
        "--collect",
        "--wait",
        "--pipe",
        "--expand-environment=no",
    ])
    .stdin(Stdio::null());
    c.arg(format!("--setenv=PATH={}", env::var("PATH")?))
        .arg("--setenv=TMPDIR=/work");
    for p in [
        "PrivateDevices=yes",
        "MountAPIVFS=no",
        "PrivateIPC=yes",
        "PrivatePIDs=yes",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "RestrictNamespaces=yes",
        "SystemCallFilter=~@mount @reboot @swap @module @raw-io @debug @keyring",
        "TemporaryFileSystem=/var/tmp:nodev,nosuid,noexec",
        "TemporaryFileSystem=/work:nodev,nosuid,noexec",
        "WorkingDirectory=/work",
    ] {
        c.arg(format!("--property={p}"));
    }
    if env::var_os("PASIV_SYSTEMD").is_some() {
        c.args([
            "--property=BindsTo=pasiv.service",
            "--property=After=pasiv.service",
        ]);
    }
    for path in fs::read_to_string(env::var(closure)?)?.lines() {
        c.arg(format!("--property=BindReadOnlyPaths={path}"));
    }
    c.arg(format!("--property=RootDirectory={}", jail.display()));
    Ok(c)
}

// Both ends must agree on whether a size and upload follow the request.
pub fn server_fetch(source: &str, raw: bool, client_pull: bool) -> Result<bool> {
    let registry = source.starts_with("docker://");
    ensure!(
        !client_pull || registry,
        "--client-pull requires a docker:// reference"
    );
    ensure!(
        !raw || !registry,
        "--raw requires a local disk file or HTTPS URL"
    );
    if source.starts_with("https://") {
        ensure!(raw, "HTTPS disk imports require --raw");
        return Ok(true);
    }
    ensure!(!source.starts_with("http://"), "disk URLs require HTTPS");
    Ok(registry && !client_pull)
}

fn check_registry(source: &str) -> Result<()> {
    let reference = source
        .strip_prefix("docker://")
        .context("expected docker://")?;
    ensure!(
        !reference.is_empty()
            && !reference.contains("://")
            && reference
                .split_once('@')
                .is_none_or(|(_, digest)| digest.starts_with("sha256:")
                    && digest.len() == 71
                    && hex::decode(&digest[7..]).is_ok())
            && reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"./:@_-[]".contains(&b)),
        "invalid registry reference"
    );
    Ok(())
}

pub fn fetch(d: &Path, id: &str, slot: u32, source: &str) -> Result<()> {
    let https = source.starts_with("https://");
    if !https {
        check_registry(source)?;
    }
    let jail = d.join("fetch");
    fs::create_dir(&jail)?;
    fs::create_dir(jail.join("etc"))?;
    fs::write(jail.join("etc/resolv.conf"), "nameserver 1.1.1.1\n")?;
    // Only the dynamic user can reach this output through its private root.
    let out = jail.join("out");
    fs::create_dir(&out)?;
    fs::set_permissions(&out, fs::Permissions::from_mode(0o777))?;
    let mut c = worker(&jail, "PASIV_FETCH_CLOSURE")?;
    c.args([
        "--property=DynamicUser=yes",
        "--property=ReadWritePaths=+/out",
        "--property=CapabilityBoundingSet=",
        "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "--setenv=HOME=/work",
        "--setenv=GODEBUG=netdns=go",
        "--setenv=SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
    ])
    .arg(format!(
        "--property=BindReadOnlyPaths={}:/etc/ssl/certs/ca-certificates.crt",
        env::var("PASIV_CA_BUNDLE")?
    ));
    let result = (|| -> Result<()> {
        let ns = network::prepare_fetch(id, slot)?;
        c.arg(format!("--property=NetworkNamespacePath=/run/netns/{ns}"));
        if https {
            // Keep signed URLs out of the transient unit's command line.
            ensure!(
                !source.contains(['"', '\\']) && !source.chars().any(char::is_control),
                "invalid disk URL"
            );
            fs::write(jail.join("url"), format!("url = \"{source}\"\n"))?;
            c.arg(env::var("PASIV_CURL")?).args([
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
                "--output",
                "/out/archive",
                "--write-out",
                "%{response_code}",
                "--config",
                "/url",
            ]);
            let status = run(&mut c)?;
            ensure!(status == "200", "expected HTTP 200, got {status}");
        } else {
            c.arg(env::var("PASIV_SKOPEO")?).args([
                "--insecure-policy",
                "--command-timeout",
                "10m",
                "copy",
                "--src-no-creds",
                "--src-tls-verify=true",
                "--preserve-digests",
                source,
                "oci-archive:/out/archive",
            ]);
            run(&mut c)?;
        }
        Ok(())
    })();
    let cleanup = network::remove_fetch(id);
    result.context(if https {
        "HTTPS disk download failed"
    } else {
        "registry pull failed"
    })?;
    cleanup?;
    runtime::clone_file(&out.join("archive"), &d.join("archive"), 0o600)?;
    fs::remove_dir_all(jail)?;
    Ok(())
}

const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub fn check_raw_size(size: u64) -> Result<()> {
    ensure!(
        size > 0 && size.is_multiple_of(512),
        "raw disk size must be a positive multiple of 512 bytes"
    );
    Ok(())
}

// Keep zero-filled regions sparse, including a trailing hole. Only write new files.
pub fn copy_raw(
    mut input: impl Read,
    output: &mut File,
    size: u64,
    mut hash: Option<&mut Sha256>,
) -> Result<()> {
    use std::io::{Seek, SeekFrom};
    check_raw_size(size)?;
    let mut buf = [0u8; 65536];
    let mut left = size;
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        let chunk = &mut buf[..n];
        input.read_exact(chunk).context("short raw disk")?;
        if let Some(h) = &mut hash {
            h.update(&*chunk);
        }
        if chunk.iter().all(|&b| b == 0) {
            output.seek(SeekFrom::Current(n as i64))?;
        } else {
            output.write_all(chunk)?;
        }
        left -= n as u64;
    }
    output.set_len(size)?;
    Ok(())
}

pub fn import_raw(d: &Path, input: impl Read, size: u64) -> Result<(String, Job)> {
    let mut disk = File::create_new(d.join("disk"))?;
    let mut hash = Sha256::new();
    copy_raw(input, &mut disk, size, Some(&mut hash))?;
    let job = Job {
        dir: "/".into(),
        env: vec![DEFAULT_PATH.into()],
        ..Job::default()
    };
    Ok((format!("sha256:{:x}", hash.finalize()), job))
}

pub fn import(d: &Path, root_fs: RootFs) -> Result<(String, Job)> {
    let jail = d.join("extract");
    fs::create_dir(&jail)?;
    // Only new, zero-filled sparse files may use assume_storage_prezeroed.
    File::create_new(d.join("disk"))?.set_len(1 << 40)?;
    let mut c = worker(&jail, "PASIV_IMPORT_CLOSURE")?;
    c.args([
        "--property=PrivateNetwork=yes",
        "--property=RestrictAddressFamilies=AF_UNIX",
        "--property=CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETFCAP",
    ])
        .arg(format!(
            "--property=BindReadOnlyPaths={}/archive:/input",
            d.display()
        ))
        .arg(format!("--property=BindPaths={}/disk:/output", d.display()))
        .arg(format!(
            "--property=BindReadOnlyPaths={}:/worker",
            env::current_exe()?.display()
        ))
        .args(["/worker", "unpack", root_fs.to_possible_value().unwrap().get_name()]);
    let result = run(&mut c)?;
    fs::remove_dir_all(jail)?;
    let (digest, job): (String, Job) = serde_json::from_str(&result)?;
    ensure!(
        digest.starts_with("sha256:") && digest.len() == 71 && hex::decode(&digest[7..]).is_ok(),
        "invalid digest"
    );
    Ok((digest, job))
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
pub fn unpack(root_fs: RootFs) -> Result<()> {
    ensure!(
        env::current_dir()? == Path::new("/work"),
        "requires import jail"
    );
    run(Command::new("skopeo").args([
        "--insecure-policy",
        "copy",
        "--preserve-digests",
        "oci-archive:/input",
        "oci:oci:root",
    ]))?;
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
    let job = Job {
        args,
        env,
        dir: cfg["WorkingDir"].as_str().unwrap_or("/").into(),
        user: cfg["User"].as_str().unwrap_or("").into(),
        ..Job::default()
    };
    run(Command::new("umoci").args(["unpack", "--image", "oci:root", "bundle"]))?;
    match root_fs {
        RootFs::Ext4 => run(Command::new("mkfs.ext4").args([
            "-q",
            "-F",
            "-m",
            "0",
            "-i",
            "262144",
            "-J",
            "size=64",
            "-E",
            "assume_storage_prezeroed=1,lazy_journal_init=1",
            "-d",
            "bundle/rootfs",
            "/output",
        ]))?,
        // Populate directly from the unpacked tree, without a host mount.
        RootFs::Xfs => run(Command::new("mkfs.xfs").args([
            "-q",
            "-f",
            "-K",
            "-l",
            "size=64m",
            "-p",
            "bundle/rootfs",
            "/output",
        ]))?,
    };
    println!("{}", json!([desc["digest"], job]));
    Ok(())
}

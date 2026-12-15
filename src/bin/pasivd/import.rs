use super::*;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

fn permitted_endpoint(ip: std::net::IpAddr) -> bool {
    // DNS answers are untrusted even when the registry name is configured.
    // Never let an import worker reach host-local, private, or metadata IPs.
    match ip {
        std::net::IpAddr::V4(ip) => ![
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ]
        .iter()
        .any(|range| range.parse::<ipnet::Ipv4Net>().unwrap().contains(&ip)),
        std::net::IpAddr::V6(ip) => ![
            "::/128",
            "::1/128",
            "::ffff:0:0/96",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ]
        .iter()
        .any(|range| range.parse::<ipnet::Ipv6Net>().unwrap().contains(&ip)),
    }
}

static BUSY: AtomicBool = AtomicBool::new(false);
struct Permit;
impl Drop for Permit {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release)
    }
}

fn source(s: &str, registries: &[String]) -> Result<String> {
    ensure!(
        !s.is_empty()
            && s.len() < 512
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._/-:@".contains(&b))
            && !s.starts_with('/')
            && !s.contains(".."),
        "invalid registry reference"
    );
    let first = s.split('/').next().unwrap();
    let image = if !s.contains('/') {
        format!("docker.io/library/{s}")
    } else if !first.contains(['.', ':']) {
        format!("docker.io/{s}")
    } else {
        s.into()
    };
    let host = image.split('/').next().unwrap();
    ensure!(registries.iter().any(|r| r == host), "registry not allowed");
    Ok(format!("docker://{image}"))
}
fn worker(dir: &Path, endpoints: Option<&[String]>, args: &[&str]) -> Result<()> {
    let mut c = Command::new("systemd-run");
    let job = dir.parent().unwrap().file_name().unwrap().to_str().unwrap();
    c.arg(format!("--unit=pasiv-import-{job}"));
    c.args([
        "--collect",
        "--quiet",
        "--pipe",
        "--wait",
        "--setenv=TMPDIR=/work/job/download",
        "-p",
        "RuntimeMaxSec=300",
        "-p",
        "MemoryMax=768M",
        "-p",
        "TasksMax=64",
        "-p",
        "CPUQuota=100%",
        "-p",
        "IOWeight=10",
        "-p",
        "PrivateDevices=yes",
        "-p",
        "TemporaryFileSystem=/tmp:rw,size=64M,nosuid,nodev,noexec",
        "-p",
        "ProtectHome=yes",
        "-p",
        "NoNewPrivileges=yes",
        "-p",
        "ProtectSystem=strict",
        "-p",
        "ProtectKernelTunables=yes",
        "-p",
        "ProtectControlGroups=yes",
        "-p",
        "ProtectProc=invisible",
        "-p",
        "RestrictNamespaces=yes",
        "-p",
        "TemporaryFileSystem=/:ro",
        "-p",
        "BindReadOnlyPaths=/usr /bin /lib /lib64 /etc/containers /etc/ssl/certs",
        "-p",
        "MountAPIVFS=yes",
        "-p",
        "UMask=0022",
        "-p",
        "WorkingDirectory=/work/job",
    ]);
    // Only the unpacker needs the writable output mount. Limit skopeo to
    // its download directory even when it reads a local untrusted archive.
    if args[0] == "/usr/bin/skopeo" {
        c.args([
            "-p",
            &format!("BindReadOnlyPaths={}:/work/job", path(dir)),
            "-p",
            &format!(
                "BindPaths={0}/download:/work/job/download {0}/download:/var/tmp",
                path(dir)
            ),
        ]);
    } else {
        c.args(["-p", &format!("BindPaths={}:/work/job", path(dir))]);
    }
    if let Some(endpoints) = endpoints {
        // Resolve only administrator-approved names, then pin both the resolver
        // and the cgroup IP policy to this exact set for the job's lifetime.
        use std::{collections::BTreeSet, net::ToSocketAddrs};
        let mut allowed = BTreeSet::new();
        let mut hosts = String::new();
        for host in endpoints {
            ensure!(
                host.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)),
                "invalid registry host"
            );
            if let Ok(addrs) = (host.as_str(), 443).to_socket_addrs() {
                for a in addrs {
                    let ip = a.ip();
                    if !permitted_endpoint(ip) {
                        continue;
                    }
                    hosts.push_str(&format!("{ip} {host}\n"));
                    allowed.insert(ip.to_string());
                }
            }
        }
        ensure!(!allowed.is_empty(), "no registry hosts resolved");
        fs::write(dir.join("hosts"), hosts)?;
        fs::set_permissions(
            dir.join("hosts"),
            <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o644),
        )?;
        c.args([
            "-p",
            "DynamicUser=yes",
            "-p",
            "CapabilityBoundingSet=",
            "-p",
            "RestrictAddressFamilies=AF_INET AF_INET6",
            "-p",
            "IPAddressDeny=any",
            "-p",
            &format!(
                "IPAddressAllow={}",
                allowed.into_iter().collect::<Vec<_>>().join(" ")
            ),
            "-p",
            &format!("BindReadOnlyPaths={}/hosts:/etc/hosts", path(dir)),
        ]);
    } else {
        c.args([
            "-p",
            "PrivateNetwork=yes",
            "-p",
            "CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETFCAP",
        ]);
    }
    let status = c
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(args)
        .stdin(std::process::Stdio::null())
        .status()?;
    ensure!(status.success(), "isolated image worker failed");
    Ok(())
}
struct Staging(PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        let d = &self.0;
        if umount(&d.join("work/root")).is_ok() && umount(&d.join("work")).is_ok() {
            let _ = fs::remove_dir_all(d);
        }
    }
}
pub fn clean(store: &Store) -> Result<()> {
    for entry in fs::read_dir(store.config.root.join("images"))? {
        let d = entry?.path();
        if d.join("pending").try_exists()? {
            let db = store.state.lock().unwrap();
            let published = db
                .images
                .values()
                .chain(db.defaults.values())
                .chain(db.objects.values().map(|o| &o.digest))
                .any(|digest| store.image(digest) == d);
            if published {
                fs::remove_file(d.join("pending"))?;
            } else {
                fs::remove_dir_all(d)?;
            }
        }
    }
    for e in fs::read_dir(store.config.root.join("imports"))? {
        let d = e?.path();
        let job = d.file_name().unwrap().to_str().context("invalid job")?;
        let _ = cmd(
            "systemctl",
            &["stop", &format!("pasiv-import-{job}.service")],
        );
        umount(&d.join("work/root"))?;
        umount(&d.join("work"))?;
        fs::remove_dir_all(d)?;
    }
    Ok(())
}
pub fn import(
    store: &Store,
    a: &Access,
    src: &str,
    name: Option<&str>,
    public: bool,
    input: Option<&mut dyn Read>,
) -> Result<Value> {
    if public {
        a.user()?;
    }
    if let Some(n) = name {
        valid(n)?;
    }
    let registry = input.is_none();
    let from = if registry {
        source(src, &store.config.registries)?
    } else {
        "oci-archive:/work/job/in.tar".into()
    };
    ensure!(!BUSY.swap(true, Ordering::Acquire), "import busy");
    let _permit = Permit;
    let tmp = Staging(store.config.root.join("imports").join(random()));
    let d = &tmp.0;
    let w = d.join("work");
    let out = d.join("out");
    fs::create_dir_all(&w)?;
    fs::create_dir(&out)?;
    let limit = store.config.import_mib as u64 * 1024 * 1024;
    cmd(
        "mount",
        &[
            "-t",
            "tmpfs",
            "-o",
            &format!("size={limit},mode=0755,nosuid,nodev,noexec"),
            "tmpfs",
            path(&w),
        ],
    )?;
    fs::create_dir(w.join("download"))?;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(w.join("download"), fs::Permissions::from_mode(0o777))?;
    if let Some(reader) = input {
        let mut f = File::create_new(w.join("in.tar"))?;
        ensure!(
            std::io::copy(&mut reader.take(limit + 1), &mut f)? <= limit,
            "archive too large"
        );
    }
    worker(
        &w,
        registry.then_some(store.config.registry_hosts.as_slice()),
        &[
            "/usr/bin/skopeo",
            "copy",
            "--quiet",
            &from,
            "oci:/work/job/download/oci:latest",
        ],
    )?;
    let disk = File::create_new(out.join("disk"))?;
    disk.set_len(u64::from(store.config.disk_gib) << 30)?;
    cmd(
        "mkfs.ext4",
        &[
            "-q",
            "-F",
            "-m",
            "0",
            "-i",
            "1048576",
            path(&out.join("disk")),
        ],
    )?;
    File::create_new(out.join("trusted"))?.sync_all()?;
    mount(&out, &w.join("root"))?;
    for file in [
        "agent",
        "busybox",
        "config",
        "manifest",
        "image.tar",
        "extracted",
    ] {
        ensure!(
            w.join(file).symlink_metadata().is_err(),
            "unexpected staging file"
        );
    }
    fs::copy(&store.config.guest, w.join("agent"))?;
    fs::copy("/usr/bin/busybox", w.join("busybox"))?;
    worker(
        &w,
        None,
        &[
            "/bin/sh",
            "-ec",
            r#"
 export TMPDIR=/work/job
 umoci raw unpack --image download/oci:latest extracted
 test ! -e extracted/.pasiv && test ! -L extracted/.pasiv
 mkdir extracted/.pasiv
 cp agent busybox extracted/.pasiv/
 chmod 755 extracted/.pasiv/*
 cp -a extracted/. root/
 skopeo inspect --config oci:download/oci:latest > config
 skopeo inspect --raw oci:download/oci:latest > manifest
 tar -C download/oci -cf /work/job/image.tar oci-layout index.json blobs
 "#,
        ],
    )?;
    umount(&w.join("root"))?;
    disk.sync_all()?;
    for n in ["manifest", "config", "image.tar"] {
        let p = w.join(n);
        let m = p.symlink_metadata()?;
        ensure!(
            m.is_file() && m.nlink() == 1 && (n == "image.tar" || m.len() < 4 * 1024 * 1024),
            "invalid worker output"
        );
    }
    let digest = format!("sha256:{}", hash(&fs::read(w.join("manifest"))?));
    let cfg: Value = load(&w.join("config"))?;
    let c = &cfg["config"];
    let strings = |k: &str| serde_json::from_value::<Vec<String>>(c[k].clone()).unwrap_or_default();
    let mut args = strings("Entrypoint");
    args.extend(strings("Cmd"));
    let workload = Workload {
        args,
        env: strings("Env"),
        user: c["User"].as_str().unwrap_or("").into(),
        cwd: c["WorkingDir"].as_str().unwrap_or("/").into(),
    };
    save(&out, "workload", &workload)?;
    fs::copy(w.join("image.tar"), out.join("image.tar"))?;
    File::open(out.join("image.tar"))?.sync_all()?;
    sync_dir(&out)?;
    let mut db = store.state.lock().unwrap();
    let mut new = db.clone();
    let fallback = &digest[7..23];
    let name = name.unwrap_or(fallback);
    new.publish(a, name, digest.clone(), public)?;
    let dest = store.image(&digest);
    if dest.try_exists()? {
        require_trusted(&dest)?;
        store.commit(&mut db, new)?;
    } else {
        File::create_new(out.join("pending"))?.sync_all()?;
        sync_dir(&out)?;
        fs::rename(out, &dest)?;
        if let Err(e) = sync_dir(dest.parent().unwrap()).and_then(|_| store.commit(&mut db, new)) {
            fs::remove_dir_all(&dest)?;
            return Err(e);
        }
        let _ = fs::remove_file(dest.join("pending"));
    }
    Ok(json!({"digest":digest,"name":name,"public":public}))
}
use std::os::unix::fs::MetadataExt;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registry_sources_are_explicitly_allowed() {
        let hosts = ["docker.io".into()];
        assert_eq!(
            source("debian:13", &hosts).unwrap(),
            "docker://docker.io/library/debian:13"
        );
        assert!(source("other.example/repo", &hosts).is_err());
        assert!(source("file:///data", &hosts).is_err());
    }
    #[test]
    fn registry_dns_cannot_pin_private_or_metadata_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!permitted_endpoint(ip.parse().unwrap()), "allowed {ip}");
        }
        for ip in ["1.1.1.1", "2606:4700:4700::1111"] {
            assert!(permitted_endpoint(ip.parse().unwrap()), "blocked {ip}");
        }
    }
}

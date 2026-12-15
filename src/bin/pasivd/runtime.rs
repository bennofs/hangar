use super::*;
use Backend::*;
use net::Address;
use std::os::unix::{
    fs::{MetadataExt, PermissionsExt, chown},
    net::UnixStream,
};
use std::thread::sleep;
use std::time::{Duration, Instant};

pub fn channel(store: &Store, o: &Object) -> Result<UnixStream> {
    open_channel(store, o, Duration::from_secs(5))
}

fn open_channel(store: &Store, o: &Object, timeout: Duration) -> Result<UnixStream> {
    ensure!(o.slot.is_some(), "instance stopped");
    let vm = o.backend != Gvisor;
    let mut s =
        UnixStream::connect(
            store
                .run(&o.id)
                .join(if vm { "io/vsock" } else { "io/guest" }),
        )?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    if vm {
        s.write_all(b"CONNECT 5050\n")?;
        let started = Instant::now();
        let mut header = vec![];
        for _ in 0..64 {
            ensure!(started.elapsed() < timeout, "vsock handshake timed out");
            let mut b = [0];
            s.read_exact(&mut b)?;
            if b[0] == 10 {
                break;
            }
            header.push(b[0]);
        }
        ensure!(header.starts_with(b"OK "), "vsock connection refused");
    }
    Ok(s)
}
fn call(store: &Store, o: &Object, req: &Guest) -> Result<()> {
    let mut s = channel(store, o)?;
    send(&mut s, req)?;
    ensure!(receive::<bool>(&mut s)?, "guest rejected request");
    Ok(())
}
fn wait<T>(mut f: impl FnMut() -> Result<T>) -> Result<T> {
    let start = Instant::now();
    loop {
        match f() {
            Ok(value) => return Ok(value),
            Err(e) if start.elapsed() > Duration::from_secs(12) => return Err(e),
            Err(_) => sleep(Duration::from_millis(40)),
        }
    }
}
const GVISOR_UID: u32 = 199998;

fn verify_gvisor_account() -> Result<()> {
    let uid = GVISOR_UID.to_string();
    let accounts = fs::read_to_string("/etc/passwd")?
        .lines()
        .filter_map(|line| {
            let f: Vec<_> = line.split(':').collect();
            (f.len() >= 4 && f[2] == uid).then(|| (f[0].to_owned(), f[3].to_owned()))
        })
        .collect::<Vec<_>>();
    let groups = fs::read_to_string("/etc/group")?
        .lines()
        .filter_map(|line| {
            let f: Vec<_> = line.split(':').collect();
            (f.len() >= 3 && f[2] == uid).then(|| f[0].to_owned())
        })
        .collect::<Vec<_>>();
    ensure!(
        accounts == [("pasiv-gvisor".into(), uid)] && groups == ["pasiv-gvisor"],
        "reserve UID/GID 199998 for pasiv-gvisor"
    );
    for file in ["/etc/subuid", "/etc/subgid"] {
        ensure!(
            fs::read_to_string(file)?
                .lines()
                .any(|line| line == "pasiv-gvisor:1000000:65535"),
            "reserve subordinate IDs 1000000..1065535 for pasiv-gvisor in {file}"
        );
    }
    Ok(())
}

fn runsc(st: &Store, o: &Object, argv: &[&str]) -> Result<String> {
    runsc_with_image(st, o, argv, None)
}
fn runsc_with_image(
    st: &Store,
    o: &Object,
    argv: &[&str],
    image: Option<(&Path, bool)>,
) -> Result<String> {
    let mut args = vec![
        "--network=host",
        "--overlay2=none",
        "--host-uds=create",
        "--directfs=true",
        "--ignore-cgroups",
    ];
    let root = format!("--root={}", path(&st.run(&o.id).join("sc")));
    args.push(&root);
    args.extend(argv);
    args.push(&o.id);
    let start = matches!(argv[0], "run" | "restore");
    let run = st.run(&o.id);
    let mut c = std::process::Command::new("systemd-run");
    c.args(["--collect", "--quiet"]);
    c.arg(format!(
        "--setenv=PATH=/run/wrappers/bin:{}",
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into())
    ));
    if start {
        c.args([
            "--service-type=oneshot",
            "--remain-after-exit",
            "--slice=system.slice",
            &format!("--unit=pasiv-{}", o.id),
        ]);
    } else {
        c.args(["--pipe", "--wait"]);
    }
    for property in [
        format!("User={GVISOR_UID}"),
        format!("Group={GVISOR_UID}"),
        format!("MemoryMax={}M", o.memory_mib),
        format!("CPUQuota={}00%", o.cpus),
        "TasksMax=512".into(),
        "TimeoutStartSec=30".into(),
        // NixOS's newuidmap/newgidmap wrappers carry CAP_SETPCAP in
        // addition to the mapping capability. runsc starts with none.
        "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SETPCAP".into(),
        "NoNewPrivileges=no".into(),
        "ProtectSystem=strict".into(),
        "ProtectHome=yes".into(),
        "PrivateTmp=yes".into(),
        "PrivateIPC=yes".into(),
        "PrivateDevices=yes".into(),
        "ProtectProc=invisible".into(),
        "ProtectKernelTunables=yes".into(),
        "ProtectKernelModules=yes".into(),
        "ProtectKernelLogs=yes".into(),
        "ProtectControlGroups=yes".into(),
        "ProtectClock=yes".into(),
        "LockPersonality=yes".into(),
        "RestrictRealtime=yes".into(),
        // Hide the catalog and other instances. The bundle includes the
        // writable root mount, guest socket directory and runsc state.
        format!("TemporaryFileSystem={}:ro", path(&st.config.root)),
        format!("BindPaths={}", path(&run)),
        format!(
            "NetworkNamespacePath=/run/netns/pvs{}",
            o.slot.context("missing slot")?
        ),
    ] {
        c.args(["-p", &property]);
    }
    if let Some((source, readonly)) = image {
        let destination = run.join("image");
        fs::create_dir_all(&destination)?;
        c.args([
            "-p",
            &format!(
                "{}={}:{}",
                if readonly {
                    "BindReadOnlyPaths"
                } else {
                    "BindPaths"
                },
                path(source),
                path(&destination)
            ),
        ]);
    }
    c.arg(&st.config.runsc);
    let status = c
        .env_remove("PASIV_INTROSPECTION_AUTH")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()?;
    if !status.status.success() {
        let detail = if start {
            cmd(
                "journalctl",
                &[
                    "-u",
                    &format!("pasiv-{}.service", o.id),
                    "-n",
                    "8",
                    "--no-pager",
                ],
            )
            .unwrap_or_default()
        } else {
            String::from_utf8_lossy(&status.stderr).into_owned()
        };
        bail!(
            "runsc failed: {}",
            detail.chars().take(1024).collect::<String>()
        );
    }
    if start {
        let unit = format!("pasiv-{}.service", o.id);
        wait(|| {
            if cmd("systemctl", &["is-failed", &unit]).is_ok() {
                bail!(
                    "runsc unit failed: {}",
                    cmd("journalctl", &["-u", &unit, "-n", "8", "--no-pager"]).unwrap_or_default()
                );
            }
            ensure!(
                cmd("systemctl", &["is-active", &unit])?.trim() == "active",
                "runsc unit pending"
            );
            Ok(())
        })?;
    }
    Ok(String::new())
}
fn gvisor(st: &Store, o: &Object, _a: &Address, restore: bool) -> Result<()> {
    verify_gvisor_account()?;
    let run = st.run(&o.id);
    let root = run.join("root");
    chown(&run, Some(GVISOR_UID), Some(GVISOR_UID))?;
    chown(run.join("io"), Some(GVISOR_UID), Some(GVISOR_UID))?;
    mount_gvisor(&st.obj(&o.id), &run)?;
    let caps = ["CAP_SETUID", "CAP_SETGID", "CAP_CHOWN", "CAP_DAC_OVERRIDE"];
    let spec = json!({
        "ociVersion":"1.0.2","root":{"path":root},
        "process":{
            "args":["/.pasiv/agent","uds"],
            "env":["PATH=/usr/bin:/bin:/usr/sbin:/sbin","HOME=/root"],
            "cwd":"/","user":{"uid":0,"gid":0},
            "capabilities":{"bounding":caps,"effective":caps,"permitted":caps}
        },
        "linux":{
            "namespaces":[
                {"type":"user"},{"type":"mount"},{"type":"pid"},{"type":"ipc"},{"type":"uts"}
            ],
            "uidMappings":[{"containerID":0,"hostID":GVISOR_UID,"size":1},{"containerID":1,"hostID":1000000,"size":65535}],
            "gidMappings":[{"containerID":0,"hostID":GVISOR_UID,"size":1},{"containerID":1,"hostID":1000000,"size":65535}],
            "resources":{"cpu":{"quota":u64::from(o.cpus)*100000,"period":100000},"memory":{"limit":u64::from(o.memory_mib)<<20}}
        },
        "mounts":[
            {"destination":"/proc","type":"proc","source":"proc"},
            {"destination":"/dev","type":"tmpfs","source":"tmpfs"},
            {"destination":"/dev/pts","type":"devpts","source":"devpts"},
            {"destination":"/.pasiv/io","type":"bind","source":run.join("io"),"options":["rbind","rw"]}
        ]
    });
    save(&run, "config.json", &spec)?;
    chown(run.join("config.json"), Some(GVISOR_UID), Some(GVISOR_UID))?;
    if restore {
        let image = st.obj(&o.id).join("memory");
        runsc_with_image(
            st,
            o,
            &[
                "restore",
                "--detach",
                "--bundle",
                path(&run),
                "--image-path",
                path(&run.join("image")),
            ],
            Some((&image, true)),
        )?;
    } else {
        runsc(st, o, &["run", "--detach", "--bundle", path(&run)])?;
    }
    Ok(())
}
fn api(st: &Store, o: &Object, method: &str, endpoint: &str, body: Value) -> Result<()> {
    request(st, o, method, endpoint, body, "30").map(drop)
}
fn request(
    st: &Store,
    o: &Object,
    method: &str,
    endpoint: &str,
    body: Value,
    timeout: &str,
) -> Result<String> {
    let url = format!("http://localhost{endpoint}");
    let sock = st.run(&o.id).join("io/api");
    let mut args = vec![
        "--noproxy",
        "*",
        "-sS",
        "--fail-with-body",
        "--max-time",
        timeout,
        "--unix-socket",
        path(&sock),
        "-X",
        method,
        "-H",
        "Content-Type: application/json",
    ];
    let data = body.to_string();
    if data != "{}" {
        args.extend(["-d", &data]);
    }
    args.push(&url);
    let output = std::process::Command::new("curl").args(&args).output()?;
    ensure!(
        output.status.success(),
        "VMM API {endpoint} failed: {} {}",
        String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(256)
            .collect::<String>(),
        String::from_utf8_lossy(&output.stdout)
            .chars()
            .take(1024)
            .collect::<String>()
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn memory_psi(st: &Store, o: &Object) -> Option<MemoryPsi> {
    if o.backend == Gvisor {
        let text = fs::read_to_string(memory_high(o).with_file_name("memory.pressure")).ok()?;
        return MemoryPsi::parse(&text);
    }
    let mut s = open_channel(st, o, Duration::from_millis(100)).ok()?;
    send(&mut s, &Guest::MemoryPressure).ok()?;
    // The guest is untrusted. Bound both the response length and elapsed time.
    let mut frame = [0u8; 128];
    let start = Instant::now();
    let mut n = 0;
    while start.elapsed() < Duration::from_millis(100) {
        let count = s.read(&mut frame[n..]).ok()?;
        if count == 0 {
            return None;
        }
        n += count;
        if n >= 4 {
            let len = u32::from_be_bytes(frame[..4].try_into().ok()?) as usize;
            if len > frame.len() - 4 {
                return None;
            }
            if n >= len + 4 {
                return serde_json::from_slice::<MemoryPsi>(&frame[4..4 + len])
                    .ok()?
                    .validated();
            }
        }
    }
    None
}

// Read only on inspect. Walking page tables can be expensive and must stay
// outside the catalog lock and the host pressure loop.
pub fn snapshot_memory(st: &Store, o: &Object) -> Option<Value> {
    o.slot?;
    let file = match o.backend {
        Firecracker => "ram",
        CloudHypervisor => "memory-ranges",
        Gvisor => return None,
    };
    let bytes = fs::metadata(st.run(&o.id).join("snapshot").join(file))
        .ok()?
        .len();
    let procs = fs::read_to_string(memory_high(o).with_file_name("cgroup.procs")).ok()?;
    let pid = procs.lines().next()?.parse::<u32>().ok()?;
    let maps = fs::read_to_string(format!("/proc/{pid}/smaps")).ok()?;
    let suffix = format!("/snapshot/{file}");
    let mut matched = false;
    let mut pss = 0u64;
    let mut private = 0u64;
    let mut shared = 0u64;
    let mut mapped = 0u64;
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let key = fields.next()?;
        if key.contains('-') {
            matched = line.ends_with(&suffix) && fields.next() == Some("rw-p");
        } else if matched {
            let counter = match key {
                "Size:" => &mut mapped,
                "Pss:" => &mut pss,
                "Private_Dirty:" => &mut private,
                "Shared_Clean:" => &mut shared,
                _ => continue,
            };
            *counter += fields.next()?.parse::<u64>().ok()?;
        }
    }
    Some(json!({
        "backing_bytes": bytes, "mapped_kib": mapped, "pss_kib": pss,
        "private_dirty_kib": private, "shared_clean_kib": shared,
    }))
}

fn memory_high(o: &Object) -> PathBuf {
    Path::new("/sys/fs/cgroup/system.slice").join(format!("pasiv-{}.service/memory.high", o.id))
}

pub fn memory_target(st: &Store, o: &Object) -> Result<u32> {
    let balloon = match o.backend {
        Gvisor => {
            let high = fs::read_to_string(memory_high(o))?;
            return if high.trim() == "max" {
                Ok(o.memory_mib)
            } else {
                Ok(u32::try_from(high.trim().parse::<u64>()? >> 20)?)
            };
        }
        Firecracker => {
            let info: Value =
                serde_json::from_str(&request(st, o, "GET", "/balloon", json!({}), "1")?)?;
            info["amount_mib"]
                .as_u64()
                .context("missing balloon size")?
        }
        CloudHypervisor => {
            let info: Value =
                serde_json::from_str(&request(st, o, "GET", "/api/v1/vm.info", json!({}), "1")?)?;
            info["config"]["balloon"]["size"]
                .as_u64()
                .context("missing balloon size")?
                >> 20
        }
    };
    o.memory_mib
        .checked_sub(u32::try_from(balloon)?)
        .context("invalid balloon size")
}

pub fn set_memory_target(st: &Store, o: &Object, target: u32) -> Result<()> {
    let amount = o
        .memory_mib
        .checked_sub(target)
        .context("target exceeds guest RAM")?;
    match o.backend {
        Gvisor => {
            use std::os::unix::fs::OpenOptionsExt;
            let high = if amount == 0 {
                "max".into()
            } else {
                (u64::from(target) << 20).to_string()
            };
            // Avoid making the controller perform synchronous reclaim on behalf of the sandbox.
            File::options()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(memory_high(o))?
                .write_all(high.as_bytes())?;
        }
        Firecracker => {
            request(
                st,
                o,
                "PATCH",
                "/balloon",
                json!({"amount_mib":amount}),
                "1",
            )?;
        }
        CloudHypervisor => {
            request(
                st,
                o,
                "PUT",
                "/api/v1/vm.resize",
                json!({"desired_balloon":u64::from(amount)<<20}),
                "1",
            )?;
        }
    }
    Ok(())
}
// A VMM may still hold writable descriptors to its output. Give the daemon
// fresh inodes once per snapshot, then share those inodes across restores.
fn publish_backing(source: &Path, object: &Path) -> Result<()> {
    let staging = object.join("publishing");
    if staging.try_exists()? {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir(&staging)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        ensure!(entry.file_type()?.is_file(), "unexpected snapshot entry");
        let file = staging.join(entry.file_name());
        clone_file(&entry.path(), &file)?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o444))?;
        File::open(file)?.sync_all()?;
    }
    sync_dir(&staging)?;
    fs::rename(staging, object.join("backing"))?;
    sync_dir(object)
}

// Older VM snapshots stored the VMM's output directly in memory/. Keep it
// until the new directory is durable so interrupted upgrades can be retried.
pub fn upgrade_snapshot(object: &Path) -> Result<()> {
    let old = object.join("memory");
    if !object.join("backing").try_exists()? {
        publish_backing(&old, object)?;
    }
    if old.try_exists()? {
        fs::remove_dir_all(old)?;
    }
    Ok(())
}

// The runtime directory pins the snapshot until stop, even if its catalog
// entry is deleted. Only this directory is exposed inside the VMM jail.
fn link_snapshot(source: &Path, target: &Path, tap: Option<&str>) -> Result<()> {
    fs::create_dir(target)?;
    for entry in fs::read_dir(source.join("backing"))? {
        let entry = entry?;
        ensure!(entry.file_type()?.is_file(), "unexpected snapshot entry");
        let file = target.join(entry.file_name());
        if let Some(tap) = tap
            && entry.file_name() == "config.json"
        {
            let mut config: Value = load(&entry.path())?;
            config["net"][0]["tap"] = json!(tap);
            config["landlock_rules"] = json!([
                {"path":"/memory","access":"rw"},
                {"path":"/snapshot","access":"r"}
            ]);
            save(target, "config.json", &config)?;
            fs::set_permissions(file, fs::Permissions::from_mode(0o444))?;
        } else {
            fs::hard_link(entry.path(), file)?;
        }
    }
    fs::set_permissions(target, fs::Permissions::from_mode(0o555))?;
    sync_dir(target)
}

fn vm(st: &Store, o: &Object, a: &Address, snapshot: Option<&Path>) -> Result<()> {
    let restore = snapshot.is_some();
    let cfg = &st.config;
    let run = st.run(&o.id);
    let dir = st.obj(&o.id);
    let fc = o.backend == Firecracker;
    let vmm = if fc {
        &cfg.firecracker
    } else {
        &cfg.cloud_hypervisor
    };
    let io = run.join("io");
    let mem = dir.join("memory");
    fs::create_dir_all(&mem)?;
    let uid = 200000 + o.slot.unwrap();
    for p in [&io, &mem, &dir.join("disk")] {
        chown(p, Some(uid), None)?;
    }
    let mut args = vec![
        "--collect".into(),
        "--quiet".into(),
        format!("--unit=pasiv-{}", o.id),
    ];
    let mut prop = |s: String| {
        args.push("-p".into());
        args.push(s)
    };
    for s in [
        "DynamicUser=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "ProtectProc=invisible",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "PrivateIPC=yes",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "RestrictNamespaces=yes",
        "SystemCallFilter=~@mount @swap @reboot @raw-io",
        "UMask=0077",
        "DevicePolicy=closed",
        "DeviceAllow=/dev/kvm rw",
        "DeviceAllow=/dev/net/tun rw",
        "PrivateTmp=yes",
        "MountAPIVFS=yes",
        "SupplementaryGroups=kvm",
    ] {
        prop(s.into())
    }
    prop(format!("MemoryMax={}M", u64::from(o.memory_mib) * 3 + 256));
    prop(format!("TasksMax={}", u64::from(o.cpus) + 64));
    prop(format!("User={uid}"));
    prop(format!("Group={uid}"));
    prop(format!("RootDirectory={}", path(&run.join("jail"))));
    fs::create_dir_all(run.join("jail"))?;
    fs::set_permissions(
        run.join("jail"),
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )?;
    prop(format!(
        "BindReadOnlyPaths={}:/vmm {}:/kernel {}:/initrd",
        path(vmm),
        path(&cfg.kernel),
        path(&cfg.initrd)
    ));
    // NixOS provides a build-time list of the VMM's loader and shared libraries.
    let libraries = if fc {
        "PASIV_FIRECRACKER_LIBS"
    } else {
        "PASIV_CLOUD_HYPERVISOR_LIBS"
    };
    if let Some(manifest) = std::env::var_os(libraries) {
        let paths = fs::read_to_string(manifest)?;
        if !paths.trim().is_empty() {
            prop(format!("BindReadOnlyPaths={}", paths.trim()));
        }
    }
    prop(format!(
        "BindPaths={}:/io {}:/disk {}:/memory",
        path(&io),
        path(&dir.join("disk")),
        path(&mem)
    ));
    if let Some(source) = snapshot {
        let target = run.join("snapshot");
        link_snapshot(source, &target, (!fc).then_some(a.host.as_str()))?;
        prop(format!("BindReadOnlyPaths={}:/snapshot", path(&target)));
    }
    if let Some(id) = &o.borrowed {
        let secondary = st.obj(id).join("disk");
        chown(&secondary, Some(uid), None)?;
        prop(format!("BindPaths={}:/extra", path(&secondary)));
    }
    let boot = "console=ttyS0 reboot=k panic=1 quiet root=/dev/vda rw init=/.pasiv/agent net.ifnames=0 pci=off";
    if fc && !restore {
        let mut drives = vec![
            json!({"drive_id":"root","path_on_host":"/disk","is_root_device":true,"is_read_only":false,"io_engine":"Sync","discard":true}),
        ];
        if o.borrowed.is_some() {
            drives.push(json!({"drive_id":"extra","path_on_host":"/extra","is_root_device":false,"is_read_only":false,"io_engine":"Sync","discard":true}));
        }
        save(
            &run,
            "fc.json",
            &json!({
                "boot-source":{"kernel_image_path":"/kernel","initrd_path":"/initrd","boot_args":boot},
                "drives":drives,
                "balloon":{"amount_mib":0,"deflate_on_oom":true,"free_page_reporting":true},
                "machine-config":{"vcpu_count":o.cpus,"mem_size_mib":o.memory_mib},
                "network-interfaces":[{"iface_id":"eth0","host_dev_name":a.host,"guest_mac":"06:00:00:00:00:02"}],
                "vsock":{"guest_cid":3,"uds_path":"/io/vsock"}
            }),
        )?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(run.join("fc.json"), fs::Permissions::from_mode(0o644))?;
        prop(format!(
            "BindReadOnlyPaths={}:/config",
            path(&run.join("fc.json"))
        ));
    }
    args.extend([
        "/vmm".into(),
        if fc { "--api-sock" } else { "--api-socket" }.into(),
        "/io/api".into(),
    ]);
    if fc {
        if !restore {
            args.extend(["--config-file".into(), "/config".into()]);
        }
    } else if restore {
        args.extend([
            "--restore".into(),
            "source_url=file:///snapshot,memory_restore_mode=copyonwrite,resume=true".into(),
            "--landlock".into(),
        ]);
    } else {
        args.extend([
            "--landlock".into(),
            "--landlock-rules".into(),
            "path=/memory,access=rw".into(),
            "--kernel".into(),
            "/kernel".into(),
            "--initramfs".into(),
            "/initrd".into(),
            "--serial".into(),
            "tty".into(),
            "--console".into(),
            "off".into(),
            "--cmdline".into(),
            boot.replace("pci=off", ""),
            "--memory".into(),
            format!("size={}M", o.memory_mib),
            "--cpus".into(),
            format!("boot={}", o.cpus),
            "--balloon".into(),
            "size=0,deflate_on_oom=on,free_page_reporting=on".into(),
            "--vsock".into(),
            "cid=3,socket=/io/vsock".into(),
            "--disk".into(),
            "path=/disk,image_type=raw,sparse=on".into(),
        ]);
        args.extend([
            "--net".into(),
            format!("tap={},mac=06:00:00:00:00:02", a.host),
        ]);
        if o.borrowed.is_some() {
            args.push("path=/extra,image_type=raw,sparse=on".into())
        }
    }
    cmd(
        "systemd-run",
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    if fc && restore {
        wait(|| {
            ensure!(io.join("api").exists(), "no VM API");
            Ok(())
        })?;
        api(
            st,
            o,
            "PUT",
            "/snapshot/load",
            json!({"snapshot_path":"/snapshot/state","mem_backend":{"backend_type":"File","backend_path":"/snapshot/ram"},"network_overrides":[{"iface_id":"eth0","host_dev_name":a.host}],"resume_vm":true}),
        )?;
    }
    Ok(())
}

fn verify_vmm_status(status: &str, uid: u32) -> Result<()> {
    let field = |key: &str| -> Result<&str> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::trim)
            .context("missing VMM process status")
    };
    let ids = field("Uid:")?
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(
        ids.len() == 4 && ids.iter().all(|id| *id == uid),
        "VMM has unexpected UID"
    );
    for capability in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        ensure!(
            u128::from_str_radix(field(capability)?, 16)? == 0,
            "VMM has capabilities"
        );
    }
    ensure!(field("NoNewPrivs:")? == "1", "VMM can gain privileges");
    ensure!(field("Seccomp:")? == "2", "VMM lacks seccomp filtering");
    Ok(())
}
fn verify_vmm(st: &Store, o: &Object) -> Result<()> {
    let unit = format!("pasiv-{}.service", o.id);
    let pid: u32 = cmd("systemctl", &["show", "-p", "MainPID", "--value", &unit])?
        .trim()
        .parse()?;
    ensure!(pid > 0, "VMM has no main process");
    let proc = Path::new("/proc").join(pid.to_string());
    verify_vmm_status(
        &fs::read_to_string(proc.join("status"))?,
        200000 + o.slot.context("missing slot")?,
    )?;
    ensure!(
        fs::read_link(proc.join("ns/mnt"))? != fs::read_link("/proc/self/ns/mnt")?,
        "VMM shares host mount namespace"
    );
    let jail = st.run(&o.id).join("jail");
    ensure!(
        fs::metadata(proc.join("root"))?.dev() == fs::metadata(&jail)?.dev()
            && fs::metadata(proc.join("root"))?.ino() == fs::metadata(&jail)?.ino(),
        "VMM root escaped jail"
    );
    Ok(())
}

pub fn start(st: &Store, o: &Object, snapshot: Option<&Path>) -> Result<()> {
    let restore = snapshot.is_some();
    let slot = o.slot.context("missing slot")?;
    let addr = Address::new(&st.config, slot)?;
    let run = st.run(&o.id);
    fs::create_dir(&run)?;
    save(&run, "record", o)?;
    fs::create_dir(run.join("io"))?;
    addr.setup(o.backend != Gvisor, slot, !o.offline)?;
    if o.backend == Gvisor {
        gvisor(st, o, &addr, restore)?;
    } else {
        for id in std::iter::once(&o.id).chain(o.borrowed.iter()) {
            require_raw(&st.obj(id))?;
        }
        vm(st, o, &addr, snapshot)?;
        if !o.offline {
            wait(|| call(st, o, &Guest::Network(addr.params())))?;
        }
    }
    if !restore {
        let mut w: Workload = load(&st.image(&o.digest).join("workload"))?;
        if !o.command.is_empty() {
            w.args = o.command.clone();
        }
        // A bound Unix socket can be visible before listen(). Retry only
        // connection establishment, never the non-idempotent boot command.
        let mut stream = wait(|| channel(st, o))?;
        send(&mut stream, &Guest::Boot(w, o.mode == Mode::System))?;
        ensure!(receive::<bool>(&mut stream)?, "guest rejected boot");
    }
    wait(|| call(st, o, &Guest::Ping))?;
    if o.backend != Gvisor {
        verify_vmm(st, o)?;
    }
    Ok(())
}
pub fn stop(st: &Store, o: &Object) -> Result<()> {
    let run = st.run(&o.id);
    if !run.exists() {
        return Ok(());
    }
    let _ = call(st, o, &Guest::Sync);
    if o.backend == Gvisor && run.join("sc").exists() {
        let _ = runsc(st, o, &["delete", "--force"]);
    }
    {
        let unit = format!("pasiv-{}.service", o.id);
        if cmd("systemctl", &["is-active", &unit]).is_ok() {
            cmd("systemctl", &["stop", &unit])?;
        }
    }
    if o.backend == Gvisor {
        umount(&run.join("sc/null-netns"))?;
        umount(&run.join("root"))?;
        umount(&run.join("physical"))?;
    }
    if let Some(n) = o.slot {
        Address::new(&st.config, n)?.down()?;
    }
    fs::remove_dir_all(run)?;
    Ok(())
}
fn pause(st: &Store, o: &Object, paused: bool) -> Result<()> {
    let verb = if paused { "pause" } else { "resume" };
    match o.backend {
        Gvisor => {
            runsc(st, o, &[verb])?;
            Ok(())
        }
        Firecracker => api(
            st,
            o,
            "PATCH",
            "/vm",
            json!({"state":if paused{"Paused"}else{"Resumed"}}),
        ),
        CloudHypervisor => api(st, o, "PUT", &format!("/api/v1/vm.{verb}"), json!({})),
    }
}
// A VMM may finish writing after its API caller has died. These files
// belong to the source workspace only until renamed into the new object.
pub fn discard_snapshot_work(st: &Store, o: &Object) -> Result<()> {
    if o.backend != Gvisor && o.snapshot.is_none() {
        let scratch = st.obj(&o.id).join("memory/snapshot");
        if scratch.try_exists()? {
            fs::remove_dir_all(scratch)?;
        }
    }
    Ok(())
}
pub fn snapshot(st: &Store, o: &Object, dest: &Path, live: bool) -> Result<()> {
    let src = st.obj(&o.id);
    let running = o.slot.is_some();
    ensure!(!live || running, "memory snapshot requires running sandbox");
    let io = st.run(&o.id).join("io");
    let hold = io.join("hold");
    if running {
        call(st, o, &Guest::Sync)?;
        // runsc cannot serialize a bound host socket. The guest closes it
        // before checkpoint and rebinds when the source or copy resumes.
        if live && o.backend == Gvisor {
            File::create_new(&hold)?;
            if let Err(e) = call(st, o, &Guest::Quiesce).and_then(|_| {
                wait(|| {
                    ensure!(!io.join("guest").exists(), "channel busy");
                    Ok(())
                })
            }) {
                fs::remove_file(&hold)?;
                return Err(e);
            }
        }
        if let Err(e) = pause(st, o, true) {
            let _ = fs::remove_file(&hold);
            return Err(e);
        }
    }
    let result = (|| -> Result<()> {
        if running && o.backend == Gvisor {
            use std::os::fd::AsRawFd;
            let root = File::open(st.run(&o.id).join("root"))?;
            ensure!(
                unsafe { libc::syncfs(root.as_raw_fd()) } == 0,
                "sync failed"
            );
        }
        clone_file(&src.join("disk"), &dest.join("disk"))?;
        if live {
            match o.backend {
                Gvisor => {
                    let mem = dest.join("memory");
                    fs::create_dir(&mem)?;
                    chown(&mem, Some(GVISOR_UID), Some(GVISOR_UID))?;
                    let image = st.run(&o.id).join("image");
                    runsc_with_image(
                        st,
                        o,
                        &[
                            "checkpoint",
                            "--leave-running",
                            "--image-path",
                            path(&image),
                        ],
                        Some((&mem, false)),
                    )?;
                }
                Firecracker | CloudHypervisor => {
                    let scratch = src.join("memory/snapshot");
                    if scratch.exists() {
                        fs::remove_dir_all(&scratch)?;
                    }
                    fs::create_dir(&scratch)?;
                    chown(&scratch, Some(200000 + o.slot.unwrap()), None)?;
                    if o.backend == Firecracker {
                        api(
                            st,
                            o,
                            "PUT",
                            "/snapshot/create",
                            json!({"snapshot_type":"Full","snapshot_path":"/memory/snapshot/state","mem_file_path":"/memory/snapshot/ram"}),
                        )?;
                    } else {
                        api(
                            st,
                            o,
                            "PUT",
                            "/api/v1/vm.snapshot",
                            json!({"destination_url":"file:///memory/snapshot"}),
                        )?;
                    }
                    publish_backing(&scratch, dest)?;
                    fs::remove_dir_all(scratch)?;
                }
            }
        }
        Ok(())
    })();
    if running {
        let _ = fs::remove_file(&hold);
        let resumed = pause(st, o, false);
        if result.is_err() {
            discard_snapshot_work(st, o)?;
        }
        resumed?;
    }
    result
}
pub fn healthy(st: &Store, o: &Object) -> bool {
    if o.backend != Gvisor && verify_vmm(st, o).is_err() {
        return false;
    }
    let _ = fs::remove_file(st.run(&o.id).join("io/hold"));
    if call(st, o, &Guest::Ping).is_ok() {
        return true;
    }
    let _ = pause(st, o, false);
    // A resumed gVisor agent needs a moment to recreate its Unix socket.
    for _ in 0..10 {
        sleep(Duration::from_millis(25));
        if call(st, o, &Guest::Ping).is_ok() {
            return true;
        }
    }
    false
}

#[test]
fn snapshot_links_pin_ram_but_keep_tap_config_private() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir()?;
    let source = tmp.path().join("source");
    let backing = source.join("backing");
    fs::create_dir_all(&backing)?;
    fs::write(backing.join("memory-ranges"), b"guest")?;
    save(&backing, "config.json", &json!({"net":[{"tap":"pvs0"}]}))?;
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    link_snapshot(&source, &a, Some("pvs1"))?;
    link_snapshot(&source, &b, Some("pvs2"))?;
    fs::remove_dir_all(source)?;
    let ram = a.join("memory-ranges");
    assert_eq!(fs::metadata(&ram)?.nlink(), 2);
    assert_eq!(fs::read(&ram)?, b"guest");
    for (dir, tap) in [(a, "pvs1"), (b, "pvs2")] {
        assert_eq!(
            load::<Value>(&dir.join("config.json"))?["net"][0]["tap"],
            tap
        );
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[test]
fn vmm_status_must_be_unprivileged_and_filtered() -> Result<()> {
    let good = "Uid:\t200000\t200000\t200000\t200000\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n";
    verify_vmm_status(good, 200000)?;
    for bad in [
        good.replace("200000\t200000", "0\t0"),
        good.replace("0000000000000000", "0000000000200000"),
        good.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        good.replace("Seccomp:\t2", "Seccomp:\t0"),
    ] {
        assert!(verify_vmm_status(&bad, 200000).is_err());
    }
    Ok(())
}

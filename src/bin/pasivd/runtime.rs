use super::*;
use Backend::*;
use net::Address;
use std::os::unix::{fs::chown, net::UnixStream};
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
fn runsc(st: &Store, o: &Object, argv: &[&str]) -> Result<String> {
    let mut args = vec![
        "--gofer-network-namespace=new",
        "--network=sandbox",
        "--overlay2=none",
        "--host-uds=create",
        "--directfs=false",
        "--ignore-cgroups",
    ];
    let root = format!("--root={}", path(&st.run(&o.id).join("sc")));
    args.push(&root);
    args.extend(argv);
    args.push(&o.id);
    let mut c = if matches!(argv[0], "run" | "restore") {
        let mut c = std::process::Command::new("systemd-run");
        c.args([
            "--collect",
            "--quiet",
            "--service-type=oneshot",
            "--remain-after-exit",
            "--slice=system.slice",
            &format!("--unit=pasiv-{}", o.id),
            "-p",
            &format!("MemoryMax={}M", o.memory_mib),
            "-p",
            &format!("CPUQuota={}00%", o.cpus),
            "-p",
            "TasksMax=512",
            "-p",
            "TimeoutStartSec=30",
        ]);
        // runsc sets up namespaces and packet sockets before dropping privileges.
        // RestrictSUIDSGID causes ENOSYS opening checkpoints on systemd 257.
        for property in [
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            "PrivateTmp=yes",
            "PrivateIPC=yes",
            "PrivateDevices=yes",
            "ProtectProc=invisible",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectKernelLogs=yes",
            "ProtectControlGroups=yes",
            "ProtectClock=yes",
            "LockPersonality=yes",
            "RestrictRealtime=yes",
            "CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER \
             CAP_FSETID CAP_KILL CAP_SETGID CAP_SETUID CAP_SETPCAP CAP_NET_BIND_SERVICE \
             CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_CHROOT CAP_SYS_PTRACE CAP_SYS_ADMIN \
             CAP_SYS_RESOURCE CAP_MKNOD CAP_SETFCAP",
            // Hide the catalog and other instances. The bundle includes the
            // writable root mount, guest socket directory and runsc state.
            &format!("TemporaryFileSystem={}:ro", path(&st.config.root)),
            &format!("BindPaths={}", path(&st.run(&o.id))),
        ] {
            c.args(["-p", property]);
        }
        if argv[0] == "restore" {
            c.arg("-p").arg(format!(
                "BindReadOnlyPaths={}",
                path(&st.obj(&o.id).join("memory"))
            ));
        }
        c.arg(&st.config.runsc);
        c
    } else {
        std::process::Command::new(&st.config.runsc)
    };
    let status = c
        .env_remove("PASIV_INTROSPECTION_AUTH")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .status()?;
    ensure!(status.success(), "runsc failed");
    Ok(String::new())
}
fn gvisor(st: &Store, o: &Object, a: &Address, restore: bool) -> Result<()> {
    let run = st.run(&o.id);
    let root = run.join("root");
    mount(&st.obj(&o.id), &root)?;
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
                {"type":"network","path":format!("/run/netns/{}",a.host)},
                {"type":"mount"},{"type":"pid"},{"type":"ipc"},{"type":"uts"}
            ],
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
    if restore {
        runsc(
            st,
            o,
            &[
                "restore",
                "--detach",
                "--bundle",
                path(&run),
                "--image-path",
                path(&st.obj(&o.id).join("memory")),
            ],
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
        "-fsS",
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
    cmd("curl", &args)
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
fn vm(st: &Store, o: &Object, a: &Address, restore: bool) -> Result<()> {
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
    if restore {
        for entry in fs::read_dir(&mem)? {
            let e = entry?;
            ensure!(e.file_type()?.is_file(), "unexpected snapshot file");
            chown(e.path(), Some(uid), None)?;
        }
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
        let mut v: Value = load(&mem.join("config.json"))?;
        v["net"][0]["tap"] = json!(a.host);
        save(&mem, "config.json", &v)?;
        chown(mem.join("config.json"), Some(uid), None)?;
        args.extend([
            "--restore".into(),
            "source_url=file:///memory,resume=true".into(),
        ]);
    } else {
        args.extend([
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
            json!({"snapshot_path":"/memory/state","mem_backend":{"backend_type":"File","backend_path":"/memory/ram"},"network_overrides":[{"iface_id":"eth0","host_dev_name":a.host}],"resume_vm":true}),
        )?;
    }
    Ok(())
}

pub fn start(st: &Store, o: &Object, restore: bool) -> Result<()> {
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
            let dir = st.obj(id);
            ensure!(
                dir.join("raw").try_exists()? && !dir.join("trusted").try_exists()?,
                "VM requires raw disk"
            );
            File::options()
                .write(true)
                .create(true)
                .truncate(false)
                .open(dir.join("exposed"))?
                .sync_all()?;
            sync_dir(&dir)?;
        }
        vm(st, o, &addr, restore)?;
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
    wait(|| call(st, o, &Guest::Ping))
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
            let mem = dest.join("memory");
            fs::create_dir(&mem)?;
            match o.backend {
                Gvisor => {
                    runsc(
                        st,
                        o,
                        &["checkpoint", "--leave-running", "--image-path", path(&mem)],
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
                    fs::rename(scratch, mem)?;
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

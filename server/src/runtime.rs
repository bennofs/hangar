//! Operations on a single locked VM. All host paths are derived from broker IDs.
use super::*;
mod tpm;
use std::io::BufRead;
use std::os::{
    fd::AsRawFd,
    unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
};
use std::sync::atomic::{AtomicBool, Ordering};
pub fn clone_file(src: &Path, dst: &Path, mode: u32) -> Result<()> {
    let input = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src)?;
    ensure!(input.metadata()?.is_file(), "expected regular file");
    let output = File::create_new(dst)?;
    rustix::fs::ioctl_ficlone(&output, &input)
        .context("cloning disk or snapshot (store requires reflink support)")?;
    output.set_permissions(fs::Permissions::from_mode(mode))?;
    output.sync_all()?;
    checkpoint!("disk.cloned");
    Ok(())
}
pub(super) fn pid(v: &Vm) -> Result<u32> {
    unit_pid(&v.unit())
}
fn unit_pid(unit: &str) -> Result<u32> {
    run(Command::new("systemctl").args(["show", "--value", "-p", "MainPID", unit]))
        .and_then(|pid| Ok(pid.parse()?))
        .with_context(|| format!("reading MainPID for {unit}"))
}
fn same(a: &Path, b: &Path) -> Result<bool> {
    let x = a.metadata()?;
    let y = b.metadata()?;
    Ok(x.ino() == y.ino() && x.dev() == y.dev())
}
fn binary(v: &Vm) -> Result<PathBuf> {
    env::split_paths(&env::var_os("PATH").context("PATH")?)
        .map(|p| p.join(v.machine.backend.exe()))
        .find(|p| p.is_file())
        .context("missing VMM")
}
fn verify_process(p: &Path, uid: u32, jail: &Path, exe: &Path) -> Result<()> {
    ensure!(
        (61184..=65519).contains(&uid)
            && same(&p.join("root"), jail)?
            && same(&p.join("exe"), exe)?,
        "invalid identity or root"
    );
    for ns in ["mnt", "net", "ipc", "pid"] {
        ensure!(
            !same(&p.join("ns").join(ns), &Path::new("/proc/self/ns").join(ns))?,
            "shared namespace"
        )
    }
    for task in fs::read_dir(p.join("task"))? {
        let status = fs::read_to_string(task?.path().join("status"))?;
        let fields: BTreeMap<_, _> = status
            .lines()
            .filter_map(|l| l.split_once(':'))
            .map(|(k, s)| (k, s.trim()))
            .collect();
        ensure!(
            fields["Uid"]
                .split_whitespace()
                .all(|u| u == uid.to_string())
                && fields["NoNewPrivs"] == "1"
                && fields["Seccomp"] == "2",
            "invalid jail"
        );
        for k in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            ensure!(
                u64::from_str_radix(fields[k], 16)? == 0,
                "capability retained"
            );
        }
    }
    Ok(())
}
pub fn verify(v: &Vm) -> Result<PathBuf> {
    let p = PathBuf::from(format!("/proc/{}", pid(v)?));
    verify_process(&p, v.live.uid, &v.dir().join("jail"), &binary(v)?)?;
    ensure!(
        same(&p.join("ns/net"), &Path::new("/run/netns").join(v.iface()))?,
        "unexpected network namespace"
    );
    let dev = p.join("root/dev");
    for f in ["kvm", "net/tun"] {
        ensure!(
            same(&dev.join(f), &Path::new("/dev").join(f))?,
            "missing device"
        )
    }
    for entry in fs::read_dir(&dev)? {
        let n = entry?.file_name();
        ensure!("kvm null zero full random urandom tty pts ptmx shm mqueue fd stdin stdout stderr log core hugepages char net".split_whitespace().any(|s|s==n),"unexpected device");
    }
    ensure!(
        fs::read_dir(dev.join("net"))?.count() == 1,
        "unexpected network device"
    );
    Ok(p)
}
fn socket(v: &Vm, name: &str) -> Result<UnixStream> {
    // Pin the socket inode, including across replacement by the sandbox.
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(v.dir().join("jail/io").join(name))?;
    ensure!(f.metadata()?.file_type().is_socket(), "invalid socket");
    let s = UnixStream::connect(format!("/proc/self/fd/{}", f.as_raw_fd()))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    Ok(s)
}
pub fn api(v: &Vm, method: &str, path: &str, data: Value) -> Result<Value> {
    vmm_request(v, method, path, data)
        .inspect_err(|e| {
            eprintln!(
                "pasivd: VM={} {} {method} {path}: {}",
                v.id,
                v.machine.backend.exe(),
                diagnostic(e)
            )
        })
        .with_context(|| format!("{} {method} {path}", v.machine.backend.exe()))
}

fn vmm_request(v: &Vm, method: &str, path: &str, data: Value) -> Result<Value> {
    let mut s = socket(v, "api").context("connecting to VMM API")?;
    let body = if data.is_null() {
        String::new()
    } else {
        data.to_string()
    };
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    // Interrupt a mutation while its acknowledgement is outstanding.
    #[cfg(feature = "fault-injection")]
    if method != "GET" {
        checkpoint!("vmm.sent");
    }
    let mut r = BufReader::new(s);
    let mut line = String::new();
    ensure!(
        r.read_line(&mut line).context("reading VMM status")? > 0,
        "VMM closed the API socket before responding"
    );
    let code: hyper::StatusCode = line
        .split_whitespace()
        .nth(1)
        .context("missing VMM status")?
        .parse()
        .context("invalid VMM status")?;
    let mut len = 0;
    loop {
        line.clear();
        ensure!(r.read_line(&mut line)? > 0, "incomplete API reply");
        if line == "\r\n" {
            break;
        }
        if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
            len = n.trim().parse()?
        }
    }
    ensure!(len < 4 << 20, "oversized reply");
    let mut b = vec![0; len];
    r.read_exact(&mut b)?;
    if !code.is_success() {
        let detail = String::from_utf8_lossy(&b);
        return Err(
            anyhow::Error::msg(code).context(format!("VMM rejected request ({})", detail.trim()))
        );
    }
    Ok(if len == 0 {
        Value::Null
    } else {
        serde_json::from_slice(&b)?
    })
}
pub fn stream(v: &Vm, msg: &Guest) -> Result<UnixStream> {
    let mut s = socket(v, "vsock").context("connecting to guest vsock")?;
    s.write_all(b"CONNECT 1024\n")?;
    let mut line = String::new();
    BufReader::new((&s).take(128))
        .read_line(&mut line)
        .with_context(|| format!("VM {} waiting for vsock CONNECT 1024", v.id))?;
    ensure!(line.starts_with("OK "), "vsock not ready");
    send(&s, msg)?;
    #[cfg(feature = "fault-injection")]
    if matches!(
        msg,
        Guest::Launch(_) | Guest::Foreground(_) | Guest::Systemd
    ) {
        checkpoint!("guest.sent");
    }
    Ok(s)
}
pub fn guest(v: &Vm, msg: Guest) -> Result<String> {
    let stream = stream(v, &msg)?;
    if matches!(msg, Guest::TrimDisk) {
        // Large disks may take longer than a normal agent request to discard.
        stream.set_read_timeout(Some(Duration::from_secs(300)))?;
    }
    let mut r = BufReader::new(stream);
    let mut out = vec![];
    loop {
        match recv(&mut r).with_context(|| format!("VM {} reading guest reply", v.id))? {
            Frame::Data(b) => out.extend(b),
            Frame::Exit(0) => return Ok(String::from_utf8(out)?),
            Frame::Error(b) => bail!("guest: {}", String::from_utf8_lossy(&b)),
            Frame::Exit(code) => bail!("guest request exited with status {code}"),
            _ => bail!("unexpected guest reply"),
        }
    }
}
pub struct Watch {
    pub pidfd: File,
    powering_off: AtomicBool,
    reboot: Option<std::os::unix::net::UnixListener>,
}
impl Watch {
    pub fn powering_off(&self) -> bool {
        self.powering_off.load(Ordering::Relaxed)
    }
    pub fn wait_exit(&self, timeout: Duration) -> Result<bool> {
        let mut fd = [tunnel::readable(&self.pidfd)];
        let n = tunnel::poll(&mut fd, Some(timeout))?;
        ensure!(
            !fd[0].revents().contains(rustix::event::PollFlags::NVAL),
            "invalid VMM watch"
        );
        Ok(n > 0)
    }
    pub fn reboot_requested(&self) -> bool {
        self.reboot.as_ref().is_some_and(|s| s.accept().is_ok())
    }
}
fn watch(v: &mut Vm, pid: u32) -> Result<()> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    let pid = Pid::from_raw(pid.try_into()?).context("invalid VMM PID")?;
    let pidfd = File::from(pidfd_open(pid, PidfdFlags::empty())?);
    let reboot = if v.machine.boot.mode.firmware() {
        None
    } else {
        // Stage outside the VMM-writable directory, then publish the host
        // endpoint for vsock port 1025. Rebind it on broker recovery too.
        let path = v.dir().join("reboot");
        let _ = fs::remove_file(&path);
        let dir = File::open(v.dir())?;
        let listener = std::os::unix::net::UnixListener::bind(format!(
            "/proc/self/fd/{}/reboot",
            dir.as_raw_fd()
        ))?;
        listener.set_nonblocking(true)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
        fs::rename(path, v.dir().join("jail/io/vsock_1025"))?;
        Some(listener)
    };
    v.live.watch = Some(
        Watch {
            pidfd,
            reboot,
            powering_off: AtomicBool::new(false),
        }
        .into(),
    );
    Ok(())
}
pub fn recover(v: &mut Vm) -> Result<()> {
    watch(v, pid(v)?)?;
    verify(v)?;
    if v.machine.boot.mode == BootMode::Windows {
        tpm::verify(v)?;
    }
    ensure_running(v)
}
fn ensure_running(v: &Vm) -> Result<()> {
    // A broker crash during snapshot creation can leave the VMM paused.
    let path = match v.machine.backend {
        Backend::Firecracker => "/",
        Backend::CloudHypervisor => "/api/v1/vm.info",
    };
    let info = api(v, "GET", path, Value::Null)?;
    match info["state"].as_str() {
        Some("Running") => Ok(()),
        Some("Paused") => pause(v, false),
        _ => bail!("unexpected VMM state"),
    }
}
// Keep the agent stream open until exit. A guest may power off before
// replying, so only the VMM pidfd establishes that shutdown completed.
pub fn request_poweroff(v: &Vm, watch: &Watch) -> Result<Option<UnixStream>> {
    verify(v)?;
    if v.machine.boot.mode.firmware() {
        api(v, "PUT", "/api/v1/vm.power-button", Value::Null)?;
        Ok(None)
    } else {
        let stream = stream(v, &Guest::Poweroff)?;
        // Foreground relay cleanup also holds the VM lease. Once the guest
        // owns shutdown, the foreground process exiting must not cut it short.
        watch.powering_off.store(true, Ordering::Relaxed);
        Ok(Some(stream))
    }
}

// A transient unit can reserve its name without a PID, even after stop.
// Check all helpers regardless of saved boot mode or namespace existence:
// a failed launch may have used settings that were never committed.
fn release_units(v: &Vm) -> Result<()> {
    release_transient_units(&[
        v.unit(),
        format!("pasiv-relai-{}.service", v.iface()),
        format!("pasiv-dhcp-{}.service", v.id),
        tpm::unit(v),
    ])
}

pub(super) fn release_transient_units(units: &[String]) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let timed_out = Instant::now() >= deadline;
        let states = run(Command::new("systemctl")
            .args(["show", "-p", "Id,LoadState,ActiveState,Transient"])
            .args(units))
        .context("checking VM systemd units")?;
        let mut pending = false;
        for block in states.split("\n\n") {
            let fields: BTreeMap<_, _> = block
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            if fields.get("LoadState") == Some(&"not-found") {
                continue;
            }
            let unit = *fields.get("Id").context("missing systemd unit ID")?;
            ensure!(
                units.iter().any(|name| name == unit) && fields.get("Transient") == Some(&"yes"),
                "refusing to stop unexpected or non-transient unit {unit}"
            );
            let state = *fields
                .get("ActiveState")
                .context("missing systemd unit state")?;
            ensure!(
                !timed_out,
                "systemd still holds {unit} ({state}). See journalctl -b -u {unit}"
            );
            pending = true;
            if state == "inactive" {
                // A dependent unit can hold this name until it stops.
                continue;
            }
            let action = if state == "failed" {
                "reset-failed"
            } else {
                "stop"
            };
            if state == "failed" {
                eprintln!("pasivd: clearing failed transient unit {unit}");
            }
            checkpoint!("unit.stop");
            let output = Command::new("systemctl")
                .args([action, unit])
                .output()
                .context("releasing VM systemd unit")?;
            checkpoint!("unit.stopped");
            // BindsTo and --collect can remove a worker between show and stop.
            if !output.status.success()
                && run(Command::new("systemctl").args([
                    "show",
                    "--value",
                    "-p",
                    "LoadState",
                    unit,
                ]))? != "not-found"
            {
                check_output("systemctl", &output).with_context(|| format!("{action} {unit}"))?;
            }
        }
        if !pending {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
}

pub fn stop(v: &Vm) -> Result<()> {
    release_units(v)?;
    checkpoint!("runtime.units.released");
    network::remove(v)
}
// The caller holds the VM lease. Keep the catalog stopped throughout, so
// recovery also tears down an interrupted maintenance boot. Never launch the
// saved workload, firmware, TPM or any attached disk.
pub fn trim_stopped(v: &Vm) -> Result<()> {
    let mut maintenance = Vm {
        id: v.id.clone(),
        slot: v.slot,
        machine: Machine {
            backend: v.machine.backend,
            boot: Boot {
                mode: BootMode::Initrd,
                ..Boot::default()
            },
            cpus: 1,
            memory: 512,
            target: 512,
            max: 512,
            ..Machine::default()
        },
        ..Vm::default()
    };
    // The caller handles teardown even if the maintenance boot fails.
    boot(&mut maintenance, &Start::Cold { detach: true }, |v| {
        network::tap(v, false).map(drop)
    })?;
    guest(&maintenance, Guest::TrimDisk)?;
    Ok(())
}
pub fn boot(v: &mut Vm, start: &Start, attach: impl FnOnce(&Vm) -> Result<()>) -> Result<()> {
    ensure!(pid(v)? == 0, "already running");
    // An interrupted boot may have created the namespace, veth or firewall
    // before ever starting a VMM.
    stop(v).context("clearing previous VM runtime before boot")?;
    let jail = v.dir().join("jail");
    if jail.exists() {
        fs::remove_dir_all(&jail)?
    }
    fs::create_dir_all(jail.join("io"))?;
    fs::create_dir(jail.join("save"))?;
    fs::set_permissions(jail.join("io"), fs::Permissions::from_mode(0o777))?;
    let mut cmd = Command::new("systemd-run");
    cmd.args(["--collect", "--service-type=exec", "--unit", &v.unit()]);
    let mut property = |s: &str| {
        cmd.arg(format!("--property={s}"));
    };
    for s in [
        // The guest controls the serial console.
        "StandardOutput=null",
        "StandardError=journal",
        "MountAPIVFS=yes",
        "PrivateDevices=yes",
        "PrivateIPC=yes",
        "ProtectProc=invisible",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "RestrictNamespaces=yes",
        "RestrictSUIDSGID=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=~@mount @reboot @swap @module @raw-io @debug",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "DeviceAllow=/dev/kvm rw",
        "BindPaths=/dev/kvm",
        "SupplementaryGroups=kvm",
        "DynamicUser=yes",
        "PrivatePIDs=yes",
        "ReadWritePaths=+/io +/save",
        "UMask=0077",
        "LimitNOFILE=4096",
        "TimeoutStopSec=2s",
        // Forced poweroff must work even when namespace PID 1 ignores SIGTERM.
        "KillMode=control-group",
        "KillSignal=SIGKILL",
        "SuccessExitStatus=SIGKILL",
        "DeviceAllow=/dev/net/tun rw",
        "BindPaths=/dev/net/tun",
    ] {
        property(s)
    }
    if v.machine.boot.mode == BootMode::Windows {
        tpm::start(v)?;
        property(&format!("BindsTo={}", tpm::unit(v)));
        property(&format!("After={}", tpm::unit(v)));
        property(&format!(
            "BindReadOnlyPaths={}/tpm-jail/io:/tpm",
            v.dir().display()
        ));
    }
    property(&format!("RootDirectory={}", jail.display()));
    property(&format!("NetworkNamespacePath=/run/netns/{}", v.iface()));
    for p in fs::read_to_string(env::var("PASIV_CLOSURE")?)?.lines() {
        property(&format!("BindReadOnlyPaths={p}"))
    }
    if v.machine.boot.mode.firmware() {
        property(&format!(
            "BindReadOnlyPaths={}:/firmware",
            env::var("PASIV_FIRMWARE")?
        ));
    } else {
        for f in ["kernel", "initrd"] {
            let src = if v.machine.boot.mode == BootMode::Initrd && f == "initrd" {
                "tools-initrd"
            } else {
                f
            };
            property(&format!(
                "BindReadOnlyPaths={}/{src}:/{f}",
                env::var("PASIV_GUEST")?
            ))
        }
    }
    let disks: Vec<_> = std::iter::once(&v.id)
        .chain(v.attached.iter())
        .map(|id| root().join(id).join("disk"))
        .collect();
    for (i, d) in disks.iter().enumerate() {
        property(&format!("BindPaths={}:/disk{i}", d.display()))
    }
    if let Start::Restore(p) = start {
        property(&format!("BindReadOnlyPaths={}:/state", p.display()))
    }
    let fc = v.machine.backend == Backend::Firecracker;
    cmd.arg(binary(v)?)
        .arg(if fc { "--api-sock" } else { "--api-socket" })
        .arg("/io/api");
    if !fc {
        cmd.args(["--seccomp", "true"]);
        // Managed guests need identity, network and workload setup after reset.
        // Firmware guests can reboot directly in Cloud Hypervisor.
        if !v.machine.boot.mode.firmware() {
            cmd.args(["--guest-reset-action", "exit-vmm"]);
        }
    }
    network::prepare(v).context("preparing VM network namespace")?;
    start_unit(&mut cmd, &v.unit(), "starting VMM")?;
    for _ in 0..150 {
        if jail.join("io/api").exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10))
    }
    let main_pid = pid(v)?;
    ensure!(
        main_pid != 0 && jail.join("io/api").exists(),
        "VMM {} (PID {main_pid}) did not provide its API socket within 1.5s. See journalctl -b -u {}",
        v.machine.backend.exe(),
        v.unit()
    );
    checkpoint!("vm.vmm.ready");
    v.live.uid = fs::metadata(format!("/proc/{main_pid}"))?.uid();
    watch(v, main_pid)?;
    verify(v)?;
    for d in disks.iter().chain([&jail.join("save")]) {
        std::os::unix::fs::chown(d, Some(v.live.uid), Some(v.live.uid))?;
    }
    if v.machine.boot.mode == BootMode::Windows {
        tpm::verify(v)?;
    }
    attach(v)?;
    checkpoint!("vm.network.ready");
    if matches!(start, Start::Restore(_)) {
        let mounts = fs::read_to_string(format!("/proc/{}/mountinfo", pid(v)?))?;
        ensure!(
            mounts.lines().any(|line| {
                let mut fields = line.split_whitespace();
                fields.nth(4) == Some("/state")
                    && fields
                        .next()
                        .is_some_and(|flags| flags.split(',').any(|f| f == "ro"))
            }),
            "snapshot backing is writable"
        );
        if fc {
            api(
                v,
                "PUT",
                "/snapshot/load",
                json!({"snapshot_path":"/state/vm","mem_backend":{"backend_type":"File","backend_path":"/state/ram"},"resume_vm":true}),
            )?;
        } else {
            api(
                v,
                "PUT",
                "/api/v1/vm.restore",
                json!({"source_url":"file:///state","memory_restore_mode":"CopyOnWrite","resume":true}),
            )?;
        }
    } else {
        configure(v, disks.len())?;
    }
    if !v.machine.boot.mode.firmware() {
        // A single vsock attempt can consume the whole 10s socket timeout
        // while a busy host is still booting the guest. Allow another try.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match guest(
                v,
                Guest::Identity(format!("p-{}", &v.id[..12]), network::addresses(v)),
            ) {
                Ok(_) => break,
                Err(e) => {
                    let watch = v.live.watch.as_ref().context("missing VMM watch")?;
                    let reason = if watch.wait_exit(Duration::from_millis(25))? {
                        "VMM exited before the guest agent was ready"
                    } else if Instant::now() >= deadline {
                        "guest agent did not complete identity setup within 30s"
                    } else {
                        continue;
                    };
                    return Err(e).context(reason).with_context(|| {
                        format!(
                            "guest boot with {} MiB RAM (see journalctl -b -u {})",
                            v.machine.memory,
                            v.unit()
                        )
                    });
                }
            }
        }
    }
    verify(v)?;
    // Firecracker accepts resize requests only after the driver activates.
    // Memory snapshots already contain both the request and device state.
    if matches!(start, Start::Cold { .. }) && v.machine.target != v.machine.memory {
        resize(v, v.machine.target, false)?;
    }
    v.live.running = true;
    Ok(())
}
fn configure(v: &Vm, count: usize) -> Result<()> {
    let machine = &v.machine;
    let cmdline = format!(
        "console=ttyS0 reboot=k panic=1 quiet random.trust_cpu=on memhp_default_state=online_movable{}",
        if machine.boot.mode == BootMode::Initrd {
            " pasiv.initrd=1"
        } else if machine.boot.mode == BootMode::Systemd {
            // Clients use vsock. A generated serial getty can block boot on
            // dev-ttyS0.device when a container image has no udev daemon.
            " pasiv.systemd=1 systemd.getty_auto=no"
        } else {
            ""
        }
    );
    let put = |p: &str, d| api(v, "PUT", p, d);
    if machine.backend == Backend::Firecracker {
        put(
            "/machine-config",
            json!({"vcpu_count":machine.cpus,"mem_size_mib":machine.memory}),
        )?;
        put(
            "/boot-source",
            json!({"kernel_image_path":"/kernel","initrd_path":"/initrd","boot_args":format!("{cmdline} pci=off")}),
        )?;
        for i in 0..count {
            put(
                &format!("/drives/d{i}"),
                json!({
                    "drive_id": format!("d{i}"),
                    "path_on_host": format!("/disk{i}"),
                    "is_root_device": false,
                    "is_read_only": false,
                    "io_engine": "Sync",
                    "discard": true,
                }),
            )?;
        }
        put(
            "/network-interfaces/eth0",
            json!({"iface_id":"eth0","host_dev_name":"tap0","guest_mac":"02:02:02:02:02:02"}),
        )?;
        put("/vsock", json!({"guest_cid":3,"uds_path":"/io/vsock"}))?;
        if let Some(target) = machine.balloon {
            put(
                "/balloon",
                json!({"amount_mib":target,"deflate_on_oom":true,"stats_polling_interval_s":1}),
            )?;
        }
        if machine.max > machine.memory {
            put(
                "/hotplug/memory",
                json!({"total_size_mib": machine.max - machine.memory}),
            )?;
        }
        put("/actions", json!({"action_type":"InstanceStart"}))?;
    } else {
        let mut config = json!({
            "cpus":{"boot_vcpus":machine.cpus,"max_vcpus":machine.cpus},
            "memory":{"size":machine.memory<<20},
            "disks":(0..count).map(|i|json!({"path":format!("/disk{i}"),"image_type":"Raw"})).collect::<Vec<_>>(),
            "serial":{"mode":"Tty"}, "console":{"mode":"Off"},
            "net":[{"tap":"tap0","mac":"02:02:02:02:02:02"}]
        });
        if machine.boot.mode.firmware() {
            config["payload"] = json!({"firmware":"/firmware"});
            if machine.boot.mode == BootMode::Windows {
                config["cpus"]["kvm_hyperv"] = json!(true);
                config["tpm"] = json!({"socket":"/tpm/control"});
            }
        } else {
            config["payload"] = json!({"kernel":"/kernel","initramfs":"/initrd","cmdline":cmdline});
            config["vsock"] = json!({"cid":3,"socket":"/io/vsock"});
        }
        if let Some(t) = machine.balloon {
            config["balloon"] = json!({"size":t<<20,"deflate_on_oom":true})
        }
        if machine.max > machine.memory {
            config["memory"]["hotplug_method"] = json!("VirtioMem");
            config["memory"]["hotplug_size"] = json!((machine.max - machine.memory) << 20);
        }
        put("/api/v1/vm.create", config)?;
        put("/api/v1/vm.boot", Value::Null)?;
    }
    Ok(())
}
pub fn resize(v: &Vm, mib: u64, balloon: bool) -> Result<()> {
    let machine = &v.machine;
    if balloon {
        ensure!(
            machine.balloon.is_some() && mib < machine.target,
            "balloon disabled or out of bounds"
        );
        if machine.backend == Backend::Firecracker {
            api(v, "PATCH", "/balloon", json!({"amount_mib":mib}))?;
        } else {
            api(
                v,
                "PUT",
                "/api/v1/vm.resize",
                json!({"desired_balloon":mib<<20}),
            )?;
        }
    } else {
        ensure!(
            machine.max > machine.memory,
            "enable virtio-mem at launch with --max-memory"
        );
        ensure!(
            (machine.memory..=machine.max).contains(&mib),
            "target must be between {} and {} MiB",
            machine.memory,
            machine.max
        );
        ensure!(
            (mib - machine.memory).is_multiple_of(2),
            "resize in 2 MiB increments from boot RAM"
        );
        ensure!(
            machine.balloon.is_none_or(|b| b < mib),
            "target must exceed balloon inflation"
        );
        if machine.backend == Backend::Firecracker {
            api(
                v,
                "PATCH",
                "/hotplug/memory",
                json!({"requested_size_mib":mib-machine.memory}),
            )?;
        } else {
            api(
                v,
                "PUT",
                "/api/v1/vm.resize",
                json!({"desired_ram":mib<<20}),
            )?;
        }
    }
    Ok(())
}
fn pause(v: &Vm, yes: bool) -> Result<()> {
    if v.machine.backend == Backend::Firecracker {
        api(
            v,
            "PATCH",
            "/vm",
            json!({"state":if yes{"Paused"}else{"Resumed"}}),
        )?;
    } else {
        api(
            v,
            "PUT",
            if yes {
                "/api/v1/vm.pause"
            } else {
                "/api/v1/vm.resume"
            },
            Value::Null,
        )?;
    }
    Ok(())
}
pub fn snapshot(v: &Vm, dest: &Path, memory: bool) -> Result<()> {
    ensure!(
        v.attached.is_none(),
        "detach secondary disk before snapshot"
    );
    verify(v)?;
    // Agentless UEFI guests get a crash-consistent disk. Cloud Hypervisor
    // drains active block requests on pause, but cannot flush guest caches.
    if !v.machine.boot.mode.firmware() {
        guest(v, Guest::Sync)?;
    }
    let save = v.dir().join("jail/save");
    for p in fs::read_dir(&save)? {
        fs::remove_file(p?.path())?;
    }
    pause(v, true)?;
    let result = (|| -> Result<()> {
        checkpoint!("snapshot.paused");
        clone_file(&v.dir().join("disk"), &dest.join("disk"), 0o600)?;
        checkpoint!("snapshot.disk");
        if memory {
            if v.machine.backend == Backend::Firecracker {
                api(
                    v,
                    "PUT",
                    "/snapshot/create",
                    json!({"snapshot_type":"Full","snapshot_path":"/save/vm","mem_file_path":"/save/ram"}),
                )?;
            } else {
                api(
                    v,
                    "PUT",
                    "/api/v1/vm.snapshot",
                    json!({"destination_url":"file:///save"}),
                )?;
            }
            checkpoint!("snapshot.memory");
            let state = dest.join("state");
            fs::create_dir(&state)?;
            for p in fs::read_dir(&save)? {
                let p = p?;
                clone_file(&p.path(), &state.join(p.file_name()), 0o444)?;
                fs::remove_file(p.path())?;
            }
            fs::set_permissions(state, fs::Permissions::from_mode(0o555))?;
        }
        Ok(())
    })();
    let resume = || {
        checkpoint!("snapshot.resume");
        pause(v, false)
    };
    if let Err(e) = resume() {
        // A lost response can mean the VMM already resumed.
        ensure_running(v)
            .with_context(|| format!("snapshot resume recovery failed after {e:#}"))?;
        return Err(e);
    }
    result
}

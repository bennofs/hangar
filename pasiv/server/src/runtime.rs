//! Operations on a single locked VM. All host paths are derived from broker IDs.
use super::*;

use std::io::BufRead;
use std::os::{
    fd::AsRawFd,
    unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
};
pub(super) fn pid(v: &Vm) -> Result<u32> {
    unit_pid(&v.unit())
}
pub(super) fn unit_pid(unit: &str) -> Result<u32> {
    run(Command::new("systemctl").args(["show", "--value", "-p", "MainPID", unit]))
        .and_then(|pid| Ok(pid.parse()?))
        .with_context(|| format!("reading MainPID for {unit}"))
}
fn ram_file(backend: Backend) -> &'static str {
    match backend {
        Backend::Firecracker => "ram",
        Backend::CloudHypervisor => "memory-ranges",
    }
}

pub fn verify_ram(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == 0 && meta.mode() & 0o222 == 0,
        "invalid snapshot backing"
    );
    Ok(())
}
pub fn same(a: &Path, b: &Path) -> Result<bool> {
    let x = a.metadata()?;
    let y = b.metadata()?;
    Ok(x.ino() == y.ino() && x.dev() == y.dev())
}
fn binary(v: &Vm) -> Result<PathBuf> {
    env::split_paths(&env::var_os("PATH").context("PATH")?)
        .map(|p| p.join(v.machine.boot.backend.exe()))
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
    verify_process(&p, v.live.observed.uid, &v.dir().join("jail"), &binary(v)?)?;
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
    Ok(s)
}
pub fn api(v: &Vm, method: &str, path: &str, data: Value) -> Result<Value> {
    vmm_request(v, method, path, data)
        .inspect_err(|e| {
            eprintln!(
                "pasivd: VM={} {} {method} {path}: {}",
                v.id,
                v.machine.boot.backend.exe(),
                diagnostic(e)
            )
        })
        .with_context(|| format!("{} {method} {path}", v.machine.boot.backend.exe()))
}

pub(super) fn vmm_request(v: &Vm, method: &str, path: &str, data: Value) -> Result<Value> {
    // bind(2) publishes the path before listen(2). Only retry a refused
    // connection during launch, never a request that may have been sent.
    let mut s = loop {
        match socket(v, "api") {
            Ok(s) => break s,
            Err(e)
                if v.booting()
                    && e.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
                    && !v
                        .runtime
                        .watch
                        .as_ref()
                        .context("missing VMM watch")?
                        .wait_exit(Duration::from_millis(10))? => {}
            Err(e) => return Err(e).context("connecting to VMM API"),
        }
    };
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
        fault_point!("vmm.sent");
    }
    let mut r = BufReader::new(s);
    let mut line = String::new();
    let status_len = read_header_line(&mut r, &mut line, 16 << 10).context("reading VMM status")?;
    ensure!(
        status_len > 0,
        "VMM closed the API socket before responding"
    );
    let code: u16 = line
        .split_whitespace()
        .nth(1)
        .context("missing VMM status")?
        .parse()
        .context("invalid VMM status")?;
    let mut len = 0;
    let mut headers = 0;
    let mut header_bytes = status_len;
    loop {
        let remaining = (16usize << 10).saturating_sub(header_bytes);
        ensure!(remaining > 0, "oversized API headers");
        let n = read_header_line(&mut r, &mut line, remaining)?;
        ensure!(n > 0, "incomplete API reply");
        if line == "\r\n" {
            break;
        }
        headers += 1;
        header_bytes += n;
        ensure!(headers <= 64, "too many API headers");
        let lower = line.to_lowercase();
        if let Some(te) = lower.strip_prefix("transfer-encoding:") {
            ensure!(!te.contains("chunked"), "unsupported chunked API reply");
        }
        if let Some(n) = lower.strip_prefix("content-length:") {
            len = n.trim().parse()?;
        }
    }
    ensure!(len < 4 << 20, "oversized reply");
    let mut b = vec![0; len];
    r.read_exact(&mut b)?;
    if !(200..300).contains(&code) {
        let detail = String::from_utf8_lossy(&b);
        return Err(anyhow::Error::msg(format!("HTTP {code}"))
            .context(format!("VMM rejected request ({})", detail.trim())));
    }
    Ok(if len == 0 {
        Value::Null
    } else {
        serde_json::from_slice(&b)?
    })
}
fn read_header_line(r: &mut impl BufRead, line: &mut String, limit: usize) -> Result<usize> {
    line.clear();
    let n = r.take(limit as u64 + 1).read_line(line)?;
    ensure!(n <= limit, "oversized API headers");
    Ok(n)
}
pub fn connect_guest(v: &Vm, port: u32) -> Result<BufReader<UnixStream>> {
    let mut s = socket(v, "vsock").context("connecting to guest vsock")?;
    // Firecracker reads the handshake in one receive. Formatting directly
    // into the socket can send the prefix before the port and newline.
    s.write_all(format!("CONNECT {port}\n").as_bytes())?;
    let mut line = String::new();
    let mut s = BufReader::new(s);
    (&mut s)
        .take(128)
        .read_line(&mut line)
        .with_context(|| format!("VM {} waiting for vsock CONNECT {port}", v.id))?;
    ensure!(
        line.starts_with("OK ") && line.ends_with('\n'),
        "vsock not ready"
    );
    Ok(s)
}
pub fn stream(v: &Vm, msg: &Guest) -> Result<UnixStream> {
    let s = connect_guest(v, 1024)?.into_inner();
    send(&s, msg)?;
    Ok(s)
}
pub fn guest(v: &Vm, msg: Guest) -> Result<String> {
    let stream = stream(v, &msg)?;
    guest_reply(v, stream)
}
fn guest_reply(v: &Vm, stream: UnixStream) -> Result<String> {
    let mut r = BufReader::new(stream);
    let mut out = vec![];
    loop {
        match recv(&mut r).with_context(|| format!("VM {} reading guest reply", v.id))? {
            Frame::Data(b) => {
                ensure!(out.len() + b.len() <= 4 << 20, "guest response too large");
                out.extend(b)
            }
            Frame::Exit(0) => return Ok(String::from_utf8(out)?),
            Frame::Error(b) => bail!("guest: {}", String::from_utf8_lossy(&b)),
            Frame::Exit(code) => bail!("guest request exited with status {code}"),
            _ => bail!("unexpected guest reply"),
        }
    }
}
// Retry only the transport handshake. Once the guest has accepted a
// request, propagate its response (including explicit setup failures).
fn wait_guest(v: &Vm, port: u32) -> Result<BufReader<UnixStream>> {
    let watch = v.runtime.watch.as_ref().context("missing VMM watch")?;
    loop {
        match connect_guest(v, port) {
            Ok(s) => return Ok(s),
            Err(e) if watch.wait_exit(Duration::from_millis(25))? => {
                return Err(e).context("VMM exited before the guest agent was ready");
            }
            Err(_) => (),
        }
    }
}

pub(super) fn process_fd(pid: u32) -> Result<File> {
    use rustix::process::{Pid, PidfdFlags, pidfd_open};
    let pid = Pid::from_raw(pid.try_into()?).context("missing service PID")?;
    Ok(File::from(pidfd_open(pid, PidfdFlags::empty())?))
}

pub(super) fn exited(pidfd: &File, interval: Duration) -> Result<bool> {
    let mut fd = [readable(pidfd)];
    let n = poll(&mut fd, Some(interval))?;
    ensure!(
        !fd[0].revents().contains(rustix::event::PollFlags::NVAL),
        "invalid process watch"
    );
    Ok(n > 0)
}

pub struct Watch {
    pub pidfd: File,
    pub exit: Option<UnixListener>,
    reboot: Option<std::os::unix::net::UnixListener>,
    pub oom: Option<std::os::unix::net::UnixListener>,
}
// Keep partial reports local to this boot. A guest that stalls mid-message
// must never hold up lifecycle commands or prevent a later reconnect.
#[derive(Clone)]
pub struct ExitReport {
    pub peer: Arc<UnixStream>,
    bytes: [u8; 4],
    used: usize,
    since: Instant,
}
impl ExitReport {
    pub fn expired(&self) -> bool {
        self.since.elapsed() >= Duration::from_secs(2)
    }
}
impl Watch {
    pub fn exit_report(&self, pending: &mut Option<ExitReport>) -> Option<(i32, Arc<UnixStream>)> {
        let mut report = match pending.take() {
            Some(report) => report,
            None => {
                let (peer, _) = self.exit.as_ref()?.accept().ok()?;
                peer.set_nonblocking(true).ok()?;
                ExitReport {
                    peer: Arc::new(peer),
                    bytes: [0; 4],
                    used: 0,
                    since: Instant::now(),
                }
            }
        };
        match (&*report.peer).read(&mut report.bytes[report.used..]) {
            Ok(0) => return None,
            Ok(n) => report.used += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
            Err(_) => return None,
        }
        if report.used == report.bytes.len() {
            return Some((i32::from_be_bytes(report.bytes), report.peer));
        }
        if !report.expired() {
            *pending = Some(report);
        }
        None
    }

    pub fn wait_exit(&self, timeout: Duration) -> Result<bool> {
        exited(&self.pidfd, timeout)
    }
    pub fn oom_reported(&self) -> bool {
        let Some(s) = &self.oom else { return false };
        // One allocation can trigger many deflations. Coalesce queued reports
        // without letting a continuously writing guest starve the supervisor.
        for i in 0..256 {
            if s.accept().is_err() {
                return i != 0;
            }
        }
        true
    }
    pub fn reboot_requested(&self) -> bool {
        self.reboot.as_ref().is_some_and(|s| s.accept().is_ok())
    }
}
#[test]
fn exit_report_handles_disconnect_and_fragmentation() -> Result<()> {
    use std::os::{linux::net::SocketAddrExt, unix::net::SocketAddr};
    let address = SocketAddr::from_abstract_name(random(12)?.as_bytes())?;
    let listener = UnixListener::bind_addr(&address)?;
    listener.set_nonblocking(true)?;
    let watch = Watch {
        pidfd: File::open("/dev/null")?,
        exit: Some(listener),
        reboot: None,
        oom: None,
    };
    let mut pending = None;
    let mut guest = UnixStream::connect_addr(&address)?;
    guest.write_all(&[0])?;
    assert!(watch.exit_report(&mut pending).is_none());
    drop(guest);
    assert!(watch.exit_report(&mut pending).is_none());
    assert!(pending.is_none());
    let mut guest = UnixStream::connect_addr(&address)?;
    let bytes = (-17i32).to_be_bytes();
    guest.write_all(&bytes[..2])?;
    assert!(watch.exit_report(&mut pending).is_none());
    assert!(watch.exit_report(&mut pending).is_none());
    guest.write_all(&bytes[2..])?;
    assert_eq!(watch.exit_report(&mut pending).unwrap().0, -17);
    assert!(pending.is_none());
    Ok(())
}

#[test]
fn coalesce_oom_reports() -> Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;
    let addr = SocketAddr::from_abstract_name(random(12)?.as_bytes())?;
    let listener = UnixListener::bind_addr(&addr)?;
    listener.set_nonblocking(true)?;
    let watch = Watch {
        pidfd: File::open("/dev/null")?,
        exit: None,
        reboot: None,
        oom: Some(listener),
    };
    for _ in 0..10 {
        UnixStream::connect_addr(&addr)?;
    }
    assert!(watch.oom_reported());
    assert!(!watch.oom_reported());
    Ok(())
}

pub(super) fn watch(v: &mut Vm, pid: u32) -> Result<()> {
    let pidfd = process_fd(pid)?;
    let listen = |name: &str, port: u16| -> Result<_> {
        if v.mode().firmware() {
            return Ok(None);
        }
        // Stage outside the VMM-writable directory and rebind on recovery.
        let path = v.dir().join(name);
        let _ = fs::remove_file(&path);
        let dir = File::open(v.dir())?;
        let listener = std::os::unix::net::UnixListener::bind(format!(
            "/proc/self/fd/{}/{name}",
            dir.as_raw_fd()
        ))?;
        listener.set_nonblocking(true)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
        fs::rename(path, v.dir().join(format!("jail/io/vsock_{port}")))?;
        Ok(Some(listener))
    };
    v.runtime.watch = Some(
        Watch {
            pidfd,
            exit: listen("exit", EXIT_PORT)?,
            reboot: listen("reboot", 1025)?,
            oom: listen("oom", 1027)?,
        }
        .into(),
    );
    Ok(())
}
pub fn recover(v: &mut Vm) -> Result<()> {
    watch(v, pid(v)?)?;
    verify(v)?;
    if v.mode() == BootMode::Windows {
        verify_tpm(v)?;
    }
    if broker::frozen(v)? {
        v.runtime.deferred_recovery = true;
        return Ok(());
    }
    recover_settings(v)
}
pub fn recover_settings(v: &mut Vm) -> Result<()> {
    v.runtime.deferred_recovery = false;
    if v.state == State::Paused {
        return ensure_paused(v, true);
    }
    ensure_running(v)
}
pub fn ensure_running(v: &Vm) -> Result<()> {
    ensure_paused(v, false)
}
fn ensure_paused(v: &Vm, paused: bool) -> Result<()> {
    // A broker crash during snapshot creation can leave the VMM paused.
    let path = match v.machine.boot.backend {
        Backend::Firecracker => "/",
        Backend::CloudHypervisor => "/api/v1/vm.info",
    };
    let info = api(v, "GET", path, Value::Null)?;
    match info["state"].as_str() {
        Some("Running") if paused => pause(v, true),
        Some("Paused") if !paused => pause(v, false),
        Some("Running" | "Paused") => Ok(()),
        _ => bail!("unexpected VMM state"),
    }
}
// Keep the agent stream open until exit. A guest may power off before
// replying, so only the VMM pidfd establishes that shutdown completed.
pub fn request_poweroff(v: &Vm) -> Result<Option<UnixStream>> {
    verify(v)?;
    if v.mode().firmware() {
        api(v, "PUT", "/api/v1/vm.power-button", Value::Null)?;
        Ok(None)
    } else {
        let stream = stream(v, &Guest::Poweroff)?;
        Ok(Some(stream))
    }
}

// A transient unit can reserve its name without a PID, even after stop.
// Check all helpers regardless of saved boot mode or namespace existence:
// a failed launch may have used settings that were never committed.
fn release_units(v: &Vm) -> Result<()> {
    release_transient_units(&[
        v.unit(),
        format!("pasiv-dhcp-{}.service", v.id),
        tpm_unit(v),
        devices::pmem_unit(v),
    ])
}

pub(super) fn release_transient_units(units: &[String]) -> Result<()> {
    loop {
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
            fault_point!("unit.stop");
            let output = Command::new("systemctl")
                .args([action, unit])
                .output()
                .context("releasing VM systemd unit")?;
            fault_point!("unit.stopped");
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
    devices::pmem_cleanup(v)?;
    fault_point!("runtime.units.released");
    network::remove(v)?;
    for name in ["jail", "tpm-jail"] {
        match fs::remove_dir_all(v.dir().join(name)) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
// Template generation uses the same isolated systemd unit as normal boots.
fn launch(v: &mut Vm, state: Option<&Path>, building: bool) -> Result<PathBuf> {
    let jail = v.dir().join("jail");
    if jail.exists() {
        fs::remove_dir_all(&jail)?
    }
    fs::create_dir_all(jail.join("io"))?;
    fs::create_dir(jail.join("save"))?;
    fs::set_permissions(jail.join("io"), fs::Permissions::from_mode(0o777))?;
    let mut cmd = exec_unit(&v.unit());
    let mut property = |s: &str| {
        cmd.arg(format!("--property={s}"));
    };
    for s in [
        // The guest controls the serial console.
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
    if v.mode() == BootMode::Windows {
        start_tpm(v)?;
        property(&format!("BindsTo={}", tpm_unit(v)));
        property(&format!("After={}", tpm_unit(v)));
        property(&format!(
            "BindReadOnlyPaths={}/tpm-jail/io:/tpm",
            v.dir().display()
        ));
    }
    devices::pmem_start(v, state)?;
    property(&format!("BindsTo={}", devices::pmem_unit(v)));
    property(&format!("After={}", devices::pmem_unit(v)));
    property(&format!("BindPaths={}/pmem/gate:/pmem", v.dir().display()));
    property(&format!("RootDirectory={}", jail.display()));
    property(&format!("NetworkNamespacePath=/run/netns/{}", v.iface()));
    for p in fs::read_to_string(env::var("PASIV_CLOSURE")?)?.lines() {
        property(&format!("BindReadOnlyPaths={p}"))
    }
    if v.mode().firmware() {
        property(&format!(
            "BindReadOnlyPaths={}:/firmware",
            env::var("PASIV_FIRMWARE")?
        ));
    } else {
        let guest = env::var("PASIV_GUEST")?;
        let initrd = if v.mode() == BootMode::Initrd {
            "tools-initrd"
        } else {
            "initrd"
        };
        property(&format!("BindReadOnlyPaths={guest}/kernel:/kernel"));
        property(&format!("BindReadOnlyPaths={guest}/{initrd}:/initrd"));
    }
    let disk = &v.live.devices["disk"];
    let path = if building {
        // Templates must never see a tenant volume.
        let blank = jail.join("blank");
        let file = File::create_new(&blank)?;
        file.set_len(disk.size)?;
        file.set_permissions(fs::Permissions::from_mode(0o666))?;
        blank
    } else {
        for access in ["ro", "rw"] {
            let mount = if access == "ro" {
                "BindReadOnlyPaths"
            } else {
                "BindPaths"
            };
            property(&format!(
                "{mount}={}/pins/{access}:/{access}",
                v.dir().display()
            ));
        }
        v.dir().join("block")
    };
    let mount = if disk.ro {
        "BindReadOnlyPaths"
    } else {
        "BindPaths"
    };
    property(&format!("{mount}={}:/disk0", path.display()));
    property(&format!("StandardOutput=file:{}/serial", v.dir().display()));
    property(&format!("Slice=pasiv-{}.slice", v.id));
    // Enable the CPU controller in the parent hierarchy even without module.nix.
    property("CPUWeight=100");
    if let Some(p) = state {
        property(&format!("BindReadOnlyPaths={}:/state", p.display()))
    }
    let fc = v.machine.boot.backend == Backend::Firecracker;
    cmd.arg(binary(v)?)
        .arg(if fc { "--api-sock" } else { "--api-socket" })
        .arg("/io/api");
    if fc {
        cmd.arg("--enable-pci");
    } else {
        cmd.args(["--seccomp", "true"]);
        // Managed guests need identity, network and workload setup after reset.
        // Firmware guests can reboot directly in Cloud Hypervisor.
        if !v.mode().firmware() {
            cmd.args(["--guest-reset-action", "exit-vmm"]);
        }
    }
    network::prepare(v).context("preparing VM network namespace")?;
    start_unit(&mut cmd, "starting VMM")?;
    let main_pid = pid(v)?;
    watch(v, main_pid)
        .with_context(|| format!("watching VMM. See journalctl -b -u {}", v.unit()))?;
    let watch = v.runtime.watch.as_ref().context("missing VMM watch")?;
    let api_path = jail.join("io/api");
    loop {
        match api_path.symlink_metadata() {
            Ok(meta) => {
                ensure!(meta.file_type().is_socket(), "invalid VMM API socket");
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        ensure!(
            !watch.wait_exit(Duration::from_millis(10))?,
            "VMM exited before API startup. See journalctl -b -u {}",
            v.unit()
        );
    }
    fault_point!("vm.vmm.ready");
    broker::launched(v)?;
    v.live.observed.uid = fs::metadata(format!("/proc/{main_pid}"))?.uid();
    let process = verify(v)?;
    std::os::unix::fs::chown(
        jail.join("save"),
        Some(v.live.observed.uid),
        Some(v.live.observed.uid),
    )?;
    if v.mode() == BootMode::Windows {
        verify_tpm(v)?;
    }
    network::tap(v)?;
    fault_point!("vm.network.ready");
    Ok(process)
}

pub fn boot(v: &mut Vm, start: &Start) -> Result<()> {
    ensure!(pid(v)? == 0, "already running");
    let kvm = if v.machine.boot.nested {
        Some(
            ["intel", "amd"]
                .into_iter()
                .find(|vendor| {
                    fs::read_to_string(format!("/sys/module/kvm_{vendor}/parameters/nested"))
                        .is_ok_and(|value| matches!(value.trim(), "Y" | "1"))
                })
                .context("nested KVM is unavailable or disabled on the host")?,
        )
    } else {
        None
    };
    // An interrupted boot may have created the namespace, veth or firewall
    // before ever starting a VMM.
    stop(v).context("clearing previous VM runtime before boot")?;
    devices::prepare(v, start)?;
    let template = if matches!(start, Start::Cold) && !v.mode().firmware() {
        Some(acquire_template(v, kvm)?)
    } else {
        None
    };
    let state = match start {
        Start::Cold => template.as_ref().map(|t| t.state.as_path()),
        Start::Restore(path, _) => Some(path.as_path()),
    };
    let process = launch(v, state, false)?;
    if let Some(state) = state {
        let mounts = fs::read_to_string(process.join("mountinfo"))?;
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
        let ram = ram_file(v.machine.boot.backend);
        let backing = process.join("root/state").join(ram);
        verify_ram(&backing)?;
        ensure!(same(&backing, &state.join(ram))?, "unexpected RAM backing");
        if v.machine.boot.backend == Backend::Firecracker {
            api(
                v,
                "PUT",
                "/snapshot/load",
                json!({"snapshot_path":"/state/vm","mem_backend":{"backend_type":"File","backend_path":"/state/ram"},"huge_pages":"Transparent","resume_vm":true}),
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
        configure(v, kvm)?;
    }
    if let Some(loaded) = template {
        drop(loaded);
        resume_template(v)?;
    }
    if !v.mode().firmware() {
        let identity = Guest::Identity(
            format!("p-{}", v.id),
            (0..v.machine.boot.interfaces).map(|i| v.mac(i)).collect(),
        );
        let stream = wait_guest(v, 1024)
            .with_context(|| {
                format!(
                    "guest boot with {} MiB RAM (see journalctl -b -u {})",
                    v.runtime.memory,
                    v.unit()
                )
            })?
            .into_inner();
        send(&stream, &identity)?;
        guest_reply(v, stream)?;
    }
    if matches!(start, Start::Cold) && !v.mode().firmware() {
        devices::attach_all(v)?;
    }
    fault_point!("guest.sent");
    // Firecracker accepts resize requests only after driver activation.
    v.live.observed.oom = false;
    v.runtime.balloon_pending = false;
    v.runtime.settings = None;
    v.runtime.network = Some((v.machine.targets.uplink, Default::default()));
    verify(v)?;
    Ok(())
}
fn configure(v: &Vm, kvm: Option<&str>) -> Result<()> {
    let machine = &v.machine;
    let base = devices::boot_mib(v);
    let extra = (v.runtime.memory - base).next_multiple_of(128);
    // Allow some hotplugged blocks to hold kernel allocations (including
    // page metadata) when boot memory is small relative to total RAM.
    let mut cmdline = format!(
        "console=ttyS0 reboot=k panic=1 quiet random.trust_cpu=on memhp_default_state=online memory_hotplug.online_policy=auto-movable systemd.getty_auto=no{}",
        if v.mode() == BootMode::Initrd {
            " pasiv.initrd=1"
        } else {
            ""
        }
    );
    if let Some(vendor) = kvm {
        cmdline.push_str(&format!(" pasiv.kvm={vendor}"));
    }
    let put = |p: &str, d| api(v, "PUT", p, d);
    if machine.boot.backend == Backend::Firecracker {
        put(
            "/machine-config",
            json!({"vcpu_count":v.runtime.cpus,"mem_size_mib":base}),
        )?;
        // Firecracker exposes host KVM features by default. Clear VMX
        // (CPUID.1:ECX[5]) and SVM (CPUID.80000001:ECX[2]) on every vCPU.
        if cfg!(target_arch = "x86_64") && !machine.boot.nested {
            put(
                "/cpu-config",
                json!({"cpuid_modifiers":[
                    {"leaf":"0x1","subleaf":"0x0","flags":0,"modifiers":[
                        {"register":"ecx","bitmap":"0bxxxxxxxxxxxxxxxxxxxxxxxxxx0xxxxx"}]},
                    {"leaf":"0x80000001","subleaf":"0x0","flags":0,"modifiers":[
                        {"register":"ecx","bitmap":"0bxxxxxxxxxxxxxxxxxxxxxxxxxxxxx0xx"}]}
                ]}),
            )?;
        }
        if extra != 0 {
            put("/hotplug/memory", json!({"total_size_mib":extra}))?;
        }
        put(
            "/boot-source",
            json!({"kernel_image_path":"/kernel","initrd_path":"/initrd","boot_args":cmdline}),
        )?;
        put(
            "/drives/d0",
            json!({
                "drive_id": "d0",
                "path_on_host": "/disk0",
                "is_root_device": false,
                "is_read_only": v.live.devices["disk"].ro,
                "io_engine": "Sync",
                "discard": !v.live.devices["disk"].ro,
            }),
        )?;
        for i in 0..machine.boot.interfaces {
            let name = format!("eth{i}");
            put(
                &format!("/network-interfaces/{name}"),
                json!({"iface_id":name,"host_dev_name":format!("tap{i}"),"guest_mac":v.mac(i)}),
            )?;
        }
        put("/pmem/gate", json!({"id":"gate","path_on_host":"/pmem"}))?;
        put("/vsock", json!({"guest_cid":3,"uds_path":"/io/vsock"}))?;
        put(
            "/balloon",
            json!({"amount_mib":0,"stats_polling_interval_s":60,"deflate_on_oom":true,"free_page_reporting":true}),
        )?;
        put("/actions", json!({"action_type":"InstanceStart"}))?;
    } else {
        let mut config = json!({
            "cpus":{"boot_vcpus":v.runtime.cpus,"max_vcpus":v.runtime.cpus,"nested":machine.boot.nested},
            "memory":{"size":base<<20},
            "pmem":[{"file":"/pmem"}],
            "disks":[{"id":"d0","path":"/disk0","image_type":"Raw","readonly":v.live.devices["disk"].ro}],
            "serial":{"mode":"Tty"}, "console":{"mode":"Off"},
            "net":(0..machine.boot.interfaces).map(|i|json!({"tap":format!("tap{i}"),"mac":v.mac(i)})).collect::<Vec<_>>()
        });
        if v.mode().firmware() {
            for (id, a) in &v.live.devices {
                if id != "disk" {
                    config["pmem"]
                        .as_array_mut()
                        .unwrap()
                        .push(devices::ch_config(id, a));
                }
            }
            config["payload"] = json!({"firmware":"/firmware"});
            if v.mode() == BootMode::Windows {
                config["cpus"]["kvm_hyperv"] = json!(true);
                config["tpm"] = json!({"socket":"/tpm/control"});
            }
        } else {
            config["payload"] = json!({"kernel":"/kernel","initramfs":"/initrd","cmdline":cmdline});
            config["vsock"] = json!({"cid":3,"socket":"/io/vsock"});
        }
        config["balloon"] = json!({"size":0,"deflate_on_oom":true,"free_page_reporting":true});
        put("/api/v1/vm.create", config)?;
        put("/api/v1/vm.boot", Value::Null)?;
    }
    Ok(())
}
pub fn pause(v: &Vm, yes: bool) -> Result<()> {
    if v.machine.boot.backend == Backend::Firecracker {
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
// Files in the VMM's save directory are temporary. Published snapshots
// live in checkpoint slots outside the jail.
pub fn clear_snapshot_files(v: &Vm) -> Result<()> {
    let save = v.dir().join("jail/save");
    if save.try_exists()? {
        for p in fs::read_dir(save)? {
            let p = p?;
            if p.file_type()?.is_dir() {
                fs::remove_dir_all(p.path())?;
            } else {
                fs::remove_file(p.path())?;
            }
        }
    }
    Ok(())
}

pub fn snapshot(v: &Vm, dest: &Path) -> Result<()> {
    verify(v)?;
    clear_snapshot_files(v)?;
    {
        let _guard = volumes::lock()?;
        volumes::clone_storage(&v.dir(), dest)?;
    }
    fault_point!("snapshot.disk");
    save_memory(v)?;
    fault_point!("snapshot.memory");
    Ok(())
}

fn save_memory(v: &Vm) -> Result<()> {
    if v.machine.boot.backend == Backend::Firecracker {
        api(
            v,
            "PUT",
            "/snapshot/create",
            json!({"snapshot_type":"Full","sync_snapshot_files":false,"snapshot_path":"/save/vm","mem_file_path":"/save/ram"}),
        )?;
    } else {
        api(
            v,
            "PUT",
            "/api/v1/vm.snapshot",
            json!({"destination_url":"file:///save"}),
        )?;
    }
    Ok(())
}

// The VMM has finished writing. Guests can resume before this step.
pub fn finish_snapshot(v: &Vm, dest: &Path, gate: [u8; 2]) -> Result<()> {
    let save = v.dir().join("jail/save");
    let state = dest.join("state");
    if state.exists() {
        fs::remove_dir_all(&state)?;
    }
    fs::create_dir(&state)?;
    let mut marker = File::create_new(state.join("pmem"))?;
    marker.write_all(&gate)?;
    marker.set_permissions(fs::Permissions::from_mode(0o444))?;
    marker.sync_all()?;
    let ram = ram_file(v.machine.boot.backend);
    for entry in fs::read_dir(&save)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "expected regular snapshot file"
        );
        let name = entry.file_name();
        let name_str = name.to_str().context("invalid snapshot filename")?;
        ensure!(
            !name_str.contains(['\\', ':']) && !name_str.chars().any(char::is_control),
            "invalid snapshot filename"
        );
        let target = state.join(&name);
        if name == ram {
            // Pin and unlink the staging file before modifying it. Never punch
            // another link or follow a replacement inside the writable jail.
            let file = File::options()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(entry.path())?;
            fs::remove_file(entry.path())?;
            let meta = file.metadata()?;
            ensure!(
                meta.is_file() && meta.nlink() == 0 && meta.uid() == v.live.observed.uid,
                "invalid staged RAM file"
            );
            // The fault suite can hold this worker while exercising the
            // command loop, independent of host speed or snapshot size.
            #[cfg(feature = "fault-injection")]
            faults::hold(v.dir().join("hold-sparse"))?;
            volumes::punch_zeros(&file, meta.len()).context("sparsifying guest RAM")?;
            fault_point!("snapshot.sparse");
            // A VMM could retain writable descriptors to staging. Only share
            // the new, broker-owned read-only inode between saved VMs.
            volumes::clone_open(&file, &target, 0o444)?;
        } else {
            volumes::clone_file(&entry.path(), &target, 0o444)?;
            fs::remove_file(entry.path())?;
        }
    }
    ensure!(state.join(ram).is_file(), "missing snapshot RAM");
    fs::set_permissions(state, fs::Permissions::from_mode(0o555))?;
    Ok(())
}

// Host-local boot checkpoints. Never checkpoint a tenant's disk or uplink.

struct Template {
    state: PathBuf,
    // A competing supervisor must not replace the files during snapshot load.
    _lock: File,
}

fn slot(v: &Vm) -> String {
    let machine = &v.machine;
    let mut name = format!(
        "{}-{}-{}-{}nic",
        machine.boot.backend.exe(),
        if machine.boot.nested {
            "nested"
        } else {
            "plain"
        },
        if v.mode() == BootMode::Initrd {
            "tools"
        } else {
            "linux"
        },
        machine.boot.interfaces,
    );
    // Cloud Hypervisor's copy-on-write restore requires fixed RAM.
    if machine.boot.backend == Backend::CloudHypervisor {
        name.push_str(&format!("-{}mib", v.runtime.memory));
    }
    name
}

fn fingerprint(v: &Vm, kvm: Option<&str>) -> Result<String> {
    // Nix store paths identify immutable inputs. Exclude changing cpu MHz,
    // scheduler statistics and other per-boot noise from the CPU signature.
    let cpu = fs::read_to_string("/proc/cpuinfo")?;
    let features: Vec<_> = cpu
        .lines()
        .take_while(|line| !line.is_empty())
        .filter(|line| {
            line.split_once(':').is_some_and(|(key, _)| {
                matches!(
                    key.trim(),
                    "vendor_id"
                        | "cpu family"
                        | "model"
                        | "stepping"
                        | "microcode"
                        | "flags"
                        | "Features"
                        | "CPU implementer"
                        | "CPU variant"
                        | "CPU part"
                        | "CPU revision"
                )
            })
        })
        .collect();
    let inputs = (
        "pasiv-boot-v6",
        env::var("PASIV_GUEST")?,
        binary(v)?.canonicalize()?,
        fs::read_to_string("/proc/version")?,
        features,
        kvm,
        v.runtime.cpus,
        v.runtime.memory,
        devices::boot_mib(v),
        v.machine.boot.interfaces,
        v.live.devices["disk"].size,
        v.live.devices["disk"].ro,
    );
    Ok(blake3::hash(&serde_cbor::to_vec(&inputs)?)
        .to_hex()
        .to_string())
}

fn valid(dir: &Path, hash: &str, backend: Backend) -> bool {
    fs::read_to_string(dir.join("hash")).is_ok_and(|stored| stored == hash)
        && valid_files(dir, backend)
}

fn valid_files(dir: &Path, backend: Backend) -> bool {
    let files: &[&str] = match backend {
        Backend::Firecracker => &["vm"],
        Backend::CloudHypervisor => &["config.json", "state.json"],
    };
    files.iter().copied().chain([ram_file(backend)]).all(|f| {
        let path = dir.join("state").join(f);
        verify_ram(&path).is_ok() && path.metadata().is_ok_and(|m| m.len() > 0)
    })
}

fn acquire_template(v: &Vm, kvm: Option<&str>) -> Result<Template> {
    let dir = root().join("templates").join(slot(v));
    fs::create_dir_all(&dir)?;
    let hash = fingerprint(v, kvm)?;
    let lock = File::open(&dir)?;
    // A hit can load in parallel with other readers. Recheck after
    // upgrading because another supervisor may have completed the build.
    lock.lock_shared()?;
    if !valid(&dir, &hash, v.machine.boot.backend) {
        lock.unlock()?;
        lock.lock()?;
        if !valid(&dir, &hash, v.machine.boot.backend) {
            rebuild(v, kvm, &dir, &lock, &hash)?;
        }
    }
    Ok(Template {
        state: dir.join("state"),
        _lock: lock,
    })
}

fn rebuild(v: &Vm, kvm: Option<&str>, dir: &Path, lock: &File, hash: &str) -> Result<()> {
    // The hash is the commit record. A crash leaves at most one
    // incomplete slot, never a second generation to garbage collect.
    let marker = dir.join("hash");
    if marker.try_exists()? {
        fs::remove_file(&marker)?;
    }
    let state = dir.join("state");
    if state.try_exists()? {
        fs::remove_dir_all(&state)?;
    }
    lock.sync_all()?;
    let mut builder = v.clone();
    builder.lease = None;
    builder.machine.targets.uplink = Access::None;
    builder.machine.targets.links.clear();
    let result = generate(&mut builder, kvm, dir);
    let cleanup = stop(&builder);
    result.context("creating shared boot checkpoint")?;
    cleanup?;
    ensure!(
        valid_files(dir, v.machine.boot.backend),
        "incomplete boot checkpoint"
    );
    File::open(&state)?.sync_all()?;
    let mut commit = File::create_new(&marker)?;
    commit.write_all(hash.as_bytes())?;
    commit.sync_all()?;
    lock.sync_all()?;
    Ok(())
}

fn generate(v: &mut Vm, kvm: Option<&str>, dir: &Path) -> Result<()> {
    launch(v, None, true)?;
    configure(v, kvm)?;
    let watch = v.runtime.watch.as_ref().context("missing template VMM")?;
    // No active vsock connections in the snapshot. The early listener
    // announces itself on the serial console before it blocks in accept().
    loop {
        let ready = v
            .runtime
            .log
            .lock()
            .unwrap()
            .make_contiguous()
            .windows(BOOT_READY.len())
            .any(|w| w == BOOT_READY.as_bytes());
        if ready {
            break;
        }
        ensure!(
            !watch.wait_exit(Duration::from_millis(25))?,
            "guest did not reach pre-disk checkpoint"
        );
    }
    // Capture only boot RAM. After restore, devices::apply grows each clone
    // to its own target without needing to unplug pinned guest pages.
    pause(v, true)?;
    save_memory(v)?;
    // Close all staging writers before publishing shared, root-owned files.
    release_units(v)?;
    finish_snapshot(v, dir, *b"-E")
}

fn resume_template(v: &Vm) -> Result<()> {
    let mut stream = wait_guest(v, BOOT_PORT).context("connecting to restored boot listener")?;
    send(
        stream.get_mut(),
        &BootIdentity {
            seed: random(32)?,
            realtime: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?,
            init: (v.mode() != BootMode::Initrd).then(|| ImageInit {
                args: v.machine.boot.init_args.clone(),
                exec: v.mode() == BootMode::Exec,
                tty: v.machine.boot.tty,
            }),
        },
    )?;
    if let Some(error) =
        recv::<Option<String>>(&mut stream).context("initializing clone identity")?
    {
        bail!("{error}");
    }
    Ok(())
}

// A VMM can use its TPM control socket but cannot read or replace its state.

fn tpm_unit(v: &Vm) -> String {
    format!("pasiv-tpm-{}.service", v.id)
}

fn verify_tpm(v: &Vm) -> Result<u32> {
    let p = PathBuf::from(format!("/proc/{}", unit_pid(&tpm_unit(v))?));
    let uid = fs::metadata(&p)?.uid();
    let jail = v.dir().join("tpm-jail");
    let exe = env::var("PASIV_SWTPM")?;
    verify_process(&p, uid, &jail, Path::new(&exe))?;
    ensure!(uid != v.live.observed.uid, "shared TPM and VMM identity");
    ensure!(
        same(&p.join("root/state"), &v.dir().join("tpm-state"))?
            && !p.join("root/dev/kvm").try_exists()?
            && !p.join("root/dev/net/tun").try_exists()?,
        "invalid TPM sandbox"
    );
    Ok(uid)
}

fn start_tpm(v: &Vm) -> Result<()> {
    ensure!(unit_pid(&tpm_unit(v))? == 0, "software TPM already running");
    let jail = v.dir().join("tpm-jail");
    if jail.try_exists()? {
        fs::remove_dir_all(&jail)?;
    }
    let io = jail.join("io");
    fs::create_dir_all(&io)?;
    // The broker's 0700 store hides this directory from host users. Only
    // this VM receives a read-only bind of it, never the TPM root.
    fs::set_permissions(&io, fs::Permissions::from_mode(0o777))?;
    let state = v.dir().join("tpm-state");
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&state)?;
    ensure!(file.metadata()?.is_file(), "invalid TPM state");

    let mut cmd = exec_unit(&tpm_unit(v));
    cmd.arg(format!("--slice=pasiv-{}.slice", v.id));
    for prop in [
        "DynamicUser=yes",
        "PrivatePIDs=yes",
        "PrivateNetwork=yes",
        "PrivateIPC=yes",
        "PrivateDevices=yes",
        "MountAPIVFS=no",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "CapabilityBoundingSet=",
        "NoNewPrivileges=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
        "SystemCallFilter=~@privileged @resources @mount @debug @keyring",
        "LimitCORE=0",
        "LimitNOFILE=64",
        "LimitFSIZE=8M",
        "MemoryMax=64M",
        "TasksMax=8",
        "UMask=0077",
        "TimeoutStopSec=2s",
        "ReadWritePaths=+/io",
    ] {
        cmd.arg(format!("--property={prop}"));
    }
    cmd.arg(format!("--property=RootDirectory={}", jail.display()))
        .arg(format!("--property=BindPaths={}:/state", state.display()));
    for path in fs::read_to_string(env::var("PASIV_SWTPM_CLOSURE")?)?.lines() {
        cmd.arg(format!("--property=BindReadOnlyPaths={path}"));
    }
    cmd.arg(env::var("PASIV_SWTPM")?).args([
        "socket",
        "--tpm2",
        "--seccomp",
        "action=kill",
        "--ctrl",
        "type=unixio,path=/io/control,mode=0666",
        "--tpmstate",
        "backend-uri=file:///state,mode=0600,lock",
    ]);
    start_unit(&mut cmd, "starting software TPM")?;
    // swtpm opens state on the first INIT from Cloud Hypervisor. Assign
    // this boot's dynamic UID before the VMM can connect.
    let uid = verify_tpm(v)?;
    std::os::unix::fs::fchown(&file, Some(uid), Some(uid))?;
    let pidfd = process_fd(unit_pid(&tpm_unit(v))?)?;
    loop {
        if fs::symlink_metadata(io.join("control")).is_ok_and(|m| m.file_type().is_socket()) {
            // Once bound, the helper needs no writable directory.
            fs::set_permissions(&io, fs::Permissions::from_mode(0o755))?;
            return Ok(());
        }
        ensure!(
            !exited(&pidfd, Duration::from_millis(10))?,
            "software TPM exited before creating its control socket"
        );
    }
}

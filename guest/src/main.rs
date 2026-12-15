//! Guest-only init and independent vsock sessions.
use anyhow::{Context, Result, ensure};
use pasiv_guest::*;
use std::{
    ffi::CString,
    fs::{self, File},
    io::{BufReader, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            net::UnixStream,
            process::{CommandExt, ExitStatusExt},
        },
    },
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

fn mount(src: &str, target: &str, kind: &str, flags: libc::c_ulong) -> Result<()> {
    fs::create_dir_all(target)?;
    let (s, t, k) = (
        CString::new(src)?,
        CString::new(target)?,
        CString::new(kind)?,
    );
    unsafe {
        cvt(libc::mount(
            s.as_ptr(),
            t.as_ptr(),
            k.as_ptr(),
            flags,
            std::ptr::null(),
        ))?;
    }
    Ok(())
}
fn init() -> Result<(i32, bool)> {
    for (s, p) in [("devtmpfs", "/dev"), ("proc", "/proc"), ("sysfs", "/sys")] {
        mount(s, p, s, 0)?
    }
    let mut modules = fs::read_dir("/mods")?.collect::<std::io::Result<Vec<_>>>()?;
    modules.sort_by_key(|e| e.file_name());
    for m in modules {
        let data = fs::read(m.path())?;
        unsafe {
            cvt(libc::syscall(
                libc::SYS_init_module,
                data.as_ptr(),
                data.len(),
                c"".as_ptr(),
            ) as i32)?;
        }
    }
    for _ in 0..200 {
        if fs::metadata("/dev/vda").is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(10))
    }
    mount("devpts", "/dev/pts", "devpts", 0)?;
    let initrd = fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|arg| arg == "pasiv.initrd=1");
    if initrd {
        // Linux cannot pivot_root from the initial rootfs. Give sandboxed
        // Nix builds a regular mount of the same files, without touching vda.
        mount("/", "/root", "", libc::MS_BIND)?;
    } else {
        mount_root()?;
    }
    for p in ["/dev", "/proc", "/sys"] {
        mount(p, &format!("/root{p}"), "", libc::MS_MOVE)?
    }
    std::env::set_current_dir("/root")?;
    unsafe {
        cvt(libc::chroot(c".".as_ptr()))?;
    }
    unsafe {
        if fs::create_dir("/tmp").is_ok() {
            libc::chmod(c"/tmp".as_ptr(), 0o1777);
        }
        let _ = fs::write(
            "/sys/devices/system/memory/auto_online_blocks",
            "online_movable",
        );
        let fd = cvt(libc::socket(
            libc::AF_VSOCK,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
        ))?;
        let addr = [libc::AF_VSOCK as u32, 1024, u32::MAX, 0];
        cvt(libc::bind(fd, addr.as_ptr().cast(), 16))?;
        cvt(libc::listen(fd, 128))?;
        Ok((fd, initrd))
    }
}
// Keep filesystem probing inside the VM, including for raw uploads.
fn mount_disk(device: &str, target: &str, flags: libc::c_ulong) -> Result<()> {
    mount(device, target, "ext4", flags)
        .or_else(|_| mount(device, target, "xfs", flags))
        .or_else(|_| mount(device, target, "btrfs", flags))
        .with_context(|| format!("cannot mount {device} as ext4, XFS or Btrfs"))
}
fn mount_root() -> Result<()> {
    mount_disk("/dev/vda", "/root", 0)?;
    mount("tmpfs", "/root/run", "tmpfs", 0)?;
    fs::copy("/bin/busybox", "/root/run/busybox")?;
    Ok(())
}
fn trim(path: &str) -> Result<()> {
    let root = File::open(path)?;
    // Linux fstrim_range: start, length and minimum extent length in bytes.
    let mut range = [0u64, u64::MAX, 0];
    let fitrim = libc::_IOWR::<[u64; 3]>(b'X' as u32, 121);
    unsafe {
        cvt(libc::ioctl(root.as_raw_fd(), fitrim, &mut range))?;
    }
    Ok(())
}

// The maintenance initrd has no mounted workload or secondary disks.
fn trim_disk() -> Result<()> {
    let mut devices = Vec::new();
    for entry in fs::read_dir("/sys/block/vda")? {
        let entry = entry?;
        if entry.path().join("partition").is_file() {
            devices.push(format!("/dev/{}", entry.file_name().to_string_lossy()));
        }
    }
    if devices.is_empty() {
        devices.push("/dev/vda".into());
    }
    let mut trimmed = false;
    for device in devices {
        let flags = libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC;
        // A partitioned disk may also contain swap or an EFI system partition.
        if mount_disk(&device, "/mnt", flags).is_err() {
            continue;
        }
        let result = trim("/mnt");
        unsafe {
            cvt(libc::umount(c"/mnt".as_ptr())).context("unmount after trim")?;
        }
        result.with_context(|| format!("FITRIM failed on {device}"))?;
        trimmed = true;
    }
    ensure!(
        trimmed,
        "no mountable ext4, XFS or Btrfs filesystem on /dev/vda"
    );
    Ok(())
}
fn ip_command(args: &str) -> Result<String> {
    let output = Command::new("/run/busybox")
        .arg("ip")
        .args(args.split_whitespace())
        .output()?;
    ensure!(
        output.status.success(),
        "ip {args}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn routes(gateways: Option<[String; 2]>) -> Result<()> {
    for (i, family) in ["-4", "-6"].iter().enumerate() {
        if let Some(gw) = &gateways {
            ip_command(&format!("{family} route replace default via {}", gw[i]))?;
        } else if ip_command(&format!("{family} route show"))?
            .lines()
            .any(|r| r.starts_with("default "))
        {
            ip_command(&format!("{family} route del default"))?;
        }
    }
    Ok(())
}

fn identity(host: String, net: [String; 4], online: bool) -> Result<()> {
    unsafe {
        cvt(libc::sethostname(host.as_ptr().cast(), host.len()))?;
    }
    let [ip, gw, ip6, gw6] = net;
    let mac = host.as_bytes()[2..12]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| std::str::from_utf8(p).unwrap())
        .collect::<Vec<_>>()
        .join(":");
    for args in [
        "link set lo up".to_string(),
        "link set eth0 down".into(),
        format!("link set eth0 address 02:{mac}"),
        "link set eth0 up".into(),
        "addr flush dev eth0".into(),
        format!("addr add {ip}/30 dev eth0"),
        format!("-6 addr add {ip6}/64 dev eth0"),
    ] {
        ip_command(&args)?;
    }
    routes(online.then_some([gw, gw6]))?;
    let _ = fs::create_dir_all("/etc");
    if !std::path::Path::new("/etc/resolv.conf").exists() {
        let _ = fs::write("/etc/resolv.conf", "nameserver 1.1.1.1\n");
    }
    Ok(())
}
fn ids(name: &str, file: &str) -> Result<(u32, u32)> {
    if name.is_empty() {
        return Ok((0, 0));
    }
    for line in fs::read_to_string(file).unwrap_or_default().lines() {
        let a: Vec<_> = line.split(':').collect();
        if a.len() >= 4 && (a[0] == name || a[2] == name) {
            return Ok((a[2].parse()?, a[3].parse().unwrap_or(0)));
        }
    }
    Ok((name.parse()?, 0))
}
type Output = Arc<Mutex<UnixStream>>;
fn pump(mut r: impl Read + Send + 'static, w: Output, err: bool) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut b = [0; 8192];
        while let Ok(n) = r.read(&mut b) {
            if n == 0 {
                break;
            }
            let d = b[..n].to_vec();
            if send(
                &*w.lock().unwrap(),
                &if err { Frame::Error(d) } else { Frame::Data(d) },
            )
            .is_err()
            {
                break;
            }
        }
    })
}
fn command(job: &Job, defaults: &Defaults) -> Result<Command> {
    let args = if job.args.is_empty() {
        &defaults.args
    } else {
        &job.args
    };
    ensure!(!args.is_empty(), "no command configured");
    let mut cmd = Command::new(&args[0]);
    cmd.args(&args[1..]).env_clear();
    for item in &defaults.env {
        if let Some((k, v)) = item.split_once('=') {
            cmd.env(k, v);
        }
    }
    let (u, g) = defaults
        .user
        .split_once(':')
        .unwrap_or((&defaults.user, ""));
    let (uid, gid) = ids(u, "/etc/passwd")?;
    cmd.uid(uid)
        .gid(if g.is_empty() {
            gid
        } else {
            ids(g, "/etc/group")?.0
        })
        .current_dir(if defaults.dir.is_empty() {
            "/"
        } else {
            &defaults.dir
        });
    Ok(cmd)
}
fn run(job: Job, defaults: &Defaults, mut r: BufReader<UnixStream>, w: Output) -> Result<i32> {
    let mut cmd = command(&job, defaults)?;
    let mut master = None;
    if job.tty {
        let (mut a, mut b) = (0, 0);
        unsafe {
            cvt(libc::openpty(
                &mut a,
                &mut b,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            ))?;
            cvt(libc::fcntl(a, libc::F_SETFD, libc::FD_CLOEXEC))?;
            master = Some(File::from_raw_fd(a));
            let slave = File::from_raw_fd(b);
            cmd.stdin(slave.try_clone()?)
                .stdout(slave.try_clone()?)
                .stderr(slave);
        }
    } else {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    let tty = job.tty;
    unsafe {
        cmd.pre_exec(move || {
            cvt(libc::setsid())?;
            if tty {
                cvt(libc::ioctl(0, libc::TIOCSCTTY, 0))?;
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    drop(cmd);
    let pid = child.id() as i32;
    let mut pumps = vec![];
    let mut input: Option<File> = Some(if let Some(m) = master {
        pumps.push(pump(m.try_clone()?, w, false));
        m
    } else {
        pumps.push(pump(child.stdout.take().unwrap(), w.clone(), false));
        pumps.push(pump(child.stderr.take().unwrap(), w, true));
        File::from(std::os::fd::OwnedFd::from(child.stdin.take().unwrap()))
    });
    thread::spawn(move || {
        loop {
            match recv(&mut r) {
                Ok(Frame::Interrupt) => unsafe {
                    libc::kill(-pid, libc::SIGINT);
                },
                Ok(Frame::Size(rows, cols)) if tty => unsafe {
                    if let Some(f) = &input {
                        libc::ioctl(f.as_raw_fd(), libc::TIOCSWINSZ, &[rows, cols, 0, 0]);
                    }
                },
                Ok(Frame::Input(n)) => {
                    let Some(f) = &mut input else { break };
                    if std::io::copy(&mut r.by_ref().take(n.into()), f).ok() != Some(n.into()) {
                        break;
                    }
                }
                Ok(Frame::Data(b)) => {
                    if let Some(f) = &mut input {
                        let _ = f.write_all(&b);
                    }
                }
                Ok(Frame::Eof) => {
                    if tty {
                        if let Some(f) = &mut input {
                            let _ = f.write_all(&[4]);
                        }
                    } else {
                        input = None
                    }
                }
                Err(_) => {
                    unsafe {
                        libc::kill(-pid, libc::SIGHUP);
                    }
                    break;
                }
                _ => {}
            }
        }
    });
    let status = child.wait()?;
    for t in pumps {
        let _ = t.join();
    }
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or_default()))
}
fn serve(s: UnixStream, defaults: &Defaults) -> Result<()> {
    let mut r = BufReader::new(s.try_clone()?);
    let code = match recv(&mut r)? {
        Guest::Identity(h, n, online) => {
            identity(h, n, online)?;
            0
        }
        Guest::Routes(gateways) => {
            routes(gateways)?;
            0
        }
        Guest::Poweroff => {
            poweroff()?;
            0
        }
        Guest::Sync => {
            unsafe { libc::sync() };
            0
        }
        Guest::Metrics => {
            for p in [
                "/proc/meminfo",
                "/proc/pressure/memory",
                "/proc/pressure/io",
            ] {
                send(&s, &Frame::Data(fs::read(p)?))?
            }
            0
        }
        Guest::Run(job) => run(job, defaults, r, Arc::new(Mutex::new(s.try_clone()?)))?,
        Guest::Trim => {
            trim("/")?;
            0
        }
        Guest::TrimDisk => {
            trim_disk()?;
            0
        }
        Guest::Launch(job) => {
            if job.args.is_empty() && defaults.args.is_empty() {
                return send(&s, &Frame::Exit(0));
            }
            let mut cmd = command(&job, defaults)?;
            let mut child = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?;
            thread::spawn(move || {
                let _ = child.wait();
            });
            0
        }
        Guest::Systemd => {
            ensure!(
                fs::read_to_string("/proc/1/comm")?.trim() == "systemd",
                "systemd did not start"
            );
            0
        }
    };
    send(&s, &Frame::Exit(code))
}
fn poweroff() -> Result<()> {
    if std::process::id() != 1 {
        // The agent forks only when systemd takes over PID 1. Ask it to
        // start poweroff.target so units can run their normal stop jobs.
        // Use systemd's glibc SIGRTMIN (34), not the static agent's
        // musl SIGRTMIN (35), which would request a reboot instead.
        const SYSTEMD_POWEROFF: i32 = 34 + 4;
        unsafe { cvt(libc::kill(1, SYSTEMD_POWEROFF))? };
        return Ok(());
    }

    // As init we own all guest processes. Allow termination handlers to
    // finish before syncing, ignoring unreaped zombies and kernel threads.
    unsafe { libc::kill(-1, libc::SIGTERM) };
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(5) && user_tasks_running()? {
        thread::sleep(Duration::from_millis(25));
    }
    unsafe {
        libc::kill(-1, libc::SIGKILL);
        libc::sync();
        cvt(libc::reboot(libc::RB_POWER_OFF))?;
    }
    Ok(())
}

fn user_tasks_running() -> Result<bool> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .parse::<u32>()
            .is_ok_and(|pid| pid > 1)
            && fs::read_link(entry.path().join("exe")).is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

// BusyBox sends SIGTERM for reboot and SIGUSR2 for poweroff.
extern "C" fn shutdown(signal: libc::c_int) {
    unsafe {
        libc::sync();
        libc::reboot(if signal == libc::SIGTERM {
            libc::RB_AUTOBOOT
        } else {
            libc::RB_POWER_OFF
        });
    }
}

fn main() -> Result<()> {
    let (fd, initrd) = init()?;
    let defaults = Arc::new(if initrd {
        Defaults {
            env: vec![
                "PATH=/root/.nix-profile/bin:/bin".into(),
                "HOME=/root".into(),
                "USER=root".into(),
                "SHELL=/bin/sh".into(),
                "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt".into(),
            ],
            ..Defaults::default()
        }
    } else {
        match File::open("/.pasiv.json") {
            Ok(file) => serde_json::from_reader(file.take(4 << 20))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Defaults {
                env: vec![DEFAULT_PATH.into()],
                ..Defaults::default()
            },
            Err(e) => return Err(e.into()),
        }
    });
    if fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|a| a == "pasiv.systemd=1")
    {
        let pid = unsafe { cvt(libc::fork())? };
        if pid == 0 {
            unsafe {
                cvt(libc::setsid())?;
            }
        } else {
            let bin = [
                "/usr/lib/systemd/systemd",
                "/lib/systemd/systemd",
                "/sbin/init",
            ]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
            .context("systemd is missing")?;
            return Err(Command::new(bin).env("container", "pasiv").exec().into());
        }
    } else {
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = shutdown as *const () as libc::sighandler_t;
            for signal in [libc::SIGUSR2, libc::SIGTERM] {
                cvt(libc::sigaction(signal, &action, std::ptr::null_mut()))?;
            }
        }
    }
    loop {
        let c = unsafe {
            libc::accept4(
                fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if c < 0 {
            continue;
        }
        let s = unsafe { UnixStream::from_raw_fd(c) };
        let defaults = defaults.clone();
        thread::spawn(move || {
            if let Ok(peer) = s.try_clone()
                && let Err(e) = serve(peer, &defaults)
            {
                let _ = send(&s, &Frame::Error(e.to_string().into_bytes()));
                let _ = send(&s, &Frame::Exit(127));
            }
            let _ = s.shutdown(std::net::Shutdown::Both);
        });
    }
}

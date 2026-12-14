use anyhow::{Context, Result, ensure};
use pasiv::*;
use std::{
    fs,
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{net::UnixListener, process::CommandExt},
    },
    process::{Command, Stdio},
    thread,
};

fn vsock() -> Result<UnixListener> {
    unsafe {
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        ensure!(fd >= 0, "vsock unavailable");
        let l = UnixListener::from_raw_fd(fd);
        let mut addr: libc::sockaddr_vm = std::mem::zeroed();
        addr.svm_family = libc::AF_VSOCK as _;
        addr.svm_cid = u32::MAX;
        addr.svm_port = 5050;
        ensure!(
            libc::bind(
                fd,
                &addr as *const _ as _,
                std::mem::size_of_val(&addr) as _
            ) == 0
                && libc::listen(fd, 16) == 0,
            "vsock bind failed"
        );
        Ok(l)
    }
}
fn busy(args: &[&str]) -> Result<()> {
    ensure!(
        Command::new("/.pasiv/busybox")
            .args(args)
            .status()?
            .success(),
        "guest setup failed"
    );
    Ok(())
}
fn net(v: &[String]) -> Result<()> {
    let [ip, gw, v6, r] = v else {
        anyhow::bail!("missing network")
    };
    busy(&["ip", "link", "set", "lo", "up"])?;
    busy(&["ip", "link", "set", "eth0", "up"])?;
    busy(&["ip", "addr", "flush", "dev", "eth0", "scope", "global"])?;
    busy(&["ip", "addr", "add", &format!("{ip}/30"), "dev", "eth0"])?;
    busy(&[
        "ip",
        "-6",
        "addr",
        "add",
        &format!("{v6}/126"),
        "dev",
        "eth0",
    ])?;
    busy(&["ip", "route", "replace", "default", "via", gw])?;
    busy(&["ip", "-6", "route", "replace", "default", "via", r])
}
fn shell(mut s: std::os::unix::net::UnixStream, mut args: Vec<String>) -> Result<()> {
    if args.is_empty() {
        args.push("/bin/sh".into());
    }
    let (mut master, mut slave) = (0, 0);
    ensure!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        } == 0,
        "pty unavailable"
    );
    let mut m = unsafe { File::from_raw_fd(master) };
    let tty = unsafe { File::from_raw_fd(slave) };
    let mut c = Command::new(&args[0]);
    c.args(&args[1..])
        .env("TERM", "xterm-256color")
        .stdin(tty.try_clone()?)
        .stdout(tty.try_clone()?)
        .stderr(tty);
    unsafe {
        libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
        c.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = c.spawn()?;
    drop(c);
    send(&mut s, &true)?;
    let result = (|| -> Result<()> {
        loop {
            let f: Frame = receive(&mut s)?;
            let size = libc::winsize {
                ws_row: f.rows,
                ws_col: f.cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            unsafe {
                libc::ioctl(master, libc::TIOCSWINSZ, &size);
            }
            m.write_all(&f.input)?;
            let mut p = libc::pollfd {
                fd: m.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let mut buf = [0; 8192];
            let mut out = Output::default();
            if unsafe { libc::poll(&mut p, 1, 25) } > 0 {
                let n = m.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    out.exit = Some(child.wait()?.code().unwrap_or(128));
                } else {
                    out.output = buf[..n].to_vec();
                }
            }
            send(&mut s, &out)?;
            if out.exit.is_some() {
                return Ok(());
            }
        }
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}
fn accept(l: &UnixListener) -> Result<std::os::unix::net::UnixStream> {
    unsafe {
        let fd = libc::accept4(
            l.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(std::os::unix::net::UnixStream::from_raw_fd(fd))
    }
}
fn serve(mut l: UnixListener) -> Result<()> {
    loop {
        let mut s = accept(&l)?;
        let Ok(req) = receive::<Guest>(&mut s) else {
            continue;
        };
        match req {
            Guest::Quiesce => {
                drop(l);
                send(&mut s, &true)?;
                drop(s);
                let p = "/.pasiv/io/guest";
                let _ = fs::remove_file(p);
                while std::path::Path::new("/.pasiv/io/hold").exists() {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                l = UnixListener::bind(p)?;
            }
            Guest::MemoryPressure => {
                let psi = fs::read_to_string("/proc/pressure/memory")
                    .ok()
                    .and_then(|text| MemoryPsi::parse(&text));
                let _ = send(&mut s, &psi);
            }
            Guest::Ping => {
                let _ = send(&mut s, &true);
            }
            Guest::Sync => {
                unsafe { libc::sync() };
                let _ = send(&mut s, &true);
            }
            Guest::Network(v) => send(&mut s, &net(&v).is_ok())?,
            Guest::Shell(args) => {
                thread::spawn(move || {
                    let _ = shell(s, args);
                });
            }
            Guest::Boot(..) => send(&mut s, &false)?,
        }
    }
}
fn uid(name: &str, file: &str) -> Result<(u32, u32)> {
    let data = fs::read_to_string(file).unwrap_or_default();
    for line in data.lines() {
        let f: Vec<_> = line.split(':').collect();
        if f.len() > 3 && (name == f[0] || name == f[2]) {
            return Ok((f[2].parse()?, f[3].parse().unwrap_or(0)));
        }
    }
    Ok((name.parse().context("unknown user or group")?, 0))
}
fn main() -> Result<()> {
    let vm = std::env::args().nth(1).as_deref() != Some("uds");
    let l = if vm {
        for (kind, dir) in [
            ("proc", "/proc"),
            ("sysfs", "/sys"),
            ("devtmpfs", "/dev"),
            ("devpts", "/dev/pts"),
        ] {
            fs::create_dir_all(dir)?;
            busy(&["mount", "-t", kind, kind, dir])?;
        }
        vsock()?
    } else {
        let p = "/.pasiv/io/guest";
        let _ = fs::remove_file(p);
        UnixListener::bind(p)?
    };
    loop {
        let mut s = accept(&l)?;
        let Ok(req) = receive::<Guest>(&mut s) else {
            continue;
        };
        match req {
            Guest::Network(v) => send(&mut s, &net(&v).is_ok())?,
            Guest::Boot(w, system) => {
                if system {
                    ensure!(
                        std::path::Path::new("/sbin/init").exists(),
                        "image lacks init"
                    );
                    let pid = unsafe { libc::fork() };
                    ensure!(pid >= 0, "fork failed");
                    if pid == 0 {
                        drop(s);
                        // Let PID 1 take over before reporting a ready system.
                        for _ in 0..200 {
                            if std::path::Path::new("/run/systemd/private").exists()
                                && Command::new("/usr/bin/systemctl")
                                    .args(["is-active", "--quiet", "basic.target"])
                                    .status()
                                    .is_ok_and(|s| s.success())
                            {
                                return serve(l);
                            }
                            thread::sleep(std::time::Duration::from_millis(50));
                        }
                        anyhow::bail!("systemd failed to reach basic.target");
                    }
                    send(&mut s, &true)?;
                    return Err(Command::new("/sbin/init").exec().into());
                }
                let mut child = None;
                if let Some(program) = w.args.first() {
                    let mut c = Command::new(program);
                    c.args(&w.args[1..]).stdin(Stdio::null());
                    for env in w.env {
                        if let Some((k, v)) = env.split_once('=') {
                            c.env(k, v);
                        }
                    }
                    if !w.cwd.is_empty() {
                        c.current_dir(w.cwd);
                    }
                    if !w.user.is_empty() {
                        let mut parts = w.user.split(':');
                        let (u, mut g) = uid(parts.next().unwrap(), "/etc/passwd")?;
                        if let Some(group) = parts.next() {
                            g = uid(group, "/etc/group")?.0;
                        }
                        c.gid(g).uid(u);
                    }
                    child = Some(c.spawn()?);
                }
                send(&mut s, &true)?;
                drop(s);
                if let Some(mut c) = child {
                    thread::spawn(move || {
                        let _ = c.wait();
                    });
                }
                return serve(l);
            }
            _ => send(&mut s, &false)?,
        }
    }
}

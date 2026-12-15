//! Run serially on a disposable host with a running daemon and PASIV_TOKEN.
use rand::{Rng, SeedableRng, rngs::StdRng};
use serde_json::Value;
use std::{
    io::Write,
    process::{Command, Output, Stdio},
    thread,
    time::Instant,
};
const BACKENDS: [&str; 3] = ["gvisor", "firecracker", "cloud-hypervisor"];
fn cli() -> Command {
    let mut cmd = Command::new("timeout");
    cmd.args(["90", env!("CARGO_BIN_EXE_pasiv")]);
    cmd
}
fn run(args: &[&str]) -> Output {
    cli().args(args).output().unwrap()
}
fn ok(args: &[&str]) -> String {
    let r = run(args);
    assert!(
        r.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    String::from_utf8(r.stdout).unwrap().trim().to_owned()
}
fn json(args: &[&str]) -> Value {
    serde_json::from_str(&ok(args)).unwrap()
}
fn shell(name: &str, script: &str) -> String {
    ok(&["exec", name, "--", "/bin/sh", "-ec", script])
}
fn race(a: &[&str], b: &[&str]) -> (Output, Output) {
    let barrier = std::sync::Barrier::new(2);
    let clock = Instant::now();
    let timed = |args: &[&str]| {
        barrier.wait();
        let start = clock.elapsed();
        let out = run(args);
        eprintln!("{args:?} {start:?}..{:?} {}", clock.elapsed(), out.status);
        out
    };
    thread::scope(|s| {
        let x = s.spawn(|| timed(a));
        let y = timed(b);
        (x.join().unwrap(), y)
    })
}

fn check_runsc_unit(instance: &Value) {
    let unit = format!("pasiv-{}.service", instance["id"].as_str().unwrap());
    let output = Command::new("systemctl")
        .args([
            "show",
            &unit,
            "-p",
            "NoNewPrivileges,ProtectSystem,PrivateDevices,TemporaryFileSystem",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{unit}: {output:?}");
    let properties = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "PrivateDevices=yes",
    ] {
        assert!(
            properties.lines().any(|line| line == expected),
            "{unit}: {properties}"
        );
    }
    assert!(
        properties.contains("TemporaryFileSystem=/"),
        "{unit}: {properties}"
    );
}

#[test]
#[ignore]
fn lifecycle_and_branches() {
    for backend in BACKENDS {
        let source = json(&[
            "start",
            "source",
            "--backend",
            backend,
            "--",
            "sh",
            "-c",
            r#"
              secret=$(od -An -N16 -tx1 /dev/urandom)
              while true; do
                if test -e /tmp/request; then
                    rm /tmp/request
                    echo "$secret" >/tmp/temp
                    mv /tmp/temp /tmp/response
                fi
                sleep .1
              done"#,
        ]);
        assert_eq!(source["raw"], backend != "gvisor");
        if backend == "gvisor" {
            check_runsc_unit(&source);
        }
        shell("source", "echo before >/root/value; sync");
        let challenge = |name| {
            shell(
                name,
                "touch /tmp/request; while ! test -s /tmp/response; do sleep .02; done; cat /tmp/response; rm /tmp/response",
            )
        };
        let secret = challenge("source");
        assert!(!secret.is_empty());
        let (disk, live) = race(
            &["snapshot", "source", "disk"],
            &["snapshot", "source", "live", "--mode", "memory-disk"],
        );
        assert!(
            disk.status.success() && live.status.success(),
            "{disk:?} {live:?}"
        );
        shell("source", "echo after >/root/value");
        let (x, y) = race(
            &["restore", "live", "--name", "x"],
            &["restore", "live", "--name", "y"],
        );
        assert!(x.status.success() && y.status.success(), "{x:?} {y:?}");
        let a = json(&["inspect", "x"]);
        let b = json(&["inspect", "y"]);
        if backend == "gvisor" {
            check_runsc_unit(&a);
        }
        for k in ["id", "ipv4", "ipv6"] {
            assert_ne!(a[k], b[k]);
            assert_ne!(a[k], source[k]);
            assert_ne!(b[k], source[k]);
        }
        assert_eq!(challenge("x"), secret);
        assert_eq!(challenge("y"), secret);
        shell("x", "echo changed >/root/value");
        assert_eq!(shell("y", "cat /root/value"), "before");
        assert_eq!(shell("source", "cat /root/value"), "after");
        ok(&["delete", "source", "y", "x"]);
        ok(&["restore", "disk", "--name", "fresh"]);
        assert_eq!(shell("fresh", "cat /root/value"), "before");
        assert_ne!(challenge("fresh"), secret);
        ok(&["delete", "disk", "live", "fresh"]);
    }
}

#[test]
#[ignore]
fn shell_exit_and_disk_handoff() {
    for backend in BACKENDS {
        let mut c = cli();
        c.args(["launch", "owner", "--backend", backend]);
        if backend != "gvisor" {
            c.args(["--mode", "system", "--image", "system"]);
        }
        let mut child = c.stdin(Stdio::piped()).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"echo persisted >/root/file; exit\n")
            .unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(json(&["inspect", "owner"])["running"], false);
        if backend != "gvisor" {
            let (left, right) = race(
                &[
                    "start",
                    "left",
                    "--backend",
                    "firecracker",
                    "--disk",
                    "owner:root",
                ],
                &[
                    "start",
                    "right",
                    "--backend",
                    "cloud-hypervisor",
                    "--disk",
                    "owner:root",
                ],
            );
            assert_ne!(left.status.success(), right.status.success());
            let helper = if left.status.success() {
                "left"
            } else {
                "right"
            };
            assert!(!run(&["start", "owner"]).status.success());
            shell(
                helper,
                "mount /dev/vdb /mnt; grep persisted /mnt/root/file; echo updated >/mnt/root/file; umount /mnt",
            );
            ok(&["delete", helper]);
        }
        ok(&["start", "owner"]);
        assert_eq!(
            shell("owner", "cat /root/file"),
            if backend == "gvisor" {
                "persisted"
            } else {
                "updated"
            }
        );
        if backend != "gvisor" {
            assert!(shell("owner", "readlink /proc/1/exe").ends_with("/systemd"));
        }
        ok(&["delete", "owner"]);
    }
}

#[test]
#[ignore]
fn seeded_races() {
    let seed = std::env::var("PASIV_SEED")
        .ok()
        .map(|s| s.parse().unwrap())
        .unwrap_or(824);
    let mut rng = StdRng::seed_from_u64(seed);
    for i in 0..6 {
        let backend = BACKENDS[i % 3];
        eprintln!("seed={seed} step={i} backend={backend}");
        let launch = ["start", "race", "--backend", backend];
        let (a, b) = race(&launch, &launch);
        assert_ne!(a.status.success(), b.status.success());
        if backend != "gvisor" && rng.gen_bool(0.5) {
            ok(&["stop", "race"]);
            let (owner, borrower) = race(
                &["start", "race"],
                &[
                    "start",
                    "borrower",
                    "--disk",
                    "race:root",
                    "--backend",
                    backend,
                ],
            );
            assert_ne!(owner.status.success(), borrower.status.success());
            if borrower.status.success() {
                ok(&["delete", "borrower"]);
                ok(&["start", "race"]);
            }
        }
        let n = rng.r#gen::<u32>();
        shell("race", &format!("echo {n} >/root/check; sync"));
        let mode = if rng.gen_bool(0.5) {
            "memory-disk"
        } else {
            "disk"
        };
        let (snap, del) = race(
            &["snapshot", "race", "point", "--mode", mode],
            &["delete", "race"],
        );
        assert!(del.status.success());
        if snap.status.success() {
            ok(&["restore", "point", "--name", "branch"]);
            assert_eq!(shell("branch", "cat /root/check"), n.to_string());
            ok(&["delete", "branch", "point"]);
        } else {
            assert!(String::from_utf8_lossy(&snap.stderr).contains("unknown instance"));
            assert!(!run(&["inspect", "point"]).status.success());
        }
    }
}

#[test]
#[ignore]
fn failed_launch_rolls_back() {
    for b in BACKENDS {
        assert!(
            !run(&["start", "retry", "--backend", b, "--", "/missing-program"])
                .status
                .success()
        );
        assert!(!run(&["inspect", "retry"]).status.success());
        ok(&["start", "retry", "--backend", b]);
        ok(&["delete", "retry"]);
    }
}

#[test]
#[ignore]
fn benchmark() {
    let n = std::env::var("PASIV_RUNS")
        .ok()
        .map(|s| s.parse().unwrap())
        .unwrap_or(10usize);
    assert!(n > 0);
    let used = || {
        json(&["usage", "--sync"])["host_used_bytes"]
            .as_i64()
            .unwrap()
    };
    for b in BACKENDS {
        for mode in ["disk", "memory-disk"] {
            let mut times = [vec![], vec![], vec![]];
            let mut bytes = vec![];
            for _ in 0..n {
                let baseline = used();
                let start = Instant::now();
                ok(&["start", "bench", "--backend", b]);
                times[0].push(start.elapsed().as_millis());
                bytes.push(used() - baseline);
                let start = Instant::now();
                ok(&["snapshot", "bench", "snap", "--mode", mode]);
                times[1].push(start.elapsed().as_millis());
                let start = Instant::now();
                ok(&["restore", "snap", "--name", "copy"]);
                times[2].push(start.elapsed().as_millis());
                ok(&["delete", "bench", "copy", "snap"]);
            }
            bytes.sort();
            eprintln!("{b} {mode} n={n} median host delta={} bytes", bytes[n / 2]);
            for (name, mut t) in ["start", "snapshot", "restore"].into_iter().zip(times) {
                t.sort();
                eprintln!(
                    "{name} p50={}ms p95={}ms",
                    t[(n - 1) / 2],
                    t[(n * 95).div_ceil(100) - 1]
                );
            }
        }
    }
}

#[test]
#[ignore]
fn routing_and_peer_isolation() {
    // Controlled echo listeners in our own guests. Test the positive local path
    // before checking that no peer can deliver a message to any listener.
    let listener = r#"
import socket as s, selectors
sel=selectors.DefaultSelector()
for family,addr in [(s.AF_INET,'0.0.0.0'),(s.AF_INET6,'::')]:
 for kind in (s.SOCK_STREAM,s.SOCK_DGRAM):
  x=s.socket(family,kind)
  if family==s.AF_INET6: x.setsockopt(s.IPPROTO_IPV6,s.IPV6_V6ONLY,1)
  x.bind((addr,24680))
  if kind==s.SOCK_STREAM: x.listen()
  sel.register(x,selectors.EVENT_READ)
while True:
 for key,_ in sel.select():
  x=key.fileobj
  if x.type==s.SOCK_STREAM:
   c,addr=x.accept()
   with c: data=c.recv(32); c.sendall(data)
  else:
   data,addr=x.recvfrom(32); x.sendto(data,addr)
  if data==b'peer': open('/tmp/delivered','w').close()
"#;
    let probe = r#"
import socket as s,sys
for host in sys.argv[1:]:
 local=host in ('127.0.0.1','::1')
 for kind in (s.SOCK_STREAM,s.SOCK_DGRAM):
  with s.socket(s.AF_INET6 if ':' in host else s.AF_INET,kind) as x:
   x.settimeout(.3)
   try:
    x.connect((host,24680)); x.sendall(b'local' if local else b'peer')
    assert x.recv(32)==b'local' and local
   except OSError:
    if local: raise
"#;
    let mut guests = vec![];
    for b in BACKENDS {
        let v = json(&[
            "start",
            b,
            "--backend",
            b,
            "--image",
            "nettest",
            "--",
            "/usr/local/bin/python3",
            "-c",
            listener,
        ]);
        guests.push(v);
    }
    for g in &guests {
        let name = g["name"].as_str().unwrap();
        let mut args = vec![
            "exec",
            name,
            "--",
            "/usr/local/bin/python3",
            "-c",
            probe,
            "127.0.0.1",
            "::1",
        ];
        for other in &guests {
            if other != g {
                args.extend([
                    other["ipv4"].as_str().unwrap(),
                    other["ipv6"].as_str().unwrap(),
                ]);
            }
        }
        ok(&args);
    }
    for b in BACKENDS {
        shell(b, "test ! -e /tmp/delivered");
        ok(&["delete", b]);
    }
}

#[test]
#[ignore]
fn image_round_trip_and_usage() {
    let original = json(&["image", "list"])["images"]["public/default"].clone();
    let archive = tempfile::NamedTempFile::new().unwrap();
    assert!(
        cli()
            .args(["image", "export", "public/default"])
            .stdout(archive.reopen().unwrap())
            .status()
            .unwrap()
            .success()
    );
    let result = cli()
        .args(["image", "import", "-", "--name", "roundtrip"])
        .stdin(archive.reopen().unwrap())
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["digest"],
        original
    );
    archive.as_file().set_len(512).unwrap();
    assert!(
        !run(&[
            "image",
            "import",
            archive.path().to_str().unwrap(),
            "--name",
            "roundtrip"
        ])
        .status
        .success()
    );
    let one = json(&["start", "one", "--image", "roundtrip"]);
    assert_eq!(one["digest"], original);
    ok(&["start", "two", "--image", "roundtrip"]);
    let used = || {
        json(&["usage", "--sync"])["host_used_bytes"]
            .as_i64()
            .unwrap()
    };
    let before = used();
    shell(
        "one",
        "dd if=/dev/urandom of=/root/blob bs=1M count=32 2>/dev/null; sync",
    );
    let delta = used() - before;
    assert!(
        (24 << 20..48 << 20).contains(&delta),
        "unexpected host delta {delta}"
    );
    shell("two", "test ! -e /root/blob");
    ok(&["delete", "one", "two"]);
}

#[test]
#[ignore]
fn snapshot_during_atomic_writes() {
    let writer = r#"test ! -e /tmp/current || exit 0; i=0; while true; do i=$((i+1)); echo "$i $i" >/tmp/temp; mv /tmp/temp /tmp/current; sleep 0.05; done"#;
    for b in BACKENDS {
        ok(&["start", "writer", "--backend", b, "--", "sh", "-c", writer]);
        let read = || {
            shell(
                "writer",
                "while ! test -s /tmp/current; do sleep .01; done; cut -d' ' -f1 /tmp/current",
            )
            .parse::<u64>()
            .unwrap()
        };
        let before = read();
        let (x, y) = race(
            &["snapshot", "writer", "first"],
            &["snapshot", "writer", "second", "--mode", "memory-disk"],
        );
        assert!(x.status.success() && y.status.success(), "{x:?} {y:?}");
        let after = read();
        for name in ["first", "second"] {
            ok(&["restore", name, "--name", "reader"]);
            let pair = shell("reader", "cat /tmp/current");
            let fields: Vec<_> = pair.split_whitespace().collect();
            assert_eq!(fields.len(), 2);
            assert_eq!(fields[0], fields[1]);
            let value = fields[0].parse::<u64>().unwrap();
            assert!(value >= before);
            if name == "first" {
                assert!(value <= after);
            }
            ok(&["delete", "reader"]);
        }
        assert!(after >= before);
        ok(&["delete", "writer", "first", "second"]);
    }
}

#[test]
#[ignore]
fn benchmark_contention() {
    let n = std::env::var("PASIV_RUNS")
        .ok()
        .map(|s| s.parse().unwrap())
        .unwrap_or(5usize);
    assert!(n > 0);
    let archive = tempfile::NamedTempFile::new().unwrap();
    assert!(
        cli()
            .args(["image", "export", "public/default"])
            .stdout(archive.reopen().unwrap())
            .status()
            .unwrap()
            .success()
    );
    for phase in ["idle", "burst", "import"] {
        let mut times = vec![];
        for _ in 0..n {
            let mut other = match phase {
                "burst" => Some(
                    cli()
                        .args(["start", "other"])
                        .stdout(Stdio::null())
                        .spawn()
                        .unwrap(),
                ),
                "import" => Some(
                    cli()
                        .args([
                            "image",
                            "import",
                            archive.path().to_str().unwrap(),
                            "--name",
                            "load",
                        ])
                        .stdout(Stdio::null())
                        .spawn()
                        .unwrap(),
                ),
                _ => None,
            };
            if phase == "import" {
                thread::sleep(std::time::Duration::from_millis(100));
            }
            let t = Instant::now();
            ok(&["start", "timed"]);
            times.push(t.elapsed().as_millis());
            if let Some(ref mut c) = other {
                if phase == "import" {
                    assert!(c.try_wait().unwrap().is_none(), "no overlap with import");
                }
                assert!(c.wait().unwrap().success());
            }
            if phase == "burst" {
                ok(&["delete", "other"]);
            }
            ok(&["delete", "timed"]);
        }
        times.sort();
        eprintln!(
            "gvisor {phase} n={n} start p95={}ms",
            times[(n * 95).div_ceil(100) - 1]
        );
    }
}

#[test]
#[ignore]
fn rootfs_discard_returns_host_space() {
    let used = || {
        json(&["usage", "--sync"])["host_used_bytes"]
            .as_i64()
            .unwrap()
    };
    for backend in BACKENDS {
        ok(&[
            "start",
            "trim",
            "--backend",
            backend,
            "--",
            "/bin/sleep",
            "600",
        ]);
        let before = used();
        shell(
            "trim",
            "dd if=/dev/urandom of=/root/blob bs=1M count=64 2>/dev/null; sync",
        );
        let written = used();
        shell("trim", "rm /root/blob; sync");
        // ext4 can finish issuing discards after sync returns.
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let mut after = used();
        while written - after < 48 << 20 && Instant::now() < deadline {
            thread::sleep(std::time::Duration::from_millis(100));
            after = used();
        }
        eprintln!("{backend} host bytes {before} -> {written} -> {after}");
        ok(&["delete", "trim"]);
        // Allow for journal and CoW metadata on the dedicated test store.
        assert!(
            written - before >= 48 << 20 && written - after >= 48 << 20,
            "{backend} failed to allocate or reclaim the file"
        );
    }
}

#[test]
#[ignore]
fn resource_limits() {
    for backend in BACKENDS {
        let start = json(&[
            "start",
            "sized",
            "--backend",
            backend,
            "--memory",
            "512M",
            "--cpus",
            "2",
            "--",
            "/bin/sleep",
            "600",
        ]);
        assert_eq!(start["memory_mib"], 512);
        assert_eq!(start["cpus"], 2);
        let deadline = Instant::now() + std::time::Duration::from_secs(6);
        loop {
            let psi = &json(&["inspect", "sized"])["memory_psi"];
            if let (Some(some), Some(full)) = (psi["some"].as_f64(), psi["full"].as_f64()) {
                assert!(0.0 <= full && full <= some && some <= 100.0);
                break;
            }
            assert!(Instant::now() < deadline, "missing {backend} PSI");
            thread::sleep(std::time::Duration::from_millis(200));
        }
        if backend != "gvisor" {
            // Virtio feature bit 5 is VIRTIO_BALLOON_F_REPORTING.
            shell(
                "sized",
                r#"test "$(grep -c ^processor /proc/cpuinfo)" = 2
                grep -q '^.....1' /sys/bus/virtio/drivers/virtio_balloon/virtio*/features
                grep -q ' / ext4 .*discard' /proc/mounts"#,
            );
        }
        assert!(!run(&["start", "sized", "--cpus", "1"]).status.success());
        ok(&["snapshot", "sized", "ram", "--mode", "memory-disk"]);
        ok(&["snapshot", "sized", "disk"]);
        ok(&["stop", "sized"]);
        for (flag, value) in [("--cpus", "1"), ("--memory", "1G")] {
            assert!(
                !run(&["restore", "ram", "--name", "copy", flag, value])
                    .status
                    .success()
            );
        }
        let restored = json(&["restore", "ram", "--name", "copy"]);
        assert_eq!(restored["cpus"], 2);
        assert_eq!(restored["memory_mib"], 512);
        ok(&["delete", "copy"]);
        for mut args in [
            vec!["start", "sized"],
            vec!["restore", "disk", "--name", "copy"],
        ] {
            args.extend(["--cpus", "1", "--memory", "1G"]);
            let resized = json(&args);
            assert_eq!(resized["cpus"], 1);
            assert_eq!(resized["memory_mib"], 1024);
        }
        ok(&["stop", "sized"]);
        let restarted = json(&["start", "sized"]);
        assert_eq!(restarted["memory_mib"], 1024);
        assert_eq!(restarted["cpus"], 1);
        ok(&["delete", "sized", "copy", "ram", "disk"]);
    }
}

#[test]
#[ignore]
fn shared_snapshot_pages() {
    for backend in ["firecracker", "cloud-hypervisor"] {
        ok(&[
            "start",
            "origin",
            "--backend",
            backend,
            "--memory",
            "512M",
            "--",
            "sh",
            "-c",
            r#"value=original
               while true; do
                 if test -f /tmp/request; then
                   if test -f /tmp/change; then value=changed; rm /tmp/change; fi
                   rm /tmp/request
                   echo "$value" >/tmp/temp
                   mv /tmp/temp /tmp/response
                 fi
                 sleep .05
               done"#,
        ]);
        let read = |name| {
            shell(
                name,
                "touch /tmp/request; while ! test -s /tmp/response; do sleep .02; done; cat /tmp/response; rm /tmp/response",
            )
        };
        assert_eq!(read("origin"), "original");
        ok(&["snapshot", "origin", "base", "--mode", "memory-disk"]);
        ok(&["delete", "origin"]);
        ok(&["restore", "base", "--name", "a"]);
        ok(&["restore", "base", "--name", "b"]);
        ok(&["delete", "base"]);
        for name in ["a", "b"] {
            let vm = json(&["inspect", name]);
            let stats = &vm["snapshot_memory"];
            assert!(stats["shared_clean_kib"].as_u64().unwrap() > 0, "{vm}");
            assert!(stats["private_dirty_kib"].as_u64().unwrap() > 0, "{vm}");
        }
        shell("a", "touch /tmp/change");
        assert_eq!(read("a"), "changed");
        assert_eq!(read("b"), "original");
        ok(&["snapshot", "a", "branch", "--mode", "memory-disk"]);
        ok(&["delete", "a", "b"]);
        ok(&["restore", "branch", "--name", "child"]);
        assert_eq!(read("child"), "changed");
        ok(&["delete", "child", "branch"]);
    }
}

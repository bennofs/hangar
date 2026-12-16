"""Destructive fault scenarios confined to new, bounded test filesystems."""
import contextlib
import errno
import hashlib
import json
import sqlite3
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess as sp
import tempfile


MIB = 1 << 20
PHASES = ("catalog.begin", "catalog.write", "catalog.commit", "catalog.durable")


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def command(*args):
    sp.run(args, check=True, timeout=60)


def format_image(image, mib):
    with image.open("xb") as file:
        os.posix_fallocate(file.fileno(), 0, mib * MIB)
    command("mkfs.btrfs", "-q", "-K", image)


@contextlib.contextmanager
def mounted(image, target):
    target.mkdir(exist_ok=True)
    command("mount", "-t", "btrfs", "-o", "loop,nodiscard", image, target)
    try:
        yield
    finally:
        command("umount", target)


@contextlib.contextmanager
def disposable():
    # Keep the backing file outside /run and preallocate it before any writes.
    # No caller-supplied path is ever formatted, mounted or filled.
    require(shutil.disk_usage("/var/tmp").free >= 4 << 30, "need 4 GiB free under /var/tmp")
    base = Path(tempfile.mkdtemp(prefix="pasiv-storage-", dir="/var/tmp"))
    root = base / "volume"
    try:
        image = base / "test.img"
        format_image(image, 1536)
        with mounted(image, root):
            yield root
    finally:
        # Never recursively remove a still-mounted volume.
        if not root.is_mount():
            shutil.rmtree(base)
        else:
            print("retained test mount", root, flush=True)


@contextlib.contextmanager
def exhausted(root):
    require(root.is_mount() and os.statvfs(root).f_blocks * os.statvfs(root).f_frsize <= 1536 * MIB,
            "refusing to fill anything except the disposable test volume")
    filler = root / "filler"
    try:
        with filler.open("xb") as f:
            offset = 0
            for chunk in (64 * MIB, 4 * MIB, MIB, 65536, 4096):
                while offset < 1536 * MIB:
                    try:
                        os.posix_fallocate(f.fileno(), offset, chunk)
                    except OSError as e:
                        if e.errno != errno.ENOSPC:
                            raise
                        break
                    offset += chunk
            require(0 < offset < 1536 * MIB, "did not reach ENOSPC")
            print("Btrfs ENOSPC after reserving", offset, "bytes", flush=True)
            yield
    finally:
        filler.unlink(missing_ok=True)
        command("sync", "-f", root)


def catalog(s):
    with contextlib.closing(sqlite3.connect(s.db / "catalog.sqlite")) as conn:
        require(conn.execute("PRAGMA integrity_check").fetchone() == ("ok",), "bad database")
        require(not conn.execute("PRAGMA foreign_key_check").fetchall(), "broken references")
        db = {"images": {}, "vms": {}, "keys": dict(conn.execute("SELECT hash, scope FROM keys")),
              "public": conn.execute("SELECT global_image FROM defaults").fetchone()[0],
              "scopes": {k: {"default": v} for k, v in conn.execute("SELECT name, default_image FROM scopes")}}
        for key, kind, settings, public, fs in conn.execute(
                "SELECT id, kind, settings, public, filesystem FROM instances"):
            entry = json.loads(settings)
            if kind == "image":
                entry.update(public=public, fs=fs, shares=[])
            db[kind + "s"][key] = entry
        for key, scope in conn.execute("SELECT image, scope FROM shares"):
            db["images"][key]["shares"].append(scope)
    return db


def memory_images(db):
    return {key for key, image in db["images"].items() if image["resume"]}


def audit(s, label):
    """Check durable references independently of the broker's in-memory view."""
    db = catalog(s)
    def check(ok, reason):
        s.check(ok, f"{label}: {reason}")
    expected = set()
    for table in ("images", "vms"):
        for key, entry in db[table].items():
            require(re.fullmatch("[0-9a-f]{24}", key), "invalid catalog ID")
            check(key == entry["id"] and key not in expected, f"invalid {table} ID {key}")
            expected.add(key)
            check(entry["scope"] in db["scopes"], f"missing owner for {key}")
            disk = s.db / key / "disk"
            check(disk.is_file() and disk.stat().st_size > 0, f"missing disk {key}")
            if table == "images":
                if entry["fs"] is None and entry["digest"]:
                    if disk.is_file():
                        digest = "sha256:" + hashlib.sha256(disk.read_bytes()).hexdigest()
                        check(entry["digest"] == digest, f"changed raw image {key}")
                check(all(scope in db["scopes"] for scope in entry["shares"]), "missing share")
            if table == "images" and entry["resume"]:
                state = disk.parent / "state"
                files = list(state.iterdir()) if state.is_dir() else []
                check(bool(files) and all(f.is_file() and f.stat().st_size and
                                          not f.stat().st_mode & 0o222 for f in files),
                      f"missing or mutable snapshot backing {key}")
    actual = {p.name for p in s.db.iterdir() if re.fullmatch("[0-9a-f]{24}", p.name)}
    check(actual == expected, f"storage directory mismatch {actual ^ expected}")
    check(db["public"] is None or db["images"].get(db["public"], {}).get("public"),
          "missing public default")
    for scope in db["scopes"].values():
        check(scope["default"] is None or scope["default"] in db["images"], "dangling default")
    check(all(scope in db["scopes"] for scope in db["keys"].values()), "dangling key")
    attached = set()
    for key, vm in db["vms"].items():
        check(not vm["pending"], f"unrecovered VM {key}")
        donor = vm["attached"]
        if donor:
            other = db["vms"].get(donor)
            check(other and not other["running"] and other["scope"] == vm["scope"]
                  and donor != key and donor not in attached, f"invalid attachment {key}")
            attached.add(donor)
    for table, cmd in (("images", ("ls", "image", "--json")), ("vms", ("ls", "vm", "--json"))):
        rows = json.loads(s.run(*cmd))
        if table == "images":
            check({i["id"] for i in rows if i["memory_snapshot"]} ==
                  memory_images(db), "memory image mismatch")
        check({i["id"]: i["name"] for i in rows} ==
              {k: v["name"] for k, v in db[table].items()}, f"live and durable {table} differ")
    return db


def inject(s, phase, action, *cmd):
    print("inject", phase, action, *cmd, flush=True)
    hit = s.control / "hit"
    hit.unlink(missing_ok=True)
    requested = f"{phase} {action}"
    armed = s.control / "armed"
    armed.write_text(requested)
    try:
        result = s.cli(*cmd)
    finally:
        armed.unlink(missing_ok=True)
    require(hit.is_file() and hit.read_text() == requested, f"missed {requested}: {result}")
    require(result.returncode != 0, f"unexpected success at {requested}")
    if action == "kill":
        require(s.proc.wait(timeout=5) == -signal.SIGKILL, "expected broker death")
    else:
        code = errno.EIO if action == "eio" else errno.ENOSPC
        require(f"os error {code}" in result.stderr, f"wrong failure: {result}")
    return f"{phase}/{action}"


def start(s, db):
    s.db = db
    s.env["PASIV_ROOT"] = str(db)
    s.boot()
    ready = s.control / "ready"
    require(ready.exists() and ready.read_text() == str(s.proc.pid),
            "storage tests require ./build .#fault-injection")


def stage_disk(s, name, data):
    # Arm the catalog fault only after the CLI's build VM has finished.
    result = sp.run([s.binary, "run", "builder", "--initrd", "--blank", str(len(data)),
                     "--", "pasiv-import", "raw"], input=data, capture_output=True,
                    env=s.env, user=65534, group=65534, extra_groups=[], timeout=30)
    require(result.returncode == 0, result.stderr)
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    require(json.loads(result.stdout)["digest"] == digest, "staged disk mismatch")
    return ("capture", name, "--from", "builder", "--replace", "--digest", digest)


def baseline(s):
    src = s.client / "input"
    src.write_bytes(b"A" * 65536)
    old = json.loads(s.run("import", "base", src, "--raw", "--public"))["id"]
    s.run("scope", "default-image", old)
    return old, (*stage_disk(s, "base", b"B" * 65536), "--public")


def catalog_cases(s, root):
    cases = [(phase, mode, op) for phase in PHASES for mode in ("kill", "eio", "enospc")
             for op in ("replace", "delete")]
    s.rng.shuffle(cases)
    for phase, action, op in cases:
        with tempfile.TemporaryDirectory(dir=root) as db:
            try:
                start(s, Path(db))
                old, replace = baseline(s)
                cmd = replace if op == "replace" else ("rm", old)
                label = f"{op} " + inject(s, phase, action, *cmd)
                if action != "kill":
                    audit(s, label + " before restart")
                s.boot()
                state = audit(s, label + " recovered")
                published = phase == "catalog.durable"
                images = state["images"]
                if op == "replace":
                    s.check(old in images and len(images) == 1 + published
                            and images[old]["name"] == ("" if published else "base"),
                            f"{label}: replacement phase mismatch")
                    s.check(state["public"] == old, f"{label}: changed public pin")
                else:
                    s.check((old not in images) == published, f"{label}: delete phase mismatch")
                if not published:
                    s.run(*cmd)
                    audit(s, label + " retry")
                elif op == "delete":
                    again = s.cli(*cmd)
                    s.check(again.returncode == 1 and "not found" in again.stderr,
                            f"{label}: duplicate delete")
                else:
                    s.export(old, b"A" * 65536)
                    s.run(*replace)
                    s.export("base", b"B" * 65536)
                    audit(s, label + " repeated replacement")
            finally:
                s.stop()


def random_crashes(s, root, steps):
    """Keep one catalog across crashes, using names independent of generated IDs."""
    with tempfile.TemporaryDirectory(dir=root) as db:
        try:
            start(s, Path(db))
            expected = {}
            for i in range(steps):
                phase = s.rng.choice(PHASES)
                name = s.rng.choice(("a", "b", "c"))
                delete = name in expected and s.rng.choice([True, False])
                if delete:
                    cmd = ("rm", name)
                else:
                    data = s.rng.randbytes(s.rng.choice((512, 65536, 66048)))
                    cmd = stage_disk(s, name, data)
                print("storage step", i, flush=True)
                before = catalog(s)
                label = inject(s, phase, "kill", *cmd)
                s.boot()
                recovered = audit(s, label)
                if phase != "catalog.durable":
                    require(before == recovered, f"{label}: pre-commit crash mutated catalog")
                    s.run(*cmd)
                if delete:
                    del expected[name]
                else:
                    expected[name] = data
                    s.run("rm", "builder")
                state = audit(s, f"{label} step {i}")
                names = [item["name"] for item in state["images"].values() if item["name"]]
                require(sorted(names) == sorted(expected), "wrong live image names")
                for ref, content in expected.items():
                    s.export(ref, content)
        finally:
            s.stop()


def power_cases(s, root):
    # Reflink the inner loop device's backing file, not its mounted files.
    # This captures submitted block writes without syncing the inner Btrfs.
    # Unmount writes go to the original and cannot change the captured image.
    for phase in ("catalog.commit", "catalog.durable"):
        d = Path(tempfile.mkdtemp(dir=root))
        image, cut, mount = d / "inner", d / "cut", d / "mount"
        try:
            format_image(image, 256)
            with mounted(image, mount):
                try:
                    start(s, mount / "db")
                    old, replace = baseline(s)
                    command("sync", "-f", mount)
                    inject(s, phase, "kill", *replace)
                    command("cp", "--reflink=always", image, cut)
                finally:
                    s.stop()
            with mounted(cut, mount):
                try:
                    start(s, mount / "db")
                    db = audit(s, "power cut " + phase)
                    images = db["images"]
                    current = [k for k, v in images.items() if v["name"] == "base"]
                    require(len(current) == 1 and old in images, "incomplete power-cut recovery")
                    changed = current[0] != old
                    s.check(changed == (phase == "catalog.durable"),
                            f"unexpected recovered image at {phase}")
                    s.export("base", (b"B" if changed else b"A") * 65536)
                    s.export(old, b"A" * 65536)
                    if not changed:
                        s.run(*replace)
                        s.export("base", b"B" * 65536)
                finally:
                    s.stop()
        finally:
            if not mount.is_mount():
                shutil.rmtree(d)


def live(s, label):
    try:
        result = s.cli("exec", "source", "cat", "/proof", "/run/proof", timeout=3)
        ok = result.returncode == 0 and result.stdout == "disk\nram\n"
    except sp.TimeoutExpired:
        ok = False
    s.check(ok, f"{label}: source unavailable or lost its disk/tmpfs marker")


def snapshot_retry(s, label):
    s.boot()
    db = audit(s, label)
    live(s, label + " recovered")
    require(not memory_images(db), f"{label}: partial snapshot published")
    s.run("capture", "saved", "--from", "source")
    s.boot()
    audit(s, label + " retry")
    s.run("run", "restored", "-d", "--from", "saved")
    s.run("rm", "saved")
    s.boot()
    audit(s, label + " after restore")
    require(s.run("exec", "restored", "cat", "/proof", "/run/proof") == "disk\nram",
            f"{label}: retry restore lost data")
    s.run("stop", "restored")
    s.run("rm", "restored")


def pressure_vm(s, root, backend):
    # This is the host backing store, not a guest quota. A guest may report
    # EIO, remount read-only or lose a buffered write at the capacity limit.
    print(backend, "snapshot on full Btrfs", flush=True)
    with exhausted(root):
        result = s.cli("capture", "saved", "--from", "source", timeout=50)
        s.check(result.returncode == 1 and "os error 28" in result.stderr,
                f"{backend}: expected snapshot ENOSPC, got {result}")
        print("snapshot result", result.returncode, result.stderr.strip(), flush=True)
    command("btrfs", "filesystem", "sync", root)
    live(s, backend + " full-store snapshot")
    snapshot_retry(s, backend + " full-store snapshot")

    print(backend, "guest write on full Btrfs", flush=True)
    write = ("exec", "source", "busybox", "dd", "if=/dev/urandom", "of=/load",
             "bs=1M", "count=16", "conv=fsync")
    s.run(*write)
    s.run("exec", "source", "sh", "-ec", "busybox rm /load; sync")
    s.run("disk", "trim", "source")
    with exhausted(root):
        try:
            result = s.cli(*write, timeout=15)
            print("guest write result", result.returncode, result.stderr.strip(), flush=True)
            s.check(result.returncode == 1 and ("I/O error" in result.stderr or
                                                "No space left" in result.stderr),
                    f"{backend}: unexpected result from fsynced write at ENOSPC: {result}")
        except sp.TimeoutExpired:
            s.check(False, f"{backend}: guest write hung at ENOSPC")
    s.boot()
    audit(s, backend + " after guest ENOSPC")
    s.run("stop", "source")
    s.run("run", "-d", "--no-create", "source")
    require(s.run("exec", "source", "cat", "/proof") == "disk", "lost earlier synced write")
    s.run(*write)
    s.run("exec", "source", "sh", "-ec", "test $(busybox wc -c </load) = 16777216")
    s.run("stop", "source")


def vm_faults(s, root, fixture, backend):
    print("VM fault matrix", backend, flush=True)
    start(s, root / backend)
    s.run("import", "base", fixture, "--public")
    inject(s, "catalog.durable", "enospc", "run", "donor", "-d", "--offline",
           "--memory", "256", "--backend", backend)
    require(not audit(s, backend + " failed pending commit")["vms"],
            "failed creation left a pending VM")
    for phase, name in (("vm.pending", "donor"), ("vm.booted", "source")):
        launch = ("run", name, "-d", "--offline", "--memory", "256", "--backend", backend)
        label = inject(s, phase, "kill", *launch)
        pending = [k for k, v in catalog(s)["vms"].items() if v["pending"]]
        require(len(pending) == 1, "expected one interrupted create")
        s.boot()
        audit(s, label)
        unit = f"pasiv-{pending[0]}.service"
        require(sp.run(["systemctl", "is-active", "--quiet", unit]).returncode != 0,
                f"orphaned unit {unit}")
        iface = "pv" + pending[0][:12]
        require(not (Path("/run/netns") / iface).exists()
                and not (Path("/sys/class/net") / iface).exists(), "orphaned VM network")
        s.run(*launch)
        s.run("stop", name)

    inject(s, "catalog.commit", "kill", "disk", "attach", "source", "donor")
    s.boot()
    audit(s, "before attach publication")
    s.run("disk", "attach", "source", "donor")
    s.boot()
    audit(s, "attachment retry")
    require(s.cli("run", "-d", "--no-create", "donor").returncode != 0, "attached donor started")
    inject(s, "catalog.durable", "kill", "disk", "detach", "source")
    s.boot()
    audit(s, "after detach publication")
    require(json.loads(s.run("inspect", "source"))["attached"] is None, "lost detach")
    inject(s, "catalog.durable", "eio", "rm", "donor")
    require(len(audit(s, backend + " published VM delete")["vms"]) == 1,
            "deleted donor still visible")
    s.run("run", "-d", "--no-create", "source")
    s.run("exec", "source", "sh", "-ec", "echo disk >/proof; echo ram >/run/proof; sync")
    # A late commit error must preserve the published snapshot and its disk.
    inject(s, "catalog.durable", "eio", "capture", "saved", "--from", "source")
    require(len(memory_images(audit(s, backend + " published snapshot"))) == 1,
            "published snapshot missing")
    live(s, backend + " after snapshot publication")
    s.boot()
    audit(s, backend + " published snapshot recovered")
    inject(s, "catalog.durable", "enospc", "rm", "saved")
    require(not memory_images(audit(s, backend + " published snapshot delete")),
            "deleted snapshot still visible")
    cases = [("snapshot.paused", "kill"), ("snapshot.disk", "enospc"),
             ("snapshot.memory", "kill"), ("snapshot.resume", "eio")]
    s.rng.shuffle(cases)
    for phase, action in cases:
        label = inject(s, phase, action, "capture", "saved", "--from", "source")
        if action != "kill":
            live(s, backend + " " + label)
        snapshot_retry(s, backend + " " + label)
    pressure_vm(s, root, backend)
    s.run("rm", "source")
    audit(s, backend + " final")


def run(s, fixture, steps):
    require(fixture and fixture.is_file(), "storage tests need --fixture with the OCI fixture")
    s.client.mkdir(exist_ok=True)
    os.chown(s.client, 65534, 65534)
    with disposable() as root:
        catalog_cases(s, root)
        random_crashes(s, root, steps)
        power_cases(s, root)
        for backend in ("firecracker", "cloud-hypervisor"):
            try:
                vm_faults(s, root, fixture.resolve(), backend)
            finally:
                try:
                    s.boot()
                    vms = json.loads(s.run("ls", "vm", "--json"))
                    for vm in vms:
                        s.run("stop", vm["id"])
                finally:
                    s.stop()
            shutil.rmtree(s.db)

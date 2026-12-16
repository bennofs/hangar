"""Opt-in Linux reliability tests. Run with sudo and a built pasiv binary."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import json
import sqlite3
import os
from pathlib import Path
import random
import resource
import secrets
import signal
import shutil
import subprocess as sp
import tempfile
import threading
import time

import chaos
import lifecycle


def require(ok, message):
    if not ok:
        raise AssertionError(message)


@contextlib.contextmanager
def volume(path, size):
    path.mkdir()
    sp.run(["mount", "-t", "tmpfs", "-o", f"size={size},nr_inodes=1024",
            "tmpfs", path], check=True)
    try:
        yield
    finally:
        sp.run(["umount", path], check=True)


@contextlib.contextmanager
def full(path, kind, leave=0):
    # Only ever allocate on the private, size-limited mounts created above.
    require(os.path.ismount(path), "expected a test mount")
    with tempfile.TemporaryDirectory(dir=path) as d:
        stats = os.statvfs(path)
        if kind == "inodes":
            require(0 < stats.f_favail <= 1024, "unexpected inode budget")
            for i in range(stats.f_favail):
                (Path(d) / str(i)).touch()
            require(os.statvfs(path).f_favail == 0, "inode injection failed")
        else:
            size = stats.f_bavail * stats.f_frsize - leave
            require(0 < size <= 16 << 20, "unexpected storage budget")
            with (Path(d) / "fill").open("xb") as f:
                os.posix_fallocate(f.fileno(), 0, size)
            after = os.statvfs(path)
            require(after.f_bavail * after.f_frsize == leave, "block injection failed")
        yield


class Suite:
    def __init__(self, binary, base, seed):
        self.binary = str(binary.resolve(strict=True))
        self.db = base / "db"
        self.client = base / "client"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PASIV_")}
        self.env.update(PASIV_HOST="unix", PASIV_ROOT=str(self.db), PASIV_RUN=str(base / "run"),
                        PASIV_LOCAL_UID="65534", XDG_STATE_HOME=str(self.client))
        self.control = base / "faults"
        self.control.mkdir(mode=0o700)
        self.env["PASIV_FAULT_DIR"] = str(self.control)
        self.log = base / "broker.log"
        self.rng = random.Random(seed)
        self.proc = None
        self.failures = []
        self.images = {}  # Immutable ID -> (current name or empty, original bytes)

    def check(self, ok, message):
        if not ok:
            self.failures.append(message)
            print("FAIL", message, flush=True)

    def cli(self, *args, timeout=30):
        return sp.run([self.binary, *args], env=self.env, user=65534, group=65534,
                      extra_groups=[], capture_output=True, text=True, timeout=timeout)

    def run(self, *args):
        r = self.cli(*args)
        require(r.returncode == 0, f"{args}: {r.stderr}")
        return r.stdout.strip()

    def batch(self, *commands, timeout=30):
        """Release independent CLI processes together, return results in input order."""
        ready = threading.Barrier(len(commands), timeout=5)

        def client(cmd):
            ready.wait()
            return self.cli(*cmd, timeout=timeout)

        print("clients:", " | ".join(" ".join(map(str, cmd)) for cmd in commands), flush=True)
        with ThreadPoolExecutor(max_workers=len(commands)) as pool:
            return list(pool.map(client, commands))

    @staticmethod
    def success(*results):
        for r in results:
            require(r.returncode == 0, f"{r.args}: {r.stderr}")

    @staticmethod
    def winner(results, errors):
        winners = [i for i, r in enumerate(results) if r.returncode == 0]
        require(len(winners) == 1, f"expected one winner: {results}")
        for i, r in enumerate(results):
            if r.returncode:
                require(r.returncode == 1 and errors[i] in r.stderr, f"unexpected conflict: {r}")
        return winners[0]

    def stop(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait(timeout=5)
            self.proc = None

    def launch(self, scope=None):
        self.stop()
        cmd = [str(Path(self.binary).with_name("pasivd"))]
        if scope:
            cmd = ["systemd-run", "--quiet", "--collect", "--scope", "--unit=" + scope,
                   "-p", "MemoryAccounting=yes", "-p", "TasksAccounting=yes", *cmd]
        with self.log.open("ab") as log:
            self.proc = sp.Popen(cmd, env=self.env, stderr=log)

    def boot(self, under_pressure=False, scope=None):
        self.launch(scope)
        deadline = time.monotonic() + 10
        while self.proc.poll() is None and time.monotonic() < deadline:
            if self.cli("ls", timeout=2).returncode == 0:
                return
            time.sleep(.025)
        if under_pressure:
            self.check(False, "broker unavailable after restart on full storage")
            self.stop()
        else:
            raise RuntimeError("broker startup failed")

    def upload(self, name, data):
        src = self.client / "input"
        src.write_bytes(data)
        item = json.loads(self.run("import", name, src, "--raw"))
        self.record(name, data, item)

    def record(self, name, data, item):
        require(item["digest"] == "sha256:" + hashlib.sha256(data).hexdigest(),
                "unexpected digest")
        for key, (old, value) in self.images.items():
            if name and old == name:
                self.images[key] = ("", value)
        require(item["id"] not in self.images, "reused immutable ID")
        self.images[item["id"]] = (name, data)

    def replace(self, name, data):
        # Completion order need not match commit order. Both IDs must survive,
        # but exactly one of the new images must own the name.
        inputs = [data, bytes([data[0] ^ 255]) + data[1:512]]
        paths = [self.client / f"input-{i}" for i in range(2)]
        for path, payload in zip(paths, inputs):
            path.write_bytes(payload)
        results = self.batch(*[("import", name, p, "--raw") for p in paths],
                             ("--scope", "other", "ls", "image", "--json"))
        self.success(*results)
        require(json.loads(results[-1].stdout) == [], "private image crossed scopes")
        items = [json.loads(r.stdout) for r in results[:2]]
        rows = json.loads(self.run("ls", "image", "--json"))
        owners = [row["id"] for row in rows if row["name"] == name]
        require(len(owners) == 1 and owners[0] in [i["id"] for i in items],
                "replacement did not publish exactly one new owner")
        for payload, item in zip(inputs, items):
            self.record(name if item["id"] == owners[0] else "", payload, item)
        self.export(name, self.images[owners[0]][1])

    def remove_image(self, key):
        name, data = self.images[key]
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        # Always draw from three choices so a different race winner cannot
        # perturb the seed's subsequent operations. Fall back to the unique ID.
        unique = sum(payload == data for _, payload in self.images.values()) == 1
        ref = self.rng.choice([key, name or key, digest if unique else key])
        dest = self.client / "racing-export"
        first, second, export = self.batch(("rm", ref),
                                           ("rm", key),
                                           ("export", key, dest))
        denied = "not found or access denied"
        self.winner([first, second], [denied, denied])
        if export.returncode == 0:
            require(dest.read_bytes() == data, "torn export during deletion")
            dest.unlink()
        else:
            require(export.returncode == 1 and denied in export.stderr and not dest.exists(),
                    f"unexpected export failure: {export}")
        del self.images[key]
        self.verify()
        self.boot()
        self.verify()

    def verify(self):
        actual = json.loads(self.run("ls", "image", "--json"))
        require({i["id"]: i["name"] for i in actual} ==
                {k: v[0] for k, v in self.images.items()}, "image model mismatch")
        for key, (name, data) in self.images.items():
            disk = self.db / key / "disk"
            require(disk.read_bytes() == data, f"changed backing for {key}")
        dirs = {p.name for p in self.db.iterdir() if p.is_dir()} - {"ca", "scopes"}
        require(dirs == self.images.keys(), f"unexpected staged directories: {dirs}")
        with contextlib.closing(sqlite3.connect(self.db / "catalog.sqlite")) as conn:
            ids = {row[0] for row in conn.execute("SELECT id FROM instances WHERE kind='image'")}
            require(ids == self.images.keys(), "catalog disagrees with CLI")

    def export(self, ref, data):
        dest = self.client / "output"
        self.run("export", ref, dest)
        require(dest.read_bytes() == data, "export mismatch")
        dest.unlink()

    @contextlib.contextmanager
    def full_catalog(self, kind):
        # Successful imports need host-visible reflinks. Exercise allocation
        # failures only on a bounded copy, never on the caller's store.
        original = self.db
        self.stop()
        self.db = self.client.parent / "pressure"
        self.env["PASIV_ROOT"] = str(self.db)
        try:
            with volume(self.db, "16m"):
                shutil.copytree(original, self.db, dirs_exist_ok=True)
                self.boot()
                try:
                    with full(self.db, kind):
                        yield
                    self.boot()
                    self.verify()
                finally:
                    self.stop()
        finally:
            self.db.rmdir()
            self.db = original
            self.env["PASIV_ROOT"] = str(original)
            self.boot()

    def pressure(self):
        original = b"A" * (256 << 10)
        self.upload("base", original)
        self.run("scope", "keep")
        for kind in ("blocks", "inodes"):
            print("broker pressure", kind, flush=True)
            before = (self.db / "catalog.sqlite").read_bytes()
            with self.full_catalog(kind):
                commands = [("ls", "vm", "--json"), ("ls", "scope", "--json"), ("key", "ls"), ("ls", "image", "--json")]
                r, delete, *reads = self.batch(("scope", kind),
                                               ("rm", "base"), *commands)
                # SQLite may fail to allocate a journal inode or a journal page.
                errors = ("database or disk is full", "unable to open database file", "disk I/O error")
                for write in (r, delete):
                    require(write.returncode != 0 and any(e in write.stderr for e in errors),
                            write.stderr)
                require((self.db / "catalog.sqlite").read_bytes() == before, "lost catalog")
                for cmd, r in zip(commands, reads):
                    self.check(r.returncode == 0, f"{kind} {' '.join(cmd)}: {r.stderr.strip()}")
                self.boot(under_pressure=True)
                if self.proc is not None:
                    self.success(*self.batch(*commands))
                    self.export("base", original)
            self.boot()
            scopes = {i["name"] for i in json.loads(self.run("ls", "scope", "--json"))}
            require("keep" in scopes and kind not in scopes, "incorrect rollback")
            self.run("scope", kind)
            self.export("base", original)
            self.verify()

        print("partial upload and export", flush=True)
        src = self.client / "input"
        src.write_bytes(b"B" * len(original))
        with self.full_catalog("blocks"):
            r = self.cli("import", "base", src, "--raw")
            require(r.returncode != 0, "partial upload succeeded")
            self.check("os error 28" in r.stderr or "database or disk is full" in r.stderr,
                       f"upload hid ENOSPC: {r.stderr.strip()}")
        self.verify()
        self.boot()
        self.export("base", original)
        dest = self.client / "output"
        before = set(self.client.iterdir())
        with full(self.client, "blocks", 65536):
            r = self.cli("export", "base", dest)
            require(r.returncode != 0 and "os error 28" in r.stderr, r.stderr)
        self.check(not dest.exists(), "failed export left a partial destination")
        self.check(set(self.client.iterdir()) == before, "failed export leaked temporary files")
        dest.unlink(missing_ok=True)
        self.export("base", original)
        dest.write_bytes(b"existing")
        r = self.cli("export", "base", dest)
        require(r.returncode != 0 and dest.read_bytes() == b"existing", "export clobbered output")
        dest.unlink()
        require(set(self.client.iterdir()) == before, "export collision leaked temporary files")
        self.upload("base", src.read_bytes())
        self.verify()

        print("broker file descriptor pressure", flush=True)
        pid = self.proc.pid
        old = resource.prlimit(pid, resource.RLIMIT_NOFILE)
        try:
            resource.prlimit(pid, resource.RLIMIT_NOFILE, (3, old[1]))
            try:
                for r in self.batch(("ls", "vm", "--json"), ("ls", "image", "--json"), timeout=1):
                    self.check(r.returncode == 0 or "os error 24" in r.stderr,
                               f"descriptor pressure: {r.stderr.strip()}")
            except sp.TimeoutExpired:
                self.check(False, "list hung for 1s at broker descriptor limit")
        finally:
            if self.proc.poll() is None:
                resource.prlimit(pid, resource.RLIMIT_NOFILE, old)
        self.run("ls", "vm", "--json")
        self.verify()

    def isolated_scope(self):
        unit = "pasiv-reliability-" + secrets.token_hex(8) + ".scope"
        self.boot(scope=unit)
        path = Path("/sys/fs/cgroup/system.slice") / unit
        # Never lower limits on the caller's group or on an unrelated unit.
        require((path / "cgroup.procs").read_text().split() == [str(self.proc.pid)],
                "expected a dedicated cgroup v2 scope containing just the broker")
        return path

    def limits(self):
        self.upload("baseline", b"M" * 65536)
        print("broker task limit", flush=True)
        group = self.isolated_scope()
        limit = group / "pids.max"
        # Wait for the startup readiness request's worker to exit.
        for _ in range(100):
            if (group / "pids.current").read_text().strip() == "3":
                break
            time.sleep(.01)
        limit.write_text((group / "pids.current").read_text())
        try:
            for r in self.batch(("ls", "vm", "--json"), ("ls", "image", "--json"), timeout=2):
                self.check(r.returncode == 0 or "os error 11" in r.stderr,
                           f"task pressure: {r.stderr.strip()}")
        except sp.TimeoutExpired:
            self.check(False, "request hung at broker task limit")
        finally:
            limit.write_text("max")
        events = dict(line.split() for line in (group / "pids.events").read_text().splitlines())
        require(int(events["max"]) > 0, "task limit was not exercised")
        try:
            result = self.cli("ls", timeout=2)
            recovered = result.returncode == 0
        except sp.TimeoutExpired:
            recovered = False
        self.check(recovered, "local listener unavailable after lifting task limit")
        self.boot()
        self.verify()

        print("broker cgroup OOM and restart", flush=True)
        group = self.isolated_scope()
        require(int((group / "memory.current").read_text()) > 4096,
                "missing memory accounting")
        chaos.oom(group)
        require(self.proc.wait(timeout=5) == -signal.SIGKILL, "expected cgroup kill")
        self.boot()
        self.verify()
        self.export("baseline", b"M" * 65536)

    def random_actions(self, steps):
        actions = ["upload", "export", "restart", "bad-digest", "short-space", "inodes", "delete"]
        for step in range(steps):
            index = step % len(actions)
            if index == 0:
                self.rng.shuffle(actions)
                # With only one image we need to export or upload before deleting.
                i, j = actions.index("delete"), actions.index("upload")
                if len(self.images) == 1 and i < min(j, actions.index("export")):
                    actions[i], actions[j] = actions[j], actions[i]
            yield actions[index]

    def random_walk(self, steps):
        rng = self.rng
        self.run("scope", "other")
        self.replace("start", b"S" * 512)
        self.remove_image(next(k for k, (name, _) in self.images.items() if name == "start"))
        self.verify()
        for step, action in enumerate(self.random_actions(steps)):
            name = rng.choice(["a", "base", "c" * 63])
            size = rng.choice([512, 4096, 65024, 65536, 66048, 131072])
            data = rng.randbytes(size) if rng.randrange(3) else bytes(size)
            print(step, action, name, size, flush=True)
            if action == "upload":
                self.replace(name, data)
            elif action == "delete":
                self.remove_image(rng.choice(list(self.images)))
            elif action == "restart":
                self.boot()
            elif action == "export":
                key = rng.choice(list(self.images))
                current, expected = self.images[key]
                self.export(current or key, expected)
            elif action == "bad-digest":
                src = self.client / "input"
                src.write_bytes(data)
                r = self.cli("import", name, src, "--raw", "--digest", "sha256:0000")
                require(r.returncode != 0 and "digest mismatch" in r.stderr, r.stderr)
            else:
                src = self.client / "input"
                src.write_bytes(b"x" * size)
                with self.full_catalog(action):
                    r = self.cli("import", name, src, "--raw")
                    require(r.returncode == 1 and any(error in r.stderr for error in (
                        "os error 28", "database or disk is full", "unable to open database file",
                        "disk I/O error")), f"unexpected pressure failure: {r}")
                    require(self.proc.poll() is None, "broker died under storage pressure")
                self.boot()
            self.verify()


    def interrupt_sessions(self, step):
        # Both sessions must be inside the VM before killing the broker.
        markers = [f"/run/session-{step}-{i}" for i in range(2)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            clients = [pool.submit(self.cli, "exec", "parent", "sh", "-ec",
                                   f"touch {marker}; sleep 10", timeout=15)
                       for marker in markers]
            self.run("exec", "parent", "sh", "-ec",
                     f"until test -f {markers[0]} && test -f {markers[1]}; do sleep .05; done")
            require(not any(c.done() for c in clients), "exec sessions did not overlap")
            self.boot()
            for client in clients:
                require(client.result().returncode != 0, "interrupted exec reported success")
        self.run("exec", "parent", "cat", *markers)

    def compete_for_disk(self):
        self.success(*self.batch(*[("stop", name) for name in ("parent", "child", "donor")]))
        donor = json.loads(self.run("inspect", "donor"))["id"]
        owners = ["parent", "child"]
        results = self.batch(*[("disk", "attach", name, "donor") for name in owners])
        winner = self.winner(results, ["disk already attached"] * 2)
        for i, name in enumerate(owners):
            attached = json.loads(self.run("inspect", name))["attached"]
            require(attached == (donor if i == winner else None), "incorrect disk ownership")
        self.run("disk", "detach", owners[winner])
        self.run("rm", "donor")
        self.run("run", "-d", "--no-create", "parent")

    def wait_memory(self, target):
        for _ in range(50):
            state = json.loads(self.run("metrics", "parent"))
            if state["target_mib"] == target and state.get("actual_bytes") == target << 20:
                return
            time.sleep(.1)
        raise AssertionError(f"memory did not converge to {target} MiB")

    def vm_walk(self, fixture, steps):
        for backend in ("firecracker", "cloud-hypervisor"):
            self.run("import", "default", fixture)
            self.run("run", "parent", "-d", "--relai", "--memory", "256",
                     "--max-memory", "384", "--backend", backend)
            value = "initial"
            self.success(*self.batch(("rm", "default"),
                                     ("exec", "parent", "sh", "-ec", "echo initial >/state")))
            require(json.loads(self.run("ls", "image", "--json")) == [], "base image still visible")
            choices = ["write", "restart", "reboot", "trim", "resize", "fork", "snapshot"]
            for step in range(steps):
                if step % len(choices) == 0:
                    self.rng.shuffle(choices)
                op = choices[step % len(choices)]
                print(backend, step, op, flush=True)
                if op == "write":
                    value = str(self.rng.getrandbits(32))
                    self.run("exec", "parent", "sh", "-ec", f"echo {value} >/state")
                elif op == "restart":
                    self.interrupt_sessions(step)
                elif op == "reboot":
                    self.run("stop", "parent")
                    a, b, relai = self.batch(("run", "-d", "--no-create", "parent"), ("run", "-d", "--no-create", "parent"),
                                               ("network", "scope", "relai"))
                    self.winner([a, b], ["already running"] * 2)
                    self.success(relai)
                    self.run("network", "parent", "online")
                    require(not json.loads(self.run("inspect", "parent"))["effective_online"],
                            "startup bypassed scope override")
                    self.run("network", "parent", "relai")
                    self.run("network", "scope", "online")
                elif op == "trim":
                    self.run("disk", "trim", "parent")
                elif op == "resize":
                    target = self.rng.choice([256, 320, 384])
                    old = json.loads(self.run("metrics", "parent"))["target_mib"]
                    # Obstruct just the test broker's catalog replacement after
                    # the VMM accepts a change. Never fill the VM filesystem.
                    staging = Path(self.env["PASIV_ROOT"]) / "catalog.sqlite-journal"
                    staging.mkdir()
                    try:
                        r = self.cli("resize", "parent", "320" if old != 320 else "256")
                        require(r.returncode == 1 and "committing catalog transaction" in r.stderr
                                and "disk I/O error" in r.stderr,
                                f"expected catalog write failure: {r}")
                    finally:
                        staging.rmdir()
                    self.wait_memory(old)
                    self.run("resize", "parent", str(target))
                    self.wait_memory(target)
                    self.run("resize", "parent", str(target))
                    self.wait_memory(target)
                else:
                    if op == "fork":
                        self.run("run", "child", "-d", "--from", "parent", "--fresh")
                    else:
                        self.run("exec", "parent", "sh", "-ec", "echo captured >/run/marker")
                        self.success(*self.batch(("cp", "save", "--from", "parent"),
                                                 ("run", "donor", "-d", "--from", "parent", "--fresh")))
                        restores = self.batch(("run", "child", "-d", "--from", "save"),
                                              ("run", "child", "-d", "--from", "save"))
                        self.winner(restores, ["VM exists"] * 2)
                        self.run("rm", "save")
                        require(self.run("exec", "child", "cat", "/run/marker") == "captured",
                                "memory restore lost tmpfs")
                    require(self.run("exec", "child", "cat", "/state") == value, "bad clone")
                    self.run("exec", "child", "sh", "-ec", "echo child >/state")
                    if op == "snapshot":
                        self.compete_for_disk()
                        self.run("rm", "child")
                    else:
                        stop, delete = self.batch(("stop", "child"), ("rm", "child"))
                        self.success(stop)
                        if delete.returncode:
                            require(delete.returncode == 1 and "stop VM first" in delete.stderr,
                                    f"unexpected delete failure: {delete}")
                            self.run("rm", "child")
                    require([v["name"] for v in json.loads(self.run("ls", "vm", "--json"))] == ["parent"],
                            "unexpected VM after cleanup")
                require(self.run("exec", "parent", "cat", "/state") == value, "lost parent data")
                info = json.loads(self.run("inspect", "parent"))
                require(info["running"] and not info["effective_online"], "wrong VM state")
            self.run("stop", "parent")
            self.run("rm", "parent")


def vm_case(args, suite):
    # Reflink paths must be visible to systemd. Never fill this filesystem.
    store = Path(tempfile.mkdtemp(dir=args.store.resolve(strict=True), prefix="pasiv-walk-"))
    suite.env["PASIV_ROOT"] = str(store)
    print("disposable VM store", store, flush=True)
    try:
        suite.boot()
        suite.vm_walk(args.fixture.resolve(strict=True), args.steps)
    finally:
        try:
            suite.boot()
            vms = json.loads(suite.run("ls", "vm", "--json"))
            for vm in vms:
                suite.run("stop", vm["id"])
                if json.loads(suite.run("inspect", vm["id"])).get("attached"):
                    suite.run("disk", "detach", vm["id"])
            for vm in vms:
                suite.run("rm", vm["id"])
        except Exception:
            print("cleanup failed, retained store", store)
            print(suite.log.read_text()[-2000:])
            raise
        finally:
            suite.stop()
        shutil.rmtree(store)


def storage_case(args, suite):
    import storage
    # Reject a production broker before allocating any loop devices.
    storage.start(suite, suite.db)
    suite.stop()
    storage.run(suite, args.fixture, args.steps)


def broker_case(name, args, suite):
    with tempfile.TemporaryDirectory(dir=args.store) as db, volume(suite.client, "2m"):
        suite.db = Path(db)
        suite.env["PASIV_ROOT"] = str(suite.db)
        os.chown(suite.client, 65534, 65534)
        try:
            suite.boot()
            if name == "random":
                suite.random_walk(args.steps)
            elif name == "pressure":
                suite.pressure()
            elif name == "limits":
                suite.limits()
            else:
                raise ValueError(name)
        finally:
            suite.stop()


# Imports in every case launch VMs through the host systemd manager.
BROKER_CASES = ("pressure", "limits", "random")
CASES = ("storage", "vm", *BROKER_CASES, "lifecycle", "chaos")


def validate(parser, args, cases):
    missing = []
    if ("storage" in cases or "vm" in cases) and not args.fixture:
        missing.append("--fixture")
    if set(cases) != {"storage"} and not args.store:
        missing.append("--store")
    if missing:
        parser.error(f"--case {args.case} requires {' and '.join(missing)}")
    if not 0 <= args.steps <= 100:
        parser.error("choose 0..100 steps per seed")
    if ("storage" in cases or "vm" in cases) and not args.fixture.is_file():
        parser.error("--fixture must be an OCI archive file")
    if args.store:
        if not args.store.is_dir():
            parser.error("--store must be an existing directory")
        try:
            with tempfile.TemporaryDirectory(dir=args.store) as d:
                src = Path(d) / "probe"
                src.write_bytes(b"x" * 4096)
                sp.run(["cp", "--reflink=always", src, Path(d) / "clone"], check=True)
        except (OSError, sp.CalledProcessError) as e:
            parser.error(f"--store must be writable and support reflinks: {e}")
    for path in (args.binary, args.binary.resolve().with_name("pasivd")):
        if not path.is_file() or not os.access(path, os.X_OK):
            parser.error(f"missing executable: {path}")
    if os.geteuid() != 0 or not Path("/dev/kvm").is_char_device():
        parser.error("need root and KVM")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="pasiv CLI alongside pasivd (fault build for all, storage and lifecycle)")
    parser.add_argument("--seed", type=int, default=secrets.randbits(64))
    parser.add_argument("--steps", type=int, default=30)
    parser.add_argument("--case", choices=("all", *CASES), default="all",
                        help="run all cases by default or select one")
    parser.add_argument("--fixture", type=Path, help="OCI archive for all, storage and vm")
    parser.add_argument("--store", type=Path, help="reflink directory for all cases except storage")
    backends = ("firecracker", "cloud-hypervisor")
    parser.add_argument("--backend", choices=backends, help="restrict lifecycle or chaos to one VMM")
    parser.add_argument("--operation", choices=lifecycle.REQUIRED,
                        help="restrict lifecycle to one operation")
    parser.add_argument("--quick", action="store_true", help="one representative lifecycle crash per operation")
    parser.add_argument("--point", help="restrict lifecycle to one traced phase or phase#occurrence")
    args = parser.parse_args()
    args.backends = (args.backend,) if args.backend else backends
    if args.backend and args.case not in ("lifecycle", "chaos"):
        parser.error("--backend requires --case lifecycle or chaos")
    if (args.operation or args.point) and args.case != "lifecycle":
        parser.error("--operation and --point require --case lifecycle")
    if args.quick and (args.point or args.case not in ("all", "lifecycle")):
        parser.error("--quick requires all or lifecycle without --point")
    if args.point and not args.operation:
        parser.error("--point requires --operation")
    cases = CASES if args.case == "all" else (args.case,)
    validate(parser, args, cases)
    print(f"seed={args.seed} steps={args.steps} case={args.case}", flush=True)
    failed = []
    for name in cases:
        print(f"== {name} ==", flush=True)
        with tempfile.TemporaryDirectory(dir="/run", prefix="pasiv-test-") as d:
            base = Path(d)
            base.chmod(0o755)
            suite = Suite(args.binary, base, args.seed)
            try:
                if name == "lifecycle":
                    lifecycle.run(suite, args)
                elif name == "chaos":
                    chaos.run(suite, args)
                elif name == "storage":
                    storage_case(args, suite)
                elif name == "vm":
                    vm_case(args, suite)
                else:
                    broker_case(name, args, suite)
            except Exception:
                if suite.log.exists():
                    print(suite.log.read_text()[-2000:])
                raise
            finally:
                suite.stop()
            print(f"{len(suite.failures)} failed {name} checks", flush=True)
            if suite.failures:
                failed.append(name)
    print(f"Ran {len(cases)} cases. Failed: {', '.join(failed) or 'none'}")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())

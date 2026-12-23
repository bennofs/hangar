import json
import mmap
import os
import signal
import socket
import subprocess
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import cbor2


def request(op, **fields):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(95 if op == "start" else 10)
    sock.connect("/run/pasiv.sock")
    sock.sendall(cbor2.dumps(dict(version=1, namespace="lab", op=op, **fields)))
    return sock


def run(vm, args):
    sock = request("vsock", vm=vm, port=1025)
    sock.sendall(cbor2.dumps({"Run": {"args": args, "tty": False}}))
    return sock


def api(op, **fields):
    with request(op, **fields) as sock:
        with sock.makefile("rb") as stream:
            reply = cbor2.load(stream)
    if "error" in reply:
        raise RuntimeError(reply)
    return reply


def session():
    req = urllib.request.Request("http://127.0.0.1:8080/session",
                                 headers={"Authorization": "Bearer static_lab"})
    with urllib.request.urlopen(req, timeout=1) as response:
        assert json.load(response)["sub"] == "lab"


cgroup = Path("/sys/fs/cgroup")
guests = cgroup / "pasiv.slice"
control = cgroup / "control.slice"


def counter(file, name, group=guests):
    return int(dict(line.split() for line in (group / file).read_text().splitlines())[name])


def control_pids():
    return [(control / f"{name}.service/cgroup.procs").read_text().strip()
            for name in ("pasiv", "weirwall")]


def pressure_evict():
    # Charge a short-lived allocator to the service, forcing a real PSI event
    # without pushing the rest of the lab into global reclaim.
    group = control / "weirwall.service"
    pid = int((group / "cgroup.procs").read_text())

    def has_vm():
        for fd in Path(f"/proc/{pid}/fd").iterdir():
            try:
                if "kvm-vm" in os.readlink(fd):
                    return True
            except FileNotFoundError:
                continue
        return False

    assert has_vm()
    high = group / "memory.high"
    original = high.read_text().strip()
    child = os.fork()
    if not child:
        try:
            (group / "cgroup.procs").write_text(str(os.getpid()))
            while True:
                # Reuse of a malloc arena would stop generating page faults.
                with mmap.mmap(-1, 96 << 20) as pages:
                    for offset in range(0, len(pages), mmap.PAGESIZE):
                        pages[offset] = 1
        finally:
            os._exit(1)
    try:
        high.write_text(str(64 << 20))
        # Release throttling after the PSI pulse so reclamation itself can run.
        time.sleep(6)
        high.write_text(original)
        for _ in range(100):
            if not has_vm():
                print("Weirwall evicted idle sandbox under PSI")
                return
            time.sleep(0.1)
        raise RuntimeError((group / "memory.pressure").read_text())
    finally:
        high.write_text(original)
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)


def delegated_load():
    def post(path, body, token=None, content="application/cbor"):
        headers = {"Content-Type": content}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request("http://127.0.0.1:8080/" + path, body, headers)
        with urllib.request.urlopen(req, timeout=30) as reply:
            return reply.read()

    def delegate(parent):
        registration = dict(wasm=Path("/proxy.wasm").read_bytes(),
                            upstreams={"pasiv": parent}, memory_size=65536)
        return json.loads(post("weir", cbor2.dumps(registration)))["token"]

    root = json.loads(post("session/token", b'{"weir":"backend"}',
                           "static_lab", "application/json"))["token"]
    parent = delegate(root)
    child = delegate(parent)
    grandchild = delegate(child)
    body = cbor2.dumps(dict(version=1, namespace="lab", op="get", kind="vm", id=vm))

    def lookup(token):
        start = time.monotonic()
        assert cbor2.loads(post("call", body, token))["vm"] == vm
        return time.monotonic() - start

    print("Cold delegated lookup", lookup(grandchild))
    time.sleep(1)
    pressure_evict()
    print("Restored delegated lookup", lookup(grandchild))
    stop = threading.Event()

    def worker():
        count = 0
        while not stop.is_set():
            try:
                lookup(grandchild)
                count += 1
            except urllib.error.HTTPError as error:
                if error.code not in (429, 503):
                    raise
                time.sleep(0.01)
        return count

    with ThreadPoolExecutor(max_workers=8) as pool:
        workers = [pool.submit(worker) for _ in range(8)]
        try:
            latencies = [lookup(token) for _ in range(6) for token in (parent, child)]
        finally:
            stop.set()
        count = sum(worker.result() for worker in workers)
    print(f"{count} grandchild calls, worst ancestor lookup {max(latencies)*1000:.1f} ms")
    assert count > 0 and max(latencies) < 1


def mutate():
    start = time.monotonic()
    other = api("create", kind="vm", spec={})["vm"]
    api("delete", kind="vm", id=other)
    elapsed = time.monotonic() - start
    print(f"Create and delete a stopped VM in {elapsed*1000:.1f} ms")
    assert elapsed < 5, elapsed


def sample(seconds):
    latencies = []
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        start = time.monotonic()
        assert api("get", kind="vm", id=vm)["vm"] == vm
        session()
        elapsed = time.monotonic() - start
        assert elapsed < 1, elapsed
        latencies.append(elapsed)
        time.sleep(0.1)
    print(f"{len(latencies)} paired probes, worst {max(latencies)*1000:.1f} ms")


def wait_for_event(name, before, attempts):
    for _ in range(attempts):
        sample(3)
        print("Guest MiB", int((guests / "memory.current").read_text()) >> 20)
        if counter("memory.events", name) > before:
            return
    raise RuntimeError(f"No {name} event: {(guests / 'memory.events').read_text()}")


def wait_stopped():
    for _ in range(100):
        if api("get", kind="vm", id=vm)["status"]["state"] == "stopped":
            return
        time.sleep(0.1)
    raise RuntimeError("VM did not reconcile after termination")


def recovery():
    session_group = subprocess.check_output([
        "ssh", "-oBatchMode=yes", "-oUserKnownHostsFile=/run/lab-hosts",
        "-i", "/run/lab-admin", "root@127.0.0.1", "cat /proc/self/cgroup",
    ], text=True, timeout=5)
    assert "/recovery.slice/" in session_group, session_group
    for group in (control, cgroup / "recovery.slice"):
        print(group.name, "peak MiB", int((group / "memory.peak").read_text()) >> 20)


def set_cpu(vm_id, weight):
    current = api("get", kind="vm", id=vm_id)
    current["spec"]["cpu_weight"] = weight
    return api("update", kind="vm", id=vm_id, generation=current["generation"],
               spec=current["spec"])


def emergency():
    supervisor = guests / f"pasiv-supervisor-{vm}.service"
    pid = int((supervisor / "cgroup.procs").read_text())
    os.kill(pid, signal.SIGSTOP)
    try:
        # A wedged supervisor cannot acknowledge any of these commands.
        for weight in (0, 250, 0):
            start = time.monotonic()
            result = set_cpu(vm, weight)
            assert result["spec"]["cpu_weight"] == weight
            assert api("get", kind="vm", id=vm)["spec"]["cpu_weight"] == weight
            if weight:
                assert int((workload / "cpu.weight").read_text()) == weight
            frozen = int(weight == 0)
            for _ in range(100):
                if f"frozen {frozen}" in (vmm / "cgroup.events").read_text():
                    break
                time.sleep(0.01)
            else:
                raise RuntimeError("freezer did not settle")
            elapsed = time.monotonic() - start
            print(f"CPU weight {weight} with stopped supervisor in {elapsed*1000:.1f} ms")
            assert elapsed < 1
        start = time.monotonic()
        api("kill", vm=vm)
        assert time.monotonic() - start < 1
        for _ in range(100):
            if not vmm.exists() or "populated 0" in (vmm / "cgroup.events").read_text():
                break
            time.sleep(0.01)
        else:
            raise RuntimeError("VMM still alive after kill")
        elapsed = time.monotonic() - start
        print(f"Emergency kill in {elapsed*1000:.1f} ms")
        assert elapsed < 2
        # Require recovery even while the old supervisor cannot run.
        wait_stopped()
    finally:
        try:
            os.kill(pid, signal.SIGCONT)
        except ProcessLookupError:
            pass


if "pasiv-pressure" not in Path("/proc/cmdline").read_text().split():
    raise RuntimeError("Run only via tests/pressure/run.sh")
assert (guests / "memory.max").read_text().strip() == str(640 << 20)
for _ in range(50):
    try:
        session()
        if Path("/run/pasiv.sock").exists():
            break
    except OSError:
        pass
    time.sleep(0.1)
else:
    raise RuntimeError("control plane did not start")

assert (cgroup / "recovery.slice/sshd.service/cgroup.procs").read_text().strip()
assert (guests / "cpu.max").read_text().startswith("max ")
pids = control_pids()
recovery()
vm = api("create", kind="vm", spec={"backend": "firecracker"})["vm"]
workload = guests / f"pasiv-{vm}.slice"
vmm = workload / f"pasiv-{vm}.service"
print("Interrupting boot", vm)
with request("start", vm=vm, initrd=True):
    # Hold the VMM before the guest handshake can finish.
    for _ in range(9000):
        if (vmm / "cgroup.procs").exists() and (vmm / "cgroup.procs").read_text().strip():
            (vmm / "cgroup.freeze").write_text("1")
            break
        time.sleep(0.01)
    else:
        raise RuntimeError("no VMM during boot")
    assert api("get", kind="vm", id=vm)["status"]["state"] == "starting"
    api("kill", vm=vm)
    wait_stopped()

print("Booting", vm)
api("start", vm=vm, initrd=True)
assert (vmm / "cgroup.procs").read_text().strip()
api("pause", vm=vm)
set_cpu(vm, 0)
assert set_cpu(vm, 100)["status"]["state"] == "paused"
api("resume", vm=vm)
print("Baseline")
sample(1)
if Path("/proxy.wasm").exists():
    delegated_load()

busy = ["sh", "-c", "while :; do :; done & while :; do :; done"]
print("CPU saturation")
with run(vm, busy):
    usage = counter("cpu.stat", "usage_usec")
    sample(4)
    delta = counter("cpu.stat", "usage_usec") - usage
    print("Guest CPU microseconds", delta)
    assert delta > 2_000_000
    mutate()
    other = api("create", kind="vm", spec={"backend": "firecracker"})["vm"]
    set_cpu(other, 400)
    api("start", vm=other, initrd=True)
    peer = guests / f"pasiv-{other}.slice"
    assert int((peer / "cpu.weight").read_text()) == 400
    with run(other, busy):
        time.sleep(1)
        before = [counter("cpu.stat", "usage_usec", group) for group in (workload, peer)]
        sample(4)
        low, high = [counter("cpu.stat", "usage_usec", group) - start
                     for group, start in zip((workload, peer), before)]
        print("Busy VM CPU microseconds at weights 100 and 400", low, high)
        assert high > low > 0
        emergency()
    api("kill", vm=other)
set_cpu(vm, 100)
api("start", vm=vm, initrd=True)
with run(vm, busy):
    print("CPU and memory pressure")
    kills = counter("memory.events", "oom_kill")
    high = counter("memory.events", "high")
    with run(vm, ["sh", "-ec",
                 "mkdir /load; mount -t tmpfs -o size=1G tmpfs /load; "
                 "dd if=/dev/zero of=/load/data bs=1M count=800"]):
        # Spend time in reclaim, then let allocations reach the hard cap.
        wait_for_event("high", high, 20)
        mutate()
        recovery()
        print("Testing the hard limit")
        (guests / "memory.high").write_text("max")
        maximum = counter("memory.events", "max")
        wait_for_event("max", maximum, 20)
        # Reclaimable snapshot pages may keep the VMM alive at the cap.
        # Force the recovery case only after testing sustained pressure.
        if counter("memory.events", "oom_kill") == kills:
            print("Lowering guest cap to 192 MiB for forced OOM")
            (guests / "memory.max").write_text(str(192 << 20))
        wait_for_event("oom_kill", kills, 4)
        print((guests / "memory.events").read_text())

print("Recovery")
recovery()
wait_stopped()
sample(1)
api("delete", kind="vm", id=vm)
assert pids == control_pids()

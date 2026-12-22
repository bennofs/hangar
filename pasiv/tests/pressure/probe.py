import json
import socket
import time
import urllib.request
from pathlib import Path

import cbor2


def request(op, **fields):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(95 if op == "start" else 10)
    sock.connect("/run/pasiv.sock")
    sock.sendall(cbor2.dumps(dict(version=1, namespace="lab", op=op, **fields)))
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
guests = cgroup / "guests.slice"
control = cgroup / "control.slice"


def counter(file, name):
    return int(dict(line.split() for line in (guests / file).read_text().splitlines())[name])


def control_pids():
    return [(control / f"{name}.service/cgroup.procs").read_text().strip()
            for name in ("pasiv", "weirwall")]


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

pids = control_pids()
vm = api("create", kind="vm", spec={"backend": "firecracker"})["vm"]
print("Booting", vm)
api("start", vm=vm, initrd=True)
assert (guests / f"pasiv-{vm}.service/cgroup.procs").read_text().strip()
assert (control / f"pasiv-supervisor-{vm}.service/cgroup.procs").read_text().strip()
print("Baseline")
sample(1)
print("CPU saturation")
throttled = counter("cpu.stat", "nr_throttled")
with request("exec", vm=vm, main=False, args=["sh", "-c",
             "while :; do :; done & while :; do :; done"]):
    sample(4)
    delta = counter("cpu.stat", "nr_throttled") - throttled
    print("Throttled periods", delta)
    assert delta > 0
    mutate()
    print("CPU and memory pressure")
    kills = counter("memory.events", "oom_kill")
    high = counter("memory.events", "high")
    with request("exec", vm=vm, main=False, args=["sh", "-ec",
                 "mkdir /load; mount -t tmpfs -o size=1G tmpfs /load; "
                 "dd if=/dev/zero of=/load/data bs=1M count=800"]):
        # Spend time in reclaim, then let allocations reach the hard cap.
        wait_for_event("high", high, 20)
        mutate()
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
sample(1)
api("delete", kind="vm", id=vm)
assert pids == control_pids()

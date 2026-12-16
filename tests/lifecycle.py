"""Discover externally visible lifecycle boundaries and crash at each occurrence."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import signal
import time

from storage import PHASES, audit, require
from witness import check_disk, create, create_cmd, environment, mark


START = ("run", "target", "-d", "--no-create")
RESTORE = ("run", "target", "-d", "--from", "saved")
BOOT = {"network.namespace", "network.veth", "network.firewall", "unit.start",
        "unit.submitted", "unit.started", "vm.vmm.ready", "vmm.sent",
        "vm.network.ready", "vm.booted", "vm.workload.started"}
# Minimum obligations catch accidental loss of instrumentation. New boundaries
# and repeated calls are picked up automatically from a successful operation.
REQUIRED = {
    "create": BOOT | {"vm.pending", "guest.sent"},
    "start": BOOT | {"guest.sent"},
    "stop": {"stop.requested", "runtime.units.released", "network.unlinked",
             "network.namespace.removed", "network.removed"},
    "delete": {"disk.removed"},
    "restore": BOOT | {"vm.pending", "disk.cloned"},
    "recover": {"recovery.loaded", "recovery.reconnected", "recovery.cleanup",
                "recovery.reconciled", "recovery.finished", "network.removed"},
}


def plan(op, phases, select):
    missing = (REQUIRED[op] | set(PHASES)) - set(phases)
    require(not missing, f"{op}: missing checkpoints {missing}")
    if op in ("create", "restore"):
        require(phases.count("catalog.durable") >= 2, f"{op}: missing publication")
    counts = Counter()
    points = []
    publication = len(phases) - 1 - phases[::-1].index("catalog.durable")
    for index, phase in enumerate(phases):
        counts[phase] += 1
        n = counts[phase]
        if not select or select in (phase, f"{phase}#{n}"):
            points.append(((phase, n), index >= publication))
    require(points, f"{op}: no hit for {select}")
    return points


@contextmanager
def armed(s, point, action="kill"):
    phase, occurrence = point
    request = f"{phase} {action} {occurrence}"
    hit, request_path = s.control / "hit", s.control / "armed"
    hit.unlink(missing_ok=True)
    (s.control / "release").unlink(missing_ok=True)
    temp = s.control / "new"
    temp.write_text(request)
    temp.replace(request_path)
    try:
        yield hit
        require(hit.exists() and hit.read_text() == request, f"missed {request}")
    finally:
        request_path.unlink(missing_ok=True)


def crash(s, cmd, point):
    with armed(s, point):
        if cmd is None:
            s.launch()
        else:
            result = s.cli(*cmd)
            require(result.returncode == 1, f"expected interrupted request: {result}")
        require(s.proc.wait(timeout=10) == -signal.SIGKILL, f"broker survived {point}")


def prepare(s, backend, op):
    if op == "create":
        return create_cmd("target", backend), None
    if op == "recover":
        # Interrupt a second time while reclaiming a real uncommitted boot.
        crash(s, create_cmd("target", backend), ("vm.booted", 1))
        return None, None
    key = create(s, "target", backend)
    mark(s, "target", "original")
    if op == "stop":
        return ("stop", "target"), key
    if op == "restore":
        s.run("cp", "saved", "--from", "target")
    s.run("stop", "target")
    if op == "restore":
        s.run("rm", "target")
        return RESTORE, None
    return (START if op == "start" else ("rm", "target")), key


def verify(s, w, backend, op, key, committed):
    # A shutdown accepted before the crash can finish after the new broker
    # adopts the guest. Wait for the exit monitor before checking cleanup.
    if op == "stop":
        from chaos import eventually
        eventually(lambda: not json.loads(s.run("inspect", "target"))["running"],
                   "accepted shutdown never completed")
    running = committed and op in ("create", "restore", "start")
    if not running:
        w.resources()
    db = audit(s, f"{backend} {op} before retry")
    if op == "recover":
        s.boot()
        require(audit(s, f"{backend} repeated recovery") == db,
                "second recovery changed the durable catalog")
        w.resources()
    rows = [v for v in json.loads(s.run("ls", "vm", "--json")) if v["name"] == "target"]
    exists = {"create": committed, "restore": committed, "delete": not committed,
              "recover": False, "start": True, "stop": True}[op]
    require(len(rows) == int(exists), f"{op}: unexpected publication: {rows}")
    if exists:
        info = json.loads(s.run("inspect", "target"))
        require(key is None or info["id"] == key, f"{op}: original identity lost")
        require(info["running"] == running,
                f"{op}: unexpected state {info['state']}")
        if not info["running"]:
            require(s.run(*START) == key, f"{op}: failed to restart original")
    elif op == "restore":
        s.run(*RESTORE)
    else:
        create(s, "target", backend)
    if (key and exists) or op == "restore":
        check_disk(s, "target", "original")
    if op == "restore":
        require(s.run("exec", "target", "cat", "/run/witness") == "original",
                "restored guest lost memory")
        s.run("rm", "saved")
    s.run("exec", "target", "test", "-x", "/init")
    s.run("stop", "target")
    s.run("rm", "target")


def sweep(s, w, backend, op, select):
    cmd, key = prepare(s, backend, op)
    trace = s.control / "trace"
    trace.write_text("")
    try:
        if cmd is None:
            s.boot()
        else:
            s.run(*cmd)
        phases = trace.read_text().splitlines()
    finally:
        trace.unlink()
    print("trace", backend, op, *phases, flush=True)
    points = plan(op, phases, select)
    verify(s, w, backend, op, key, True)
    w.audit()
    for i, (point, committed) in enumerate(points, 1):
        phase, n = point
        print(f"{backend} {op} {i}/{len(points)} --point {phase}#{n}", flush=True)
        cmd, key = prepare(s, backend, op)
        crash(s, cmd, point)
        s.boot()
        verify(s, w, backend, op, key, committed)
        w.verify()
        print("verified", json.dumps(dict(backend=backend, operation=op, phase=phase,
                                          occurrence=n)), flush=True)
    return len(points)


def lose_vmm(s, w, backend):
    # Stop at an already verified VMM, before the workload is launched.
    from chaos import fail
    print(backend, "VMM death during existing VM startup", flush=True)
    cmd, key = prepare(s, backend, "start")
    w.track(key)
    with armed(s, ("vm.network.ready", 1), "pause") as hit, ThreadPoolExecutor(1) as pool:
        client = pool.submit(s.cli, *cmd)
        try:
            deadline = time.monotonic() + 15
            while not hit.exists():
                require(not client.done() and time.monotonic() < deadline, "startup never paused")
                time.sleep(.01)
            fail(f"pasiv-{key}.service", False, "kill")
        finally:
            (s.control / "release").touch()
        require(client.result().returncode == 1, "reported success after losing VMM")
    verify(s, w, backend, "start", key, False)
    w.verify()


QUICK = {"create": "unit.started#2", "start": "guest.sent", "stop": "stop.requested",
         "delete": "catalog.durable", "restore": "vm.booted", "recover": "recovery.reconciled"}


def run(s, args):
    passed = 0
    with environment(s, args) as w:
        ready = s.control / "ready"
        require(ready.exists() and ready.read_text() == str(s.proc.pid),
                "lifecycle requires ./build .#fault-injection")
        for backend in args.backends:
            w.setup(backend)
            for op in [args.operation] if args.operation else REQUIRED:
                passed += sweep(s, w, backend, op, QUICK[op] if args.quick else args.point)
                if op == "start" and not args.point:
                    lose_vmm(s, w, backend)
                    passed += 1
            w.finish()
    print(f"Verified {passed} lifecycle interruptions", flush=True)

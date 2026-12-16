"""Black-box process failures and timed interruptions against a release broker."""
from concurrent.futures import ThreadPoolExecutor
import errno
import json
import os
from pathlib import Path
import select
import signal
import subprocess as sp
import time

from storage import require
from witness import check_disk, create, environment, mark


NAME = "chaos"
START = ("run", "-d", "--no-create", NAME)
STOP = ("stop", NAME)


def eventually(test, message):
    deadline = time.monotonic() + 10
    while not test():
        require(time.monotonic() < deadline, message)
        time.sleep(.05)


def probe(s):
    # Exec travels over vsock even when the network worker is dead. Exercise
    # the Relai injection path all the way to an HTTP server in this guest.
    def http():
        try:
            r = sp.run([s.binary, "tunnel", NAME, "8080", "--stdio"], env=s.env,
                       user=65534, group=65534, extra_groups=[], timeout=2,
                       input=b"GET / HTTP/1.0\r\n\r\n", capture_output=True)
            return r.returncode == 0 and b"chaos-ok" in r.stdout
        except sp.TimeoutExpired:
            return False
    eventually(http, "guest tunnel unavailable")
    info = json.loads(s.run("inspect", NAME))
    require(info["running"] and not info["effective_online"], "guest lost Relai mode")


def main_pid(unit):
    return int(sp.check_output(["systemctl", "show", "-p", "MainPID", "--value", unit],
                               timeout=5))


def oom(group):
    # Read the counter while the kernel reclaims memory. systemd can remove
    # this cgroup as soon as its last process exits. Pin all file descriptors
    # before injection so a restarted service never receives a stale write.
    with ((group / "memory.events").open("rb", buffering=0) as events,
          (group / "memory.swap.max").open("r+b", buffering=0) as swap,
          (group / "memory.max").open("r+b", buffering=0) as limit):
        def kills():
            events.seek(0)
            return int(dict(line.split() for line in events)[b"oom_kill"])

        before = kills()
        limits = [(f, f.read().strip()) for f in (swap, limit)]
        poll = select.poll()
        poll.register(events, select.POLLPRI)
        try:
            swap.seek(0)
            swap.write(b"0")
            limit.seek(0)
            with ThreadPoolExecutor(max_workers=1) as pool:
                write = pool.submit(limit.write, b"4096")
                deadline = time.monotonic() + 5
                while kills() == before:
                    require(time.monotonic() < deadline, f"no OOM kill in {group}")
                    poll.poll(100)
                write.result()
        finally:
            for f, old in limits:
                try:
                    f.seek(0)
                    f.write(old)
                except OSError as e:
                    if e.errno not in (errno.ENOENT, errno.ENODEV):
                        raise


def fail(unit, relai, action):
    # Only ever target a broker-generated unit owned by the test VM.
    group = Path("/sys/fs/cgroup/system.slice") / unit
    leader = main_pid(unit)
    require(leader > 1, f"missing {unit}")
    pid = leader
    if relai:
        # The main process bridges packets. Kill the real Relai child.
        children = Path(f"/proc/{leader}/task/{leader}/children").read_text().split()
        require(len(children) == 1, f"expected one Relai child: {children}")
        pid = int(children[0])
        require(Path(f"/proc/{pid}/comm").read_text().strip() == "relai", "wrong worker")
    fd = os.pidfd_open(pid)
    try:
        members = set(map(int, (group / "cgroup.procs").read_text().split()))
        require(members == {pid, leader} and os.getpid() not in members,
                f"unexpected processes in {unit}: {members}")
        if action == "oom":
            oom(group)
        else:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        require(select.select([fd], [], [], 5)[0], f"{unit} survived {action}")
    finally:
        os.close(fd)
    if relai:
        eventually(lambda: main_pid(unit) not in (0, leader), "Relai worker did not restart")


def kill_broker(s):
    require(s.proc.poll() is None, "broker exited before injection")
    s.proc.kill()
    require(s.proc.wait(timeout=5) == -signal.SIGKILL, "expected broker death")


def components(s, w, key):
    vmm = f"pasiv-{key}.service"
    worker = f"pasiv-relai-pv{key[:12]}.service"
    probe(s)
    for action in ("kill", "oom"):
        print("Relai", action, flush=True)
        s.run("exec", NAME, "touch", "/run/continuity")
        fail(worker, True, action)
        s.run("exec", NAME, "test", "-f", "/run/continuity")
        probe(s)
        w.check_live()
    for action in ("kill", "oom", "broker-down"):
        print("VMM", action, flush=True)
        if action == "broker-down":
            kill_broker(s)
        fail(vmm, False, action)
        if action == "broker-down":
            s.boot()
        eventually(lambda: not json.loads(s.run("inspect", NAME))["running"],
                   "dead VMM still reported running")
        w.resources()
        w.check_live()
        require(s.run(*START) == key, "changed VM identity")
        check_disk(s, NAME, key)
        probe(s)


def timed(s, key, command, delay=None):
    # Wait for an external effect to prove the request actually started.
    # Otherwise an early kill can just prevent the CLI from connecting.
    if command == START:
        event = Path("/run/netns") / ("pv" + key[:12])
    else:
        event = Path("/proc") / str(main_pid(f"pasiv-{key}.service"))
    require(event.exists() != (command == START), f"unexpected state of {event}")
    with ThreadPoolExecutor(max_workers=1) as pool:
        client = pool.submit(s.cli, *command)
        while event.exists() != (command == START) and not client.done():
            time.sleep(.002)
        begin = time.monotonic()
        if delay is None:
            s.success(client.result())
            return time.monotonic() - begin
        time.sleep(delay)
        hit = not client.done()
        if hit:
            kill_broker(s)
        result = client.result()
        if hit:
            s.boot()
            if result.returncode == 1:
                return True
        s.success(result)
        return False


def interrupt(s, w, key, steps):
    """Stratify delays over measured operation durations, independent of broker hooks."""
    if not steps:
        return
    duration = {command: timed(s, key, command) for command in (STOP, START)}
    # Shuffle each action's strata independently. A completed command must
    # never count as a successful interruption. Retry a miss earlier.
    plan = []
    for command, count in ((START, (steps + 1) // 2), (STOP, steps // 2)):
        for i in range(count):
            plan.append((command, (i + s.rng.random()) / count))
    s.rng.shuffle(plan)
    for step, (command, fraction) in enumerate(plan):
        delay = fraction * duration[command]
        for _ in range(4):
            if command == START:
                s.run(*STOP)
            print("interrupt", step, command[0], f"{delay:.4f}s", flush=True)
            hit = timed(s, key, command, delay)
            info = json.loads(s.run("inspect", NAME))
            require(info["id"] == key, "interrupted operation changed VM identity")
            w.check_live()
            if not info["running"]:
                w.resources()
                require(s.run(*START) == key, "could not start recovered VM")
            check_disk(s, NAME, key)
            if hit:
                break
            delay *= .5
        else:
            raise AssertionError(f"missed interruption of {command}")


def run(s, args):
    with environment(s, args) as w:
        for backend in args.backends:
            print("chaos", backend, flush=True)
            w.setup(backend)
            key = create(s, NAME, backend, "sh", "-ec",
                         "echo chaos-ok >/run/index.html; exec busybox httpd -f -p 8080 -h /run")
            w.track(key)
            mark(s, NAME, key)
            components(s, w, key)
            interrupt(s, w, key, args.steps)
            s.run(*STOP)
            s.run("rm", NAME)
            w.verify()
            w.finish()

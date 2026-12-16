"""Finite-state Pasiv lifecycle specification. See docs/lifecycle-model.md."""

import argparse
from collections import Counter, deque
from typing import NamedTuple


NAMES = ("new", "peer", "donor")
DONOR = 2
FAULTS = ("late-start", "late-stop", "forget-id", "keep-uid", "double-attach",
          "boot-donor", "leak-network", "block-restart", "skip-gc", "retry-forever")


class VM(NamedTuple):
    row: str = "absent"
    identity: str = ""
    disk: str = ""
    published: bool = False  # History bit, independent of catalog cleanup.
    uid: int = 0
    attached: bool = False
    mounted: bool = False  # Actual secondary disk held by a live VMM.
    network: bool = False
    unit: str = "none"
    job: str = ""
    shutdown: bool = False


def saved(name):
    return VM("stopped", name, name, True)


class State(NamedTuple):
    vms: tuple = (VM(), saved("peer"), saved("donor"))
    phase: str = "ready"
    target: int = 0

    def change(self, i, **fields):
        vms = list(self.vms)
        vms[i] = vms[i]._replace(**fields)
        return self._replace(vms=tuple(vms))

    def enter(self, phase, target=0):
        return State(self.vms, phase, target)


def lent(s):
    return any(v.attached for v in s.vms)


def clients(s, fault):
    if s.phase != "ready":
        return
    if not s.vms[0].disk and s.vms[0].row == "absent":
        yield "create new", s.change(0, disk="new").enter("stage")
    for i, v in enumerate(s.vms):
        name = NAMES[i]
        if v.row == "running":
            if v.unit == "live" and not v.shutdown:
                yield f"shutdown {name}", s.change(i, shutdown=True)
            yield f"kill {name}", s.enter("cleanup", i)
        if v.row != "stopped":
            continue
        if (i != DONOR or not lent(s) or fault == "boot-donor") and (
                fault != "block-restart" or i != 0):
            yield f"start {name}", s.enter("prepare", i)
        if v.attached:
            yield f"detach {name}", s.change(i, attached=False)
        elif i != DONOR and s.vms[DONOR].row == "stopped" and (
                not lent(s) or fault == "double-attach"):
            yield f"attach donor to {name}", s.change(i, attached=True)


def external(s):
    # Neither the system manager nor a guest needs a live broker to progress.
    for i, v in enumerate(s.vms):
        name = NAMES[i]
        if v.job == "start":
            yield f"systemd starts {name}", s.change(i, unit="live", job="", mounted=v.attached)
        if v.job == "stop":
            yield f"systemd releases {name}", s.change(i, unit="none", job="", shutdown=False, mounted=False)
        if v.shutdown:
            yield f"guest {name} exits", s.change(i, unit="dead", shutdown=False, mounted=False)


def broker(s, fault):
    i = s.target
    v = s.vms[i]
    name = NAMES[i]
    if s.phase == "down":
        yield "restart broker", s.enter("recover")
    elif s.phase == "ready":
        for j, vm in enumerate(s.vms):
            if vm.row == "running" and vm.unit == "dead":
                yield f"observe {NAMES[j]} exit", s.enter("cleanup", j)
    elif s.phase == "stage":
        yield "commit pending new", s.change(0, row="pending", identity=name).enter("prepare")
    elif s.phase == "prepare":
        yield f"configure network {name}", s.change(i, network=True).enter("launch", i)
    elif s.phase == "launch":
        yield f"submit start {name}", s.change(i, job="start").enter("boot", i)
    elif s.phase == "boot":
        if v.unit == "dead":
            yield f"boot failed {name}", s.enter("cleanup", i)
        elif v.unit == "live":
            yield f"commit running {name}", s.change(
                i, row="running", uid=i + 1, published=True).enter("ready")
    elif s.phase in ("cleanup", "recover"):
        recovering = s.phase == "recover"
        if (recovering and v.row == "running" and v.unit == "live"
                and (not v.job or fault == "late-stop")):
            yield f"adopt {name}", advance(s)
            return
        # A missing unit alone cannot discharge an in-flight start.
        if v.job and not (recovering and fault == "late-start" and
                          v.job == "start" and v.row in ("pending", "absent")):
            return
        if v.unit != "none":
            yield f"submit stop {name}", s.change(i, job="stop")
        elif v.network and fault != "leak-network":
            if fault == "retry-forever":
                yield f"retry network cleanup {name}", s
            else:
                yield f"remove network {name}", s.change(i, network=False)
        elif v.row == "pending":
            yield f"discard pending {name}", s.change(i, row="absent", identity="")
        elif v.row == "absent" and v.disk and fault != "skip-gc":
            yield f"collect {name} disk", s.change(i, disk="")
        else:
            if v.row == "running":
                s = s.change(i, row="stopped", uid=v.uid if fault == "keep-uid" else 0,
                             identity="" if fault == "forget-id" else v.identity)
            yield f"finish cleanup {name}", advance(s) if recovering else s.enter("ready")
    else:
        raise ValueError(s.phase)


def advance(s):
    if s.target + 1 == len(NAMES):
        return s.enter("ready")
    return s.enter("recover", s.target + 1)


def progress(s, fault):
    yield from external(s)
    yield from broker(s, fault)


def events(s, fault):
    yield from progress(s, fault)
    yield from clients(s, fault)
    if s.phase != "down":
        yield "broker crash", s.enter("down")
    if s.phase in ("stage", "prepare", "launch", "boot"):
        yield "startup failed", s.enter("cleanup", s.target)
    for i, v in enumerate(s.vms):
        if v.job == "start":
            yield f"systemd fails {NAMES[i]}", s.change(i, job="", unit="dead")
        if v.unit == "live":
            yield f"unexpected exit {NAMES[i]}", s.change(i, unit="dead", shutdown=False, mounted=False)


def safety(s):
    if sum(v.attached for v in s.vms) > 1:
        return "multiple receivers reserve donor disk"
    writers = {}
    for i, v in enumerate(s.vms):
        name = NAMES[i]
        if v.published and v.row not in ("running", "stopped"):
            return f"{name} lost committed VM"
        if v.row != "absent" and (v.identity != name or v.disk != name):
            return f"{name} lost VM or disk identity"
        if v.row == "stopped" and v.uid:
            return f"{name} stopped with VMM UID"
        if v.unit == "live":
            if not v.disk:
                return f"{name} orphaned unit after disk collection"
            for disk in [v.disk] + (["donor"] if v.mounted else []):
                if disk in writers:
                    return f"{writers[disk]} and {name} both write {disk}"
                writers[disk] = name
        if v.mounted != (v.unit == "live" and v.attached):
            return f"{name} live disk differs from reservation"
    donor = s.vms[DONOR]
    if lent(s) and (donor.row != "stopped" or donor.unit == "live" or donor.job == "start"):
        return "donor in use while lent"


def settled(s, fault):
    if s.phase != "ready":
        return "recovery or operation stuck"
    for i, v in enumerate(s.vms):
        name = NAMES[i]
        if v.row == "running":
            if v.unit != "live" or not v.network or v.uid != i + 1:
                return f"{name} missing runtime"
        elif v.unit != "none" or v.network:
            return f"{name} orphaned unit or network"
        elif v.row == "pending" or (v.row == "absent" and v.disk):
            return f"{name} abandoned creation"
        elif v.row == "stopped" and not (i == DONOR and lent(s)):
            if not startable(s, i, fault):
                return f"{name} cannot restart with saved disk"


def startable(s, i, fault):
    # Replay an ordinary successful boot in isolation using real model edges.
    for action, t in clients(s, fault):
        if action == f"start {NAMES[i]}":
            seen = set()
            while t not in seen:
                seen.add(t)
                if t.phase == "ready":
                    v = t.vms[i]
                    return (v.row == "running" and v.unit == "live" and
                            v.disk == s.vms[i].disk and v.identity == s.vms[i].identity)
                steps = list(progress(t, fault))
                if len(steps) != 1:
                    break
                t = steps[0][1]
    return False


class Violation(Exception):
    def __init__(self, reason, parents, state, suffix=()):
        trace = []
        while parents[state]:
            previous, action = parents[state]
            trace.append((action, state))
            state = previous
        self.trace = list(reversed(trace)) + list(suffix)
        lines = [reason, f"initial {state}"]
        for n, (action, after) in enumerate(self.trace, 1):
            changes = [f"{NAMES[i]}.{key}={value!r}"
                       for i, vm in enumerate(after.vms)
                       for key, value in vm._asdict().items() if value != getattr(state.vms[i], key)]
            phase = after.phase
            if phase not in ("ready", "down"):
                phase += f"[{NAMES[after.target]}]"
            lines.append(f"{n}. {action} -> {phase}" + "".join(f" {c}" for c in changes))
            state = after
        super().__init__("\n".join(lines))


def check(fault=None):
    parents = {State(): None}
    queue = deque(parents)
    counts = Counter()
    while queue:
        s = queue.popleft()
        reason = safety(s)
        if reason:
            raise Violation(reason, parents, s)
        counts["states"] += 1
        for action, t in events(s, fault):
            counts["edges"] += 1
            if t not in parents:
                parents[t] = s, action
                queue.append(t)

    # Every maximal continuation without additional faults or clients must
    # settle. A reachable cycle in this subgraph is a non-converging schedule.
    done = set()
    path = {}

    def visit(s):
        if s in done:
            return
        if s in path:
            raise Violation("progress cycle", parents, s, list(path.values())[list(path).index(s):])
        steps = list(progress(s, fault))
        if not steps:
            counts["settled"] += 1
            reason = settled(s, fault)
            if reason:
                raise Violation(reason, parents, s)
        for action, t in steps:
            path[s] = action, t
            visit(t)
            del path[s]
        done.add(s)

    for s in parents:
        visit(s)
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fault", choices=FAULTS, help="enable one negative control")
    args = parser.parse_args()
    try:
        counts = check(args.fault)
    except Violation as error:
        parser.exit(1, f"Violation: {error}\n")
    print(f"Checked {counts['states']} states, {counts['edges']} transitions, "
          f"{counts['settled']} settled states")

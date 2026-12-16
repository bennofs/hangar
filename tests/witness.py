"""Independent workload and host resource checks for lifecycle failures."""
from contextlib import contextmanager
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess as sp
import tempfile

from storage import audit, require


def create_cmd(name, backend, *command):
    args = ("run", name, "-d", "--initrd", "--blank", "64MiB", "--memory", "512",
            "--relai", "--backend", backend)
    return args + ("--", *command) if command else args


def create(s, name, backend, *command):
    return s.run(*create_cmd(name, backend, *command))


def mark(s, name, token):
    # The tools initrd never mounts the blank disk. Its /run is volatile.
    s.run("exec", name, "sh", "-ec",
          'echo "$1" >/dev/vda; sync; echo "$1" >/run/witness', "sh", token)


def check_disk(s, name, token, device="/dev/vda"):
    actual = s.run("exec", name, "head", "-c", str(len(token)), device)
    require(actual == token, f"{name}: wrong marker on {device}: {actual!r}")


def inventory():
    # Compare against a baseline on the dedicated test host. This also catches
    # leaks from a create that died before returning an ID to the client.
    units = sp.check_output(["systemctl", "list-units", "--all", "--output=json",
                             "pasiv-*.service"], timeout=10)
    tables = sp.check_output(["nft", "list", "tables"], text=True, timeout=10)
    return {
        "units": {u["unit"] for u in json.loads(units)},
        "links": {n for _, n in socket.if_nameindex() if re.fullmatch("pv[0-9a-f]{12}", n)},
        "namespaces": {p.name for p in Path("/run/netns").glob("pv*")},
        "firewall": set(re.findall(r"^table inet (pv[0-9a-f]{12})$", tables, re.M)),
        "runtime": {p.name for p in Path("/run").glob("pasiv-relai-pv*")},
    }


class Witnesses:
    def __init__(self, suite):
        self.s = suite
        self.before = inventory()
        self.ids = {}

    def track(self, key):
        require(re.fullmatch("[0-9a-f]{24}", key), f"invalid VM ID: {key!r}")
        require("pv" + key[:12] not in self.before["namespaces"],
                f"VM name collision with pre-existing namespace: {key}")

    def setup(self, backend):
        self.backend = backend
        for name in ("live", "parked", "spare"):
            key = create(self.s, name, backend)
            self.track(key)
            self.ids[name] = key
            mark(self.s, name, key)
            if name != "live":
                self.s.run("stop", name)
        self.s.run("disk", "attach", "parked", "spare")
        self.audit()

    def resources(self):
        actual = inventory()
        expected = {k: set(v) for k, v in self.before.items()}
        if self.ids:
            key = self.ids["live"]
            iface = "pv" + key[:12]
            expected["units"].update((f"pasiv-{key}.service", f"pasiv-relai-{iface}.service"))
            for k in ("links", "namespaces", "firewall"):
                expected[k].add(iface)
            expected["runtime"].add("pasiv-relai-" + iface)
        for k, values in actual.items():
            require(values == expected[k],
                    f"{k}: unexpected {values - expected[k]}, missing {expected[k] - values}")

    def audit(self):
        db = audit(self.s, "witnesses")
        require(not db["images"] and set(db["vms"]) == set(self.ids.values()),
                f"unexpected catalog after cleanup: {list(db['vms'])}, {list(db['images'])}")
        for name, key in self.ids.items():
            entry = db["vms"][key]
            running = name == "live"
            donor = self.ids["spare"] if name == "parked" else None
            expected = dict(name=name, id=key, running=running, attached=donor, initrd=True,
                            memory=512, online=False, pending=False)
            info = json.loads(self.s.run("inspect", name))
            for field, value in expected.items():
                require(info[field] == entry[field] == value, f"{name}: changed {field}")
            require(info["backend"] == entry["backend"] and
                    info["backend"].lower() == self.backend.replace("-", ""),
                    f"{name}: changed backend")
            require(info["state"] == ("running" if running else "stopped"),
                    f"{name}: unexpected state {info['state']}")
        self.resources()

    def check_live(self):
        s = self.s
        check_disk(s, "live", self.ids["live"])
        require(s.run("exec", "live", "cat", "/run/witness") == self.ids["live"],
                "unrelated running VM lost volatile state")

    def verify(self):
        # Check for leaks *before* a reboot could clean them up.
        self.audit()
        self.check_live()
        s = self.s
        require(s.run("run", "parked", "-d", "--no-create") == self.ids["parked"],
                "stopped VM changed identity")
        check_disk(s, "parked", self.ids["parked"])
        check_disk(s, "parked", self.ids["spare"], "/dev/vdb")
        s.run("stop", "parked")
        self.audit()

    def finish(self):
        self.s.run("stop", "live")
        self.s.run("disk", "detach", "parked")
        for key in self.ids.values():
            self.s.run("rm", key)
        self.ids.clear()
        self.audit()


@contextmanager
def environment(s, args):
    w = Witnesses(s)
    s.db = Path(tempfile.mkdtemp(dir=args.store.resolve(strict=True), prefix="pasiv-lifecycle-"))
    s.env["PASIV_ROOT"] = str(s.db)
    print("disposable lifecycle store", s.db, flush=True)
    try:
        s.boot()
        yield w
    finally:
        try:
            # Release any paused request before restarting for cleanup.
            (s.control / "armed").unlink(missing_ok=True)
            (s.control / "release").touch()
            s.boot()
            vms = json.loads(s.run("ls", "vm", "--json"))
            # Attempt every shutdown even if one guest has broken cleanup.
            s.success(*(s.cli("kill", vm["id"]) for vm in vms))
            for vm in vms:
                if json.loads(s.run("inspect", vm["id"]))["attached"]:
                    s.run("disk", "detach", vm["id"])
            for vm in vms:
                s.run("rm", vm["id"])
            w.ids.clear()
            w.resources()
        except Exception:
            print("cleanup failed, retained store", s.db, flush=True)
            raise
        finally:
            s.stop()
        shutil.rmtree(s.db)

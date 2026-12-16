"""Run a real rootless sandbox against local static DNS, with no external traffic."""
from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile
import time

runsc, busybox, relai = map(Path.resolve, map(Path, sys.argv[1:]))
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "rootfs").mkdir()
    shutil.copy(busybox, root / "rootfs/busybox")
    shutil.copy(relai, root / "relai")
    (root / "relai.toml").write_text(f"""
policies = ["policy.toml"]
[log]
directory = "{root}/logs"
""")
    (root / "policy.toml").write_text("""
[dns]
'allowed.test' = ['192.0.2.42']
""")

    def run(name):
        spec = {
            "ociVersion": "1.0.2",
            "root": {"path": "rootfs", "readonly": True},
            "process": {"user": {"uid": 0, "gid": 0}, "cwd": "/",
                        "args": ["/busybox", "nslookup", "-type=A", name, "1.1.1.1"]},
            "linux": {"namespaces": [{"type": t} for t in ("pid", "mount", "network", "ipc", "uts")]},
        }
        (root / "config.json").write_text(json.dumps(spec))
        return subprocess.run([runsc, f"--root={root}/state", "--rootless", "--network=sandbox",
                               f"--passt-binary={root}/relai", "run", "test"], cwd=root,
                              timeout=10, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    result = run("allowed.test")
    assert result.returncode == 0 and b"192.0.2.42" in result.stdout, result
    result = run("denied.test")
    assert result.returncode != 0 and b"REFUSED" in result.stdout.upper(), result

    def running():
        for path in Path("/proc").glob("[0-9]*/exe"):
            try:
                if path.readlink() == root / "relai":
                    return True
            except OSError:
                continue
        return False

    for _ in range(100):
        if not running():
            break
        time.sleep(0.01)
    else:
        raise AssertionError("daemon survived sandbox closure")

"""Run inside lifecycle.sh's isolated scope, with the unprivileged CLI."""
import json
import os
import select
import subprocess
import sys
import time

bin_path = sys.argv[1]


def cli(*args, fail=False):
    result = subprocess.run([bin_path, *args], capture_output=True, timeout=30)
    assert bool(result.returncode) == fail, (args, result)
    return result.stdout


def session(*args):
    return subprocess.Popen([bin_path, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def write(client, data):
    client.stdin.write(data)
    client.stdin.flush()


def until(client, marker):
    output = b""
    deadline = time.monotonic() + 15
    while marker not in output:
        assert select.select([client.stdout], [], [], max(0, deadline - time.monotonic()))[0], output[-200:]
        buf = os.read(client.stdout.fileno(), 8192)
        assert buf, (client.poll(), output[-200:])
        output += buf
    return output


def detach(client):
    write(client, b"\x10")
    time.sleep(.05)
    write(client, b"\x11")
    assert client.wait(timeout=5) == 0


def check_state(name, running, trash):
    for _ in range(100):
        vm = json.loads(cli("inspect", name))
        if vm["running"] == running and vm["trash"] == trash:
            return
        time.sleep(.05)
    raise AssertionError(vm)


cli("run", "--no-create", "missing", fail=True)
cli("inspect", "missing", fail=True)
client = session("run", "term", "--memory", "256", "-t", "--", "sh")
write(client, b"var=before; echo ready-$var\n")
until(client, b"ready-before")
cli("attach", "term", fail=True)
cli("run", "copy", "-d", "-f", "term")
assert client.wait(timeout=10) == 0
for name in ("term", "copy"):
    check_state(name, True, False)
    client = session("attach", name)
    write(client, b"echo fork-$var\n")
    until(client, b"fork-before")
    detach(client)
    cli("kill", name)
    check_state(name, False, False)
cli("rm", "copy")
for flags in (["--memory", "64"], ["--from", "base"], ["--cpus", "0"], ["--fresh"]):
    cli("run", "term", *flags, fail=True)
client = session("run", "term", "--no-create")
write(client, b"test -t 0 && echo terminal-$((3+5))\n")
until(client, b"terminal-8")
detach(client)
client = session("attach", "term")
write(client, b"echo live-$((2+2))\n")
until(client, b"live-4")
detach(client)
cli("stop", "term")
client = session("run", "term")
write(client, b"exit 7\n")
assert client.wait(timeout=10) == 7
check_state("term", False, True)
assert any(v["name"] == "term" and v["trash"] for v in json.loads(cli("ls", "vm", "--json")))
cli("run", "term", "-d", "--memory", "256")
check_state("term", True, False)
cli("stop", "term")
client = session("run", "term", "--tty=false", "--", "sh", "-c", "test ! -t 0")
assert client.wait(timeout=10) == 0
check_state("term", False, False)
client = session("run", "-t", "term", "--", "sh", "-c", "test -t 0")
assert client.wait(timeout=10) == 0
check_state("term", False, False)
cli("rm", "term")

# Output larger than the PTY and queue must drain even with no subscriber.
cli("run", "drain", "-dt", "--memory", "256", "--", "sh", "-c",
    "busybox yes old-output | busybox head -c 2097152; touch /run/drained; exec sh")
cli("exec", "drain", "sh", "-c", "while ! test -f /run/drained; do sleep .05; done")
client = session("attach", "drain")
write(client, b"echo live-$((3+4))\n")
assert b"old-output" not in until(client, b"live-7")
detach(client)
cli("kill", "drain")
cli("rm", "drain")


# Without a PTY, attachment preserves separate streams and binary input.
cli("run", "pipes", "-d", "--memory", "256", "--", "sh", "-c", "cat; echo done >&2")
data = b"before\x10\x11after\x00"
result = subprocess.run([bin_path, "attach", "pipes"], input=data, capture_output=True, timeout=10)
assert (result.returncode, result.stdout, result.stderr) == (0, data, b"done\n"), result
cli("attach", "pipes", fail=True)
cli("stop", "pipes")
cli("rm", "pipes")

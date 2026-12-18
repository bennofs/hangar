"""Run with sudo unshare -n python3 tests/pod.py target/debug/relai."""
from contextlib import ExitStack
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile


def run(*args):
    return subprocess.check_output(args, timeout=5)


def stop(process):
    process.terminate()
    process.wait(timeout=5)


def main(binary):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for interfaces in ([], ["eth0", "config"], ["eth1", "config"] * 2):
            invalid = subprocess.run([binary, "pod", *interfaces], cwd=root,
                                     capture_output=True, timeout=5)
            assert invalid.returncode != 0 and b"interface" in invalid.stderr.lower()
        run("ip", "link", "set", "lo", "up")
        run("ip", "addr", "add", "192.0.2.99/32", "dev", "lo")
        server = stack.enter_context(socket.socket())
        server.bind(("192.0.2.99", 0))
        server.listen()
        server.settimeout(4)
        port = server.getsockname()[1]
        args = [binary, "pod"]
        clients = []
        for i in (1, 2):
            interface = f"eth{i}"
            peer = subprocess.Popen(["unshare", "-n", "sh", "-c", "echo ready; exec sleep 30"],
                                    stdout=subprocess.PIPE)
            stack.callback(stop, peer)
            assert peer.stdout.readline() == b"ready\n"
            client = ["nsenter", "-n", "-t", str(peer.pid)]
            clients.append(client)
            run("ip", "link", "add", interface, "type", "veth", "peer", "name", "eth0",
                "netns", str(peer.pid))
            run(*client, "ip", "link", "set", "eth0", "up")
            run(*client, "ip", "addr", "add", "10.0.2.15/24", "dev", "eth0")
            run(*client, "ip", "route", "add", "default", "via", "10.0.2.2")
            config = f"config{i}"
            (root / config).write_text(f'policies = ["policy{i}"]\n')
            (root / f"policy{i}").write_text(f'''[dns]
"mirror.test" = ["192.0.2.{i}"]
[[rules]]
mode = "pass"
protocol = "tcp"
host = "192.0.2.99"
port = {port}
''')
            args.extend([interface, config])
        gateway = subprocess.Popen(args, cwd=root, stderr=subprocess.PIPE)
        stack.callback(stop, gateway)
        assert select.select([gateway.stderr], [], [], 5)[0], "gateway startup timed out"
        line = gateway.stderr.readline()
        assert line == b"ready\n", line
        for i, client in enumerate(clients, 1):
            answer = run(*client, "busybox", "nslookup", "mirror.test", "10.0.2.2")
            assert f"192.0.2.{i}".encode() in answer, answer
            assert (root / "relai-logs" / f"eth{i}").is_dir()
        # Both peers use the same source IP, source port and destination.
        connections = []
        for i, client in enumerate(clients, 1):
            script = f"""
import socket
with socket.socket() as sock:
    sock.settimeout(4)
    sock.bind(("10.0.2.15", 23456))
    sock.connect(("192.0.2.99", {port}))
    sock.sendall(b"{i}")
    assert sock.recv(1) == b"{i}"
"""
            proc = subprocess.Popen([*client, sys.executable, "-c", script])
            stack.callback(stop, proc)
            conn = stack.enter_context(server.accept()[0])
            conn.settimeout(4)
            assert conn.recv(1) == str(i).encode()
            connections.append((proc, conn))
        for i, (proc, conn) in enumerate(connections, 1):
            conn.sendall(str(i).encode())
            assert proc.wait(timeout=5) == 0
        stop(gateway)
        assert gateway.returncode == 0


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())

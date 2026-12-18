"""Exercise the CLI, descriptor framing and logging with real child processes."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

RELAI = Path(sys.argv.pop(1)).resolve()
MAC = bytes([2] * 6)
GATEWAY = bytes([2] * 5 + [3])
ARP = (b'\xff'*6 + MAC + bytes.fromhex("0806 0001 0800 0604 0001") +
       MAC + bytes([10, 0, 2, 15]) + bytes(6) + bytes([10, 0, 2, 2]))


def datagram(dst, src=2345):
    def checksum(b):
        total = sum(struct.unpack("!10H", b))
        while total >> 16:
            total = (total & 65535) + (total >> 16)
        return struct.pack("!H", 65535 - total)

    ip = bytes.fromhex("45 00 0020 0000 4000 40 11 0000 0a00020f 7f000001")
    return (GATEWAY + MAC + b"\x08\x00" + ip[:10] + checksum(ip) + ip[12:] +
            struct.pack("!HHHH", src, dst, 12, 0) + b"test")


@contextmanager
def process(root, args, descriptors):
    read, write = os.pipe()
    p = subprocess.Popen([RELAI, "run", "--config", root / "config", *args,
                          "--ready-fd", str(write)], pass_fds=[write, *(s.fileno() for s in descriptors)])
    os.close(write)
    try:
        yield p, read
    finally:
        os.close(read)
        if p.poll() is None:
            p.terminate()
        assert p.wait(3) == 0


class Process(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / "config"
        self.logs = self.root / "logs"
        self.pcap = self.root / "pcap"
        self.capture = f'[pcap]\nenabled=true\ndirectory="{self.pcap}"\n'
        self.base = f'[log]\ndirectory="{self.logs}"\n'
        self.config.write_text(self.base)

    def test_stream_and_capture(self):
        self.config.write_text(self.base + self.capture)
        with self.stream() as (guest, link):
            with process(self.root, ["--fd", str(link.fileno())], [link]) as (p, ready):
                self.assertEqual(os.read(ready, 1), b"1")
                frame = struct.pack("!I", len(ARP)) + ARP
                guest.sendall(frame[:2])
                guest.sendall(frame[2:] + frame)
                for _ in range(2):
                    self.assertEqual(guest.recv(4, socket.MSG_WAITALL), frame[:4])
                    self.assertEqual(guest.recv(42, socket.MSG_WAITALL)[:12], MAC + GATEWAY)
                guest.close()
                self.assertEqual(p.wait(2), 0)
        data = subprocess.check_output([RELAI, "pcap", self.pcap])
        self.assertEqual(data.count(b"\x0a\x0d\x0d\x0a"), 1)
        self.assertEqual(data.count(ARP), 2)
        self.assertEqual(len(list(self.pcap.iterdir())), 1)
        self.assertEqual(list(self.logs.iterdir()), [])

    def test_follow_across_flush_and_rotation(self):
        # A section header and four padded 42-byte packets fit in 352 bytes.
        self.config.write_text(self.base + self.capture + "segment_bytes=352\n")
        with self.stream(socket.SOCK_DGRAM) as (guest, link):
            with process(self.root, ["--ethernet-fd", str(link.fileno())], [link]) as (_, ready):
                self.assertEqual(os.read(ready, 1), b"1")
                with subprocess.Popen([RELAI, "pcap", self.pcap, "--follow"],
                                      stdout=subprocess.PIPE) as reader:
                    live = bytearray()
                    try:
                        for expected in [200, 352, 552]:
                            guest.send(ARP)
                            self.assertEqual(guest.recv(42)[:12], MAC + GATEWAY)
                            while len(live) < expected:
                                self.assertTrue(select.select([reader.stdout], [], [], 3)[0])
                                chunk = os.read(reader.stdout.fileno(), 4096)
                                self.assertTrue(chunk)
                                live.extend(chunk)
                            self.assertEqual(len(live), expected)
                    finally:
                        reader.terminate()
        self.assertEqual(len(list(self.pcap.iterdir())), 2)
        self.assertEqual(live, subprocess.check_output([RELAI, "pcap", self.pcap]))
        self.assertEqual(live.count(ARP), 3)

    @contextmanager
    def stream(self, kind=socket.SOCK_STREAM):
        a, b = socket.socketpair(type=kind)
        with a, b:
            a.settimeout(2)
            yield a, b

    def test_reload_below_usage(self):
        with socket.socket(type=socket.SOCK_DGRAM) as upstream, self.stream(socket.SOCK_DGRAM) as (guest, link):
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(.3)
            port = upstream.getsockname()[1]
            settings = self.root / "settings.toml"
            settings.write_text("[limits]\nflows=2\n")
            (self.root / "policy").write_text(
                f"[[rules]]\nmode='pass'\nprotocol='udp'\nhost='127.0.0.1'\nport={port}\n")
            self.config.write_text('settings="settings.toml"\npolicies=["policy"]\n' +
                                   f'audit_socket="{self.root}/audit"\n' + self.base +
                                   f'[pcap]\ndirectory="{self.pcap}"\n')
            def flow(src):
                guest.send(datagram(port, src))
                return upstream.recvfrom(8)[1]

            def wait_limit(limit):
                for _ in range(100):
                    with socket.socket(socket.AF_UNIX) as s:
                        s.settimeout(2)
                        s.connect(str(self.root / "audit"))
                        s.sendall(bytes([2, 0]))
                        with s.makefile() as reader:
                            usage = json.load(reader)
                    if usage["settings"]["limits"]["flows"] == limit:
                        return usage
                    time.sleep(.02)
                self.fail(f"settings did not reload: {usage}")

            with process(self.root, ["--ethernet-fd", str(link.fileno())], [link]) as (_, ready):
                self.assertEqual(os.read(ready, 1), b"1")
                peers = [flow(1234), flow(1235)]
                settings.write_text("[limits]\nflows=1\n[pcap]\nenabled=true\n")
                self.assertEqual(wait_limit(1)["flows"], 2)
                self.assertEqual(peers, [flow(1234), flow(1235)])
                with self.assertRaises(TimeoutError):
                    flow(1236)
                settings.write_text("[limits]\nflows=3\n")
                usage = wait_limit(3)
                self.assertFalse(usage["pcap"]["enabled"])
                self.assertGreater(usage["pcap"]["used_bytes"], 0)
                flow(1236)
                self.assertEqual(wait_limit(3)["flows"], 3)

    def test_reload_and_raw(self):
        with socket.socket(type=socket.SOCK_DGRAM) as upstream, self.stream(socket.SOCK_DGRAM) as (guest, link):
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(0.2)
            port = upstream.getsockname()[1]
            data = datagram(port)
            allow = f"[[rules]]\nmode='pass'\nprotocol='udp'\nhost='127.0.0.1'\nport={port}\n"
            outer = self.root / "outer.toml"
            outer.write_text(allow)
            (self.root / "inner.toml").write_text(allow)
            self.config.write_text('policies=["outer.toml","inner.toml"]\n' + self.base)
            with process(self.root, ["--ethernet-fd", str(link.fileno())], [link]) as (_, ready):
                self.assertEqual(os.read(ready, 1), b"1")
                guest.send(data)
                self.assertEqual(upstream.recv(8), b"test")
                outer.write_text("invalid policy")
                time.sleep(.35)
                guest.send(data)
                self.assertEqual(upstream.recv(8), b"test")
                replacement = self.root / "replacement"
                replacement.write_text("")
                replacement.replace(outer)
                time.sleep(.35)
                guest.send(data)
                with self.assertRaises(TimeoutError):
                    upstream.recv(8)

    @unittest.skipUnless(os.environ.get("RELAI_TEST_TMPFS"), "needs isolated tmpfs")
    def test_full_disk(self):
        self.config.write_text(self.base + self.capture)
        with self.stream(socket.SOCK_DGRAM) as (guest, link):
            with process(self.root, ["--ethernet-fd", str(link.fileno())], [link]) as (_, ready):
                self.assertEqual(os.read(ready, 1), b"1")
                guest.send(datagram(8080))
                for _ in range(100):
                    if any(f.stat().st_size for f in self.logs.iterdir()):
                        break
                    time.sleep(.01)
                with (self.root / "padding").open("wb") as fill:
                    free = os.statvfs(self.root)
                    self.assertLessEqual(free.f_blocks * free.f_frsize, 1024 * 1024)
                    os.posix_fallocate(fill.fileno(), 0, free.f_bavail * free.f_frsize)
                    self.assertEqual(os.statvfs(self.root).f_bavail, 0)
            record = json.loads(subprocess.check_output([RELAI, "logs", self.logs]))
            self.assertEqual(record["decision"], "deny")
            self.assertIn(datagram(8080), subprocess.check_output([RELAI, "pcap", self.pcap]))

    @unittest.skipUnless(sys.platform == "linux", "vhost-user is Linux-only")
    def test_vhost_user(self):
        path = self.root / "vhost"
        with process(self.root, ["--vhost-user", path], []) as (proc, ready):
            with socket.socket(socket.AF_UNIX) as conn, tempfile.TemporaryFile() as mem:
                conn.settimeout(2)
                for _ in range(100):
                    if path.exists():
                        break
                    time.sleep(.01)
                conn.connect(str(path))
                self.assertEqual(os.read(ready, 1), b"1")

                def send(req, body=b"", fd=None):
                    rights = [] if fd is None else [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", fd))]
                    conn.sendmsg([struct.pack("<III", req, 1, len(body)), body], rights)

                send(1)
                features = conn.recv(20, socket.MSG_WAITALL)
                self.assertEqual(struct.unpack("<IIIQ", features), (1, 5, 8, 5 << 30))
                send(2, features[12:])
                mem.truncate(65536)
                send(5, struct.pack("<IIQQQQ", 1, 0, 0, 65536, 0, 0), mem.fileno())
                for i in [0, 1]:
                    offset = i * 4096
                    buf = 32768 + offset
                    if i:
                        os.pwrite(mem.fileno(), bytes(12) + ARP, buf)
                    os.pwrite(mem.fileno(), struct.pack("<QIHH", buf, 54 if i else 1500, 0 if i else 2, 0), offset)
                    os.pwrite(mem.fileno(), struct.pack("<HHH", 0, 1, 0), offset + 512)
                    send(8, struct.pack("<II", i, 8))
                    send(9, struct.pack("<IIQQQQ", i, 0, offset, offset + 1024, offset + 512, 0))
                    event = os.eventfd(1)
                    send(12, struct.pack("<Q", i), event)
                    os.close(event)
                    send(18, struct.pack("<II", i, 1))
                for _ in range(100):
                    if os.pread(mem.fileno(), 2, 1026) == b"\1\0":
                        break
                    time.sleep(.01)
                self.assertEqual(os.pread(mem.fileno(), 12, 32768 + 12), MAC + GATEWAY)
            self.assertEqual(proc.wait(2), 0)


if __name__ == "__main__":
    unittest.main()

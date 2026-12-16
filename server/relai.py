"""Connect a Relai Ethernet port and its private IP injection socket."""
import fcntl
import os
import select
import socket
import struct
import subprocess
import sys


def device(name, kind):
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    # TUNSETIFF, IFF_NO_PI. Both interfaces disappear with the service.
    fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH22x", name.encode(), kind | 0x1000))
    return fd


def start():
    _, ip, setpriv, relai, guest, gateway = sys.argv
    tap = device("relai0", 2)
    tun = device("inject0", 1)
    for args in ("link set relai0 master br0 up", "link set inject0 up",
                 f"addr add {gateway} peer {guest}/32 dev inject0"):
        subprocess.run([ip, *args.split()], check=True)
    # Replies to device-bound tunnel sockets arrive from the guest address,
    # which is also local on uplink. Only trust this on the private TUN.
    with open("/proc/sys/net/ipv4/conf/inject0/accept_local", "w") as f:
        f.write("1")
    # Discard CAP_NET_ADMIN before reading any packets or running Relai.
    os.set_inheritable(tap, True)
    os.set_inheritable(tun, True)
    os.execv(setpriv, [setpriv, "--inh-caps=-all", "--ambient-caps=-all",
                       sys.executable, "-I", __file__, relai, str(tap), str(tun)])


def serve(relai, tap, tun):
    packets, inbound = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    packets.setblocking(False)
    ready, signal = os.pipe()
    child = subprocess.Popen([relai, "run", "--config", "policy/network.toml",
                              "--ethernet-fd", "0", "--ready-fd", str(signal)],
                             stdin=tap, stdout=inbound, pass_fds=(signal,))
    os.close(signal)
    os.close(tap)
    inbound.close()
    if os.read(ready, 1) != b"1":
        raise RuntimeError("Relai failed to start")
    os.close(ready)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.sendto(b"READY=1", os.environ["NOTIFY_SOCKET"])
    # The kernel owns tunnel TCP state and UDP ports. Relay one IP packet
    # per datagram, dropping on congestion as a physical link would.
    pid = os.pidfd_open(child.pid)
    while True:
        readable, _, _ = select.select([tun, packets, pid], [], [])
        if pid in readable:
            raise RuntimeError(f"Relai exited with status {child.wait()}")
        for source in readable:
            try:
                if source == tun:
                    packets.send(os.read(tun, 65535))
                else:
                    os.write(tun, packets.recv(65535))
            except BlockingIOError:
                pass


if len(sys.argv) == 6:
    start()
else:
    serve(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]))

"""One-shot Pasiv requests for the NetBird lab. Run on the Pasiv host."""
import os
import socket
import sys

import cbor2

namespace = os.getenv("PASIV_NAMESPACE", "default")


def send(stream, value):
    cbor2.dump(value, stream)
    stream.flush()


def receive(stream):
    value = cbor2.load(stream)
    if "error" in value:
        sys.exit(value["error"])
    return value


def request(op, **fields):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect("/run/pasiv.sock")
        stream = sock.makefile("rwb")
        args = fields.pop("args", None)
        fields["namespace"] = namespace
        send(stream, dict(version=1, op=op, **fields))
        if args is None:
            return receive(stream)
        send(stream, {"Run": dict(args=args, tty=False)})
        while chunk := sys.stdin.buffer.read(32768):
            send(stream, {"Data": chunk})
        send(stream, "Eof")
        while True:
            result = receive(stream)
            if "Exit" in result:
                sys.exit(result["Exit"])
            if "Error" in result:
                sys.stderr.buffer.write(bytes(result["Error"]))
            else:
                sys.stdout.buffer.write(bytes(result["Data"]))


def create(test):
    specs = [dict(interfaces=2), dict(interfaces=2 + test, uplink="outbound")]
    if test:
        specs.append(dict(interfaces=2))
    machines = [request("create", kind="vm", spec=spec) for spec in specs]
    ids = [machine["vm"] for machine in machines]

    def connect(a, i, b, j):
        machines[a]["spec"]["links"][str(i)] = dict(vm=ids[b], interface=j)
        machines[b]["spec"]["links"][str(j)] = dict(vm=ids[a], interface=i)

    connect(0, 1, 1, 1)
    if test:
        connect(1, 2, 2, 1)
    for machine in machines:
        request("update", kind="vm", id=machine["vm"],
                generation=machine["generation"], spec=machine["spec"])
    return ",".join(ids)


if sys.argv[1] == "create":
    print(create(sys.argv[2:] == ["test"]))
elif sys.argv[1] in ("start", "remove"):
    for vm in sys.argv[2].split(","):
        if sys.argv[1] == "start":
            request("start", vm=vm, initrd=True)
        else:
            if request("get", kind="vm", id=vm)["status"]["running"]:
                request("kill", vm=vm)
            request("delete", kind="vm", id=vm)
else:
    lab, index, *args = sys.argv[1:]
    request("vsock", vm=lab.split(",")[int(index)], port=1025, args=args)

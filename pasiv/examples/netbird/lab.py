"""One-shot Pasiv requests for the NetBird lab. Run on the Pasiv host."""
import os
import socket
import sys

import cbor2

legacy = os.getenv("PASIV_LEGACY") == "1"
namespace = os.getenv("PASIV_NAMESPACE", "default")


def send(stream, value):
    data = cbor2.dumps(value)
    if legacy:
        stream.write(len(data).to_bytes(4, "big"))
    stream.write(data)
    stream.flush()


def receive(stream):
    if legacy:
        size = int.from_bytes(stream.read(4), "big")
        if not size:
            sys.exit("Pasiv closed the connection")
        value = cbor2.loads(stream.read(size))
    else:
        value = cbor2.load(stream)
    if "error" in value:
        sys.exit(value["error"])
    return value


def request(op, **fields):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect("/run/pasiv.sock")
        stream = sock.makefile("rwb")
        if not legacy:
            fields["namespace"] = namespace
        send(stream, dict(version=1, op=op, **fields))
        if op != "exec":
            return receive(stream)
        while chunk := sys.stdin.buffer.read(32768):
            send(stream, {"Data": list(chunk) if legacy else chunk})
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
    vms = [dict(interfaces=1), dict(interfaces=2 + test, uplink=True)]
    links = [[[0, 0], [1, 1]]]
    if test:
        vms.append(dict(interfaces=1))
        links.append([[1, 2], [2, 0]])
    if legacy:
        return request("create", vms=vms, links=links)["pod"]
    main = request("create", kind="vm", spec=vms[0])
    pod = main["pod"]
    ids = [main["vm"]]
    for vm in vms[1:]:
        standalone = request("create", kind="vm", spec=vm)
        moved = request("update", kind="vm", id=standalone["vm"],
                        generation=standalone["generation"], spec=dict(vm, pod=pod))
        ids.append(moved["vm"])
    for link in links:
        for endpoint in link:
            endpoint[0] = ids[endpoint[0]]
    generation = request("get", kind="pod", id=pod)["generation"]
    request("update", kind="pod", id=pod, generation=generation,
            spec=dict(frozen=False, links=links))
    return pod


if sys.argv[1] == "create":
    print(create(sys.argv[2:] == ["test"]))
elif sys.argv[1] == "start":
    pod = sys.argv[2]
    opts = {"generation": request("get", pod=pod)["generation"]} if legacy else {"initrd": True}
    request("start", pod=pod, **opts)
else:
    pod, vm, *args = sys.argv[1:]
    target = dict(pod=pod, vm=int(vm)) if legacy else dict(
        vm=request("get", kind="pod", id=pod)["vms"][int(vm)]["vm"], main=False)
    request("exec", args=args, tty=False, **target)

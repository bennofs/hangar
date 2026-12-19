# NetBird in a Pasiv sidecar

Run these scripts as root from this directory on a NixOS Pasiv host.
They use disposable tools initrds. No host routing changes, host peer state
or custom guest image are required. Stopping either guest loses its setup,
including NetBird identity. Use an ephemeral setup key with limited access.
Avoid copying or checkpointing an enrolled pod.

Each VM reserves eth0 for the uplink. Only VM 1 has it enabled. Its eth1
connects to eth1 on VM 0, the main VM. VM 0 renames its end wt0 and assigns
it the sidecar's WireGuard IPv4 address as a /32. It selects this address
as the source for the overlay route. Applications can bind that IP.
The main VM has no WireGuard keys.

The sidecar accepts that local source on eth1 and forwards only packets
from that address to the overlay via wt0. For inbound packets, an nftables
input hook at priority 100 duplicates the packet to the main VM's next hop
and drops the original before local socket delivery. Earlier input filters
can reject it. Neither direction translates peer addresses. The sidecar
reserves 192.0.2.1/30 for transit and DNS. Avoid overlapping address pools.

## Prerequisites

Provide ./python as a Python 3 interpreter with cbor2. Set PASIV_LEGACY=1
for the older length-prefixed daemon on the lab host. Leave it unset for
the repository's CBOR sequence API (which creates standalone VMs then moves
sidecars into the pod, passes `initrd=True` on `start`, passes `main=False`
on `exec`, and sends raw CBOR byte strings for `Data` frames). Only the
legacy daemon was exercised.
The scripts expect iproute2, nftables, modprobe, ldd, xz, a matching
linux-<guest release>-modules Nix output, and a NetBird client in the
Nix store. NETBIRD and WG can select specific unwrapped ELF binaries.
The test also needs wireguard-tools. Run prepare once per boot.

## Isolated test

A third VM acts as a remote peer over a private WireGuard tunnel.
This exercises the data path without a NetBird account. The test verifies
ICMP, both HTTP directions, source IPs and an earlier input drop. The
final wget timeout is expected. The server on each end returns the
requester's address at /cgi-bin/source on port 8080.

```sh
pod=$(./python lab.py create test)
./python lab.py start "$pod"
bash prepare "$pod" test
bash connect "$pod" test
bash check "$pod"
```

## Enroll a separate two-VM pod

```sh
pod=$(./python lab.py create)
./python lab.py start "$pod"
bash prepare "$pod"
bash enroll "$pod" "$MANAGEMENT_URL" < "$SETUP_KEY_FILE"
./python lab.py "$pod" 1 netbird status </dev/null
./python lab.py "$pod" 0 ip route </dev/null
```

Use a management endpoint reachable from the Pasiv uplink. The main VM
only has overlay IPv4 connectivity. The enrollment script requests a DNS
listener on the transit IP. Check name resolution, effective NetBird
firewall rules and connectivity in both directions with an authorized peer
before relying on this setup. A manual WireGuard test cannot establish
that the client's own forwarding policy permits this traffic. The scripts
do not handle address changes, sidecar restarts, IPv6 or subnet routes.
The tools initrd is convenient for testing and carries Nix and other tools.
A smaller deployment could package the binaries and modules in a container
disk and persist /var/lib/netbird separately.

On the legacy host, remove each disposable pod with
`pasiv stop "$pod" && pasiv rm "$pod"`. Remove any remaining enrollment
from the management dashboard.

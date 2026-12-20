# NetBird in a Pasiv router VM

Run these scripts as root from this directory on a NixOS Pasiv host.
They use disposable tools initrds. No host routing changes, host peer state
or custom guest image are required. Stopping either guest loses its setup,
including NetBird identity. Use an ephemeral setup key with limited access.
Avoid copying or checkpointing an enrolled VM.

Each VM reserves eth0 for the uplink. Only VM 1 has it enabled. Its eth1
connects to eth1 on VM 0, the client VM. VM 0 renames its end wt0 and assigns
it the router VM's WireGuard IPv4 address as a /32. It selects this address
as the source for the overlay route. Applications can bind that IP.
The client VM has no WireGuard keys.

The router VM accepts that local source on eth1 and forwards only packets
from that address to the overlay via wt0. For inbound packets, an nftables
input hook at priority 100 duplicates the packet to the client VM's next hop
and drops the original before local socket delivery. Earlier input filters
can reject it. Neither direction translates peer addresses. The router VM
reserves 192.0.2.1/30 for transit and DNS. Avoid overlapping address pools.

## Prerequisites

Provide ./python as a Python 3 interpreter with cbor2. The create command
prints a comma-separated list of independent VM IDs. The scripts use the
position in that list to select the client, router and optional test peer.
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
lab=$(./python lab.py create test)
./python lab.py start "$lab"
bash prepare "$lab" test
bash connect "$lab" test
bash check "$lab"
```

## Enroll a separate two-VM lab

```sh
lab=$(./python lab.py create)
./python lab.py start "$lab"
bash prepare "$lab"
bash enroll "$lab" "$MANAGEMENT_URL" < "$SETUP_KEY_FILE"
./python lab.py "$lab" 1 netbird status </dev/null
./python lab.py "$lab" 0 ip route </dev/null
```

Use a management endpoint reachable from the Pasiv uplink. The client VM
only has overlay IPv4 connectivity. The enrollment script requests a DNS
listener on the transit IP. Check name resolution, effective NetBird
firewall rules and connectivity in both directions with an authorized peer
before relying on this setup. A manual WireGuard test cannot establish
that the client's own forwarding policy permits this traffic. The scripts
do not handle address changes, router VM restarts, IPv6 or subnet routes.
The tools initrd is convenient for testing and carries Nix and other tools.
A smaller deployment could package the binaries and modules in a container
disk and persist /var/lib/netbird separately.

Remove the disposable VMs with `./python lab.py remove "$lab"`. Remove
any remaining enrollment from the management dashboard.

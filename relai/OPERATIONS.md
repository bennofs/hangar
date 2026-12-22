# Operating Relai

From the Relai repository root, build and validate the package on Linux with
`nix build` and `./result/bin/relai check relai.example.toml`.
For a local Cargo build, run `cargo build --release --locked`
and use `target/release/relai`. The example lists the defaults, ingress
options and policy syntax. Paths are relative to the working directory.
For descriptor-based operation, the caller supplies open descriptors and
starts one instance per guest. The caller owns host routing, certificate
distribution and supervision.

## Pasiv container gateway

Build a standalone Linux binary with `nix build .#static`. Copy
`result/bin/relai` to `/relai` on a container disk with a `/run` directory.
Copy the three example TOML files to `/etc/relai/`, keeping their filenames.
The example allows a static DNS lookup for `mirror.test` and denies outbound
connections until you add pass or hook rules. For TLS interception, also
install the relevant trust roots and configure the CA files.

Give this VM the pod's only uplink. Pasiv configures its `eth0` and default
routes. For two clients, use this machine spec with the prepared disk:

```json
{
  "mode": "container",
  "uplink": true,
  "interfaces": 3,
  "args": ["/relai", "pod", "eth1", "/etc/relai/relai.example.toml",
           "eth2", "/etc/relai/relai.example.toml"]
}
```

Pasiv reserves interface 0 for the uplink even when it is offline. Give
each client at least two interfaces and leave its uplink off. Use Pasiv
pod links to connect gateway interface 1 to the first client's interface 1
and gateway interface 2 to the second client's interface 1.

Supply one interface and config pair per link. Relai brings up the named
private links in promiscuous mode and disables kernel ARP and IPv6 on them.
Run as root with Pasiv's `/run/busybox` available. Dedicate these links to
Relai, with no kernel addresses, forwarding or bridge on them. No host
descriptors are needed.

On each managed Linux client with the default example addresses, run as root:

```sh
/run/busybox ip link set eth1 up
/run/busybox ip addr add 10.0.2.15/24 dev eth1
/run/busybox ip route replace default via 10.0.2.2
/run/busybox mkdir -p /etc
echo 'nameserver 10.0.2.2' > /etc/resolv.conf
/run/busybox nslookup mirror.test 10.0.2.2
```

Clients can also use DHCPv4 and, with `ipv6` configured, SLAAC. Each link
has its own addresses, flows, DNS state, limits and policy reloads. Reusing
the same config is safe for ordinary pass rules. Logs and captures go under
the interface name in their respective directories. Use distinct configs
for different policies, audit socket paths or hook listener ports. Pod mode
rejects inherited `inbound` descriptors. An optional trailing `--ready-fd N`
signals readiness once all links are open. SIGTERM shuts down all links.

## Ethernet and policy configuration

The gateway MAC is `02:02:02:02:02:03`. Before the first client packet,
inbound delivery assumes guest MAC `02:02:02:02:02:02`. IPv4 defaults to a /24.
Set `ipv4_prefix_len` to change the subnet shared by the client and gateway.
IPv6 uses SLAAC, with the first address above the network address as DNS.
The vhost-user backend listens for one connection, with one RX/TX queue
pair and shared, writable file-backed guest memory. Configure the VMM
as the client. The raw Ethernet descriptor carries no TAP packet-info header.

The runtime config lists policy files in order from outermost to innermost.
For example, set `policies = ["master.toml", "inner.toml"]` at the top
of the config. Relative policy paths resolve beside the config file.
Each policy file contains only `[dns]`, `[[rules]]` and `[[fetch]]`.
An empty or omitted list denies outbound traffic.

The integration may set `settings = "settings.toml"`. This file resolves
beside the config and accepts only [limits, log and pcap settings](settings.example.toml).
Output directories belong to the integration. Inline settings in the
integration supply defaults for omitted fields. Run `relai check FILE --settings`
to print the resulting settings as JSON.

Relai polls the integration, settings and policy files every 200 ms. Invalid
changes leave the active stack intact. Addresses, packet descriptors, the
provider port, output directories and the optional private `audit_socket`
require a restart. Limits, logging and capture reload live. Lower count limits
block growth while existing work drains. Disabling capture seals the active
segment. Use a private runtime directory for the Unix socket, which exposes
usage and uncompressed live exports to the supervisor.

Every `[[rules]]` and `[[fetch]]` entry must specify a mode.

* `mode = "pass"` continues to the next outer policy. Only a pass at
  the outermost layer uses a host socket. Omit `hook_token`.
* `mode = "hook"` requires a `hook_token`. A proxy must connect
  to Relai and present that token before Relai can forward matching traffic.
  The hook bypasses all remaining outer policies. If no proxy holds the
  claim, Relai denies the traffic. Tokens identify providers across the stack.

Relai starts at the innermost policy. Each reached layer must have a
matching rule. Rule priority is local to each layer. All reached TLS
requirements apply, and every FETCH layer must allow each request.
A rule change in any reached layer can revoke an open flow.

A wildcard host is limited to public
destinations outside the host. ICMP rules omit the port. TCP and UDP port
53 always go to the local DNS service.

DNS queries also start at the innermost policy. A rule hostname or
`[dns]` entry allows the query at that layer. A static entry answers
locally, even if an outer layer would refuse the name. Otherwise each
outer layer must allow the query until one answers or the host resolves
it. A static address is trusted only at its defining layer and further
inward. Static grants change only on reload. Host answers are global.

Relai queries the host’s configured DNS servers directly for A and AAAA
records. Linux uses nameservers from `/etc/resolv.conf`, including local
stubs. On macOS Relai selects the most specific matching resolver from
`scutil --dns`, with `/etc/resolv.conf` as a fallback. Queries use exact
names without search suffixes. Relai retries an unanswered UDP query once
after 250 ms if time remains in the original server deadline. Truncated
UDP replies are retried over TCP.
Relai follows up to 16 CNAMEs, querying missing targets itself. Clients
see only final addresses under the original name. Explicit CNAME queries
return no records. Following an alias grants no access to its target name.
Static overrides stay local and have a one-hour TTL.

At startup, Relai looks up A and AAAA records for up to eight eligible
outbound rule hostnames at a time, including FETCH rules. This background
sweep caches verified addresses without delaying readiness. Each Relai
process paces background UDP DNS queries at 80 per second, including
retries, alias lookups and expiry checks. On-demand guest lookups skip
this queue. The sweep runs again 60 seconds after each pass and on successful
config reload. Failed lookups are retried on the next pass. The cache
lives in memory and starts empty on each restart.
Nonempty `[dns]` entries supply trusted addresses directly
and never trigger upstream queries. Empty arrays delegate outward.
Names listed only in `[dns]` are resolved on demand.

Relai answers client queries from unexpired verified addresses for the
requested name and address family, returning each address’s remaining TTL.
On a miss, Relai looks up and verifies the addresses before replying.
The latest upstream address TTL, capped by the shortest CNAME TTL along
the chain, determines how long Relai can serve the cached answer.

For clients that keep using an address without resolving it again, each
verification authorizes the name/IP pair for at least one hour or its TTL,
whichever is longer. A shorter subsequent TTL cannot shorten that grant.
A background thread waits 250 ms between scans and rechecks pairs whose
authorization is due to expire by name and address family. The pair
remains authorized during verification. A successful match renews it
without affecting open flows. A missing address or lookup failure removes
the pair and advances the generation, triggering flow reauthorization.

Each `[[fetch]]` block takes either a single `rule` string or a nonempty
`rules` array of strings. All entries in the array share the block’s
`mode` and, for hooks, its `hook_token`. A request may match any entry.

FETCH uses HTTP/1.1. The proxy opens a fresh upstream connection per
request. Grant each redirect target separately. POST requires a length and
one of `json`, `form-data`, `git-upload-pack` or `git-lfs-download`. HTTPS FETCH
uses host trust roots unless an outer TLS interception rule takes over
upstream certificate handling. When multiple layers terminate TLS, the
outermost such layer determines upstream certificate validation.
A supplied issuer must be a matching PEM CA and key.

TLS rules pass the original TLS stream through by default. Setting
`tls_mitm = true` makes Relai terminate client TLS with the configured CA
and open a fresh TLS connection without validating the upstream certificate.
The TLS setting is independent of the rule mode. Mode selection has no
effect on rule priority.

## Hook connections

For `hook_token`, use a private, random string of 1–256 printable ASCII
characters without spaces. A token can
cover multiple rules. Keep the configuration private. The claim protocol
sends the bearer token in cleartext and assumes a protected overlay or
equivalent isolation. Protect both TCP and UDP with the host firewall.

While any hook rule is configured, Relai listens on all host IPv4 and IPv6
addresses on `provider_port` (default 1094). Give each instance its own
port. Point `relai.internal` in the overlay DNS at the reachable host
address. On inbound packet sockets, query the gateway on UDP port 53 for
`relai.internal` or use the gateway address directly. The guest Ethernet
interface has no claim handler. Guest connections still follow the ordinary
outbound rules. Account for locally generated traffic in host firewall rules.

Prefix each claim with these 16 binary bytes (shown in hex) immediately
before the ASCII `CLAIM` command, with no separator.

```
08 67 52 65 c1 70 82 53 86 98 39 ee 67 54 d9 2f
```

Both host and gateway listeners forward other traffic to the same port on
the guest's configured IPv4 address. This exposes that guest service to
anyone who can reach the listener. TCP waits for client data and forwards
the entire stream on the first differing byte. A silent client or partial
matching prefix waits up to the handshake timeout. For unclaimed UDP peers,
each datagram shorter than the prefix or with a mismatch goes to the guest.
A complete prefix reserves the request for Relai even if the claim fails.
Loopback and IPv6 peers appear to the guest at the IPv4 gateway address.
The prefix applies only to claims and renewals. Replies and tunnel packets
keep their existing framing.

* For TCP, TLS and FETCH, connect over TCP, send the prefix and `CLAIM <token>\n` with
  one LF, then wait for `OK\n`. Exchange raw IP packets in both directions,
  each prefixed by its four-byte unsigned big-endian byte length. Multiple
  flows share the connection. An invalid or duplicate claim closes it.
* For UDP and ICMP echo, send one UDP datagram containing the prefix and `CLAIM <token>`
  without a newline. Wait for an `OK` datagram. Send and receive one raw
  IP packet per datagram using the same address and port. Invalid claims
  get no response. Repeat the claim to renew the lease.
* One provider can hold each token per transport. Claims expire after
  `limits.idle_secs` of inactivity. For UDP, only provider datagrams
  renew the lease. Reconnect or renew as needed. Losing
  a claim ends its flows. Hook rules never fall back to direct access.
  Replies must match a flow on that claim, including related ICMP errors.

The guest MTU and maximum inner packet size are 1500 bytes. For UDP and
ICMP echo sent to a provider, Relai subtracts 28 bytes for outer IPv4 or
48 bytes for outer IPv6 from the known path MTU. Packet links start at
1500 bytes on the outside and accept ICMP errors quoting recent tunnel
datagrams on that link. Linux host sockets use kernel path MTU discovery
and the error queue. Other host platforms retain the 1500-byte inner cap
and use the system's normal UDP behavior.

Relai caches reductions per claim for ten minutes. Oversized packets get
ICMP Fragmentation Needed or ICMPv6 Packet Too Big without closing the
flow. Relai does not fragment inner packets. If the path cannot carry a
1280-byte inner IPv6 packet, Relai returns ICMPv6 Destination Unreachable
for IPv6 on that claim. Allow at least 1308 bytes over IPv4 or 1328 over
IPv6. Discovery relies on ICMP feedback and does not probe silent paths.
Providers must account for the return path independently.

The source address inside the tunnel is the VM address. Relai originates
an independent TCP connection inside the tunnel, including a fresh TLS
session for intercepted connections.
Direct sockets use normal host source address selection. Configure any
required source translation on the host.

Inbound descriptors carry one raw IP packet per Unix datagram. Relai
delivers packets addressed to the guest without applying outbound policy.
Use the host firewall for inbound filtering. Relai tracks return paths
within the configured flow and idle limits.

## Audit files

Relai always aggregates matching attempts into a single metadata record
until it flushes. Set `pcap.enabled = true` to capture packets independently.

Use private directories. Relai creates them with mode 0700. Captures
contain original guest Ethernet traffic and TLS secrets. Provider setup
and transport framing stay outside the capture. The metadata route is
`hook` or `pass` for outbound rules. Keep exports equally private.
Logs use microseconds since the Unix epoch and
two-element counters ordered by request and reply.

```sh
umask 077
relai logs relai-logs --filter FETCH > fetch.jsonl
relai pcap relai-pcap > traffic.pcapng
relai pcap relai-pcap --follow | wireshark -k -i -
```

Each output has a separate byte budget (1 GiB by default) covering
reservations and compressed file lengths. Allow extra space for filesystem
blocks, directories and inodes. The filesystem must support preallocation.
Under pressure each output reclaims its own oldest closed files first.
`retention_secs` protects recent files for at least 300 seconds by default.
If either output cannot reserve space, forwarding pauses until it can.

Both outputs use Zstandard. Metadata becomes visible after a flush.
Each `.pcapz` segment contains one pcapng section. By default segments
rotate after 10 seconds or before the next packet would exceed 16 MiB
of uncompressed pcapng data, whichever comes first. Individual packets
stay intact. Adjust these thresholds with `pcap.segment_secs` and
`pcap.segment_bytes`. Capture batches flush every 200 ms or when full.
The reader can follow the active segment. Shutdown flushes both outputs.

## Verification

Run the local suite from the Relai repository root.

```sh
cargo build --locked
cargo test --locked
# Linux with unprivileged user namespaces and iproute2
cargo test --locked linux_udp_path_mtu -- --ignored
nim c -r tests/functional.nim target/debug/relai
nim c tests/pod.nim
sudo unshare -n tests/pod target/debug/relai
sh tests/full-disk.sh target/debug/relai
nim c -r tests/runsc.nim /path/to/runsc /path/to/static/busybox target/debug/relai
```

The full-disk test mounts a disposable 1 MiB tmpfs in a private Linux user
and mount namespace. The sandbox test requires a runsc build with
`--passt-binary` and uses an OCI bundle with only static BusyBox.
The two tests require no host network configuration.

Run `cargo test --locked -- --ignored --skip benchmark` separately. On Linux,
`sh tests/benchmark.sh` runs the release-mode loopback comparison.
`RELAI_BYTES` selects the payload per session in multiples of 1024 and
`RELAI_CONCURRENCY` selects the session count. Defaults are 65536 and 4.
Each row runs in its own process. CPU time and peak resident memory cover
the guest simulator, proxy and local upstream together. Elapsed throughput
includes setup and cleanup. Median latency covers the transfer including
connection establishment. The vhost fixture drives split rings directly.
These measurements exclude VM boot and hypervisor scheduling.

## Dependency and verification boundaries

Cargo forbids unsafe code in Relai targets. The dependency graph still
includes unsafe internals. Relai uses safe interfaces to Unix descriptors,
preallocation, signals and ping sockets. The smoltcp build excludes its
raw-socket and TAP adapters. The policy matcher uses regex-lite, which
forbids unsafe code. TLS and certificate generation share ring. HTTP
parsing and compression dependencies also contain unsafe code.

The automated tests use Unix socket pairs and a file-backed split-ring
fixture. They cover the vhost-user control handshake and packet exchange
without booting a VM. A macOS target check does not exercise vfkit or the
macOS filesystem. Verify the actual VMM, TAP device and target filesystem
before relying on those integrations.

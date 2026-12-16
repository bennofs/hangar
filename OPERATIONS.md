# Operating Relai

From the workspace root, build and validate the standalone package with
`package=$(./build .#relai)` and
`"$package/bin/relai" check relai/relai.example.toml`.
For a local Cargo build, run `cargo build --release --locked -p relai`
and use `target/release/relai`. The example lists the defaults, ingress
options and policy syntax. Paths are relative to the working directory.
The caller supplies open descriptors, starts one instance per guest and
owns host routing, certificate distribution and supervision.

The gateway MAC is `02:02:02:02:02:03`. Before the first client packet,
inbound delivery assumes guest MAC `02:02:02:02:02:02`. IPv4 uses a /24.
IPv6 uses SLAAC, with the first address above the network address as DNS.
The vhost-user backend listens for one connection, with one RX/TX queue
pair and shared, writable file-backed guest memory. Configure the VMM
as the client. The raw Ethernet descriptor carries no TAP packet-info header.

Edits and replacements are polled every 200 ms. Invalid changes leave the
active policy intact. Changes to startup addresses, packet descriptors,
route definitions, logging and capture settings require a restart. Change the
`route` field on a rule to move future flows between configured routes.
Omitting it selects direct sockets. A wildcard host is limited to public
destinations outside the host. ICMP rules omit the port. TCP and UDP port
53 always go to the local DNS service.

Relai queries the host’s configured DNS servers directly for A and AAAA
records. Linux uses nameservers from `/etc/resolv.conf`, including local
stubs. On macOS Relai selects the most specific matching resolver from
`scutil --dns`, with `/etc/resolv.conf` as a fallback. Queries use exact
names without search suffixes. Truncated UDP replies are retried over TCP.
Static overrides stay local and have a one-hour TTL.

Clients receive the upstream address TTL, capped by the shortest CNAME TTL
along the chain. For authorization, Relai keeps each verified name/IP pair
for at least an hour or its TTL, whichever is longer. A shorter subsequent
answer cannot move the deadline earlier. A background thread waits 250 ms
between scans and rechecks due pairs by name and address family. The pair
remains authorized during verification. A successful match renews it
without affecting open flows. A missing address or lookup failure removes
the pair and advances the generation, triggering flow reauthorization.

FETCH uses HTTP/1.1. The proxy opens a fresh upstream connection per
request. Grant each redirect target separately. POST requires a length and
one of `json`, `form-data`, `git-upload-pack` or `git-lfs-download`. An
explicit TLS intercept rule skips upstream chain verification. HTTPS FETCH
uses host trust roots. A supplied issuer must be a matching PEM CA and key.

## Audit files

Relai always aggregates matching attempts into a single metadata record
until it flushes. Set `pcap.enabled = true` to capture packets independently.

Use private directories. Relai creates them with mode 0700. Captures
contain guest traffic and TLS secrets. Keep
exports equally private. Logs use microseconds since the Unix epoch and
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

Run the local suite from the workspace root.

```sh
cargo build --locked -p relai
cargo test --locked -p relai
python3 relai/tests/process.py target/debug/relai
sh relai/tests/full-disk.sh target/debug/relai
python3 relai/tests/runsc.py /path/to/runsc /path/to/static/busybox target/debug/relai
```

The full-disk test mounts a disposable 1 MiB tmpfs in a private Linux user
and mount namespace. The sandbox test requires a runsc build with
`--passt-binary` and uses an OCI bundle with only static BusyBox.
The two tests require no host network configuration.

Run `cargo test --locked -p relai -- --ignored --skip benchmark` separately. On Linux,
`sh relai/tests/benchmark.sh` runs the release-mode loopback comparison.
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

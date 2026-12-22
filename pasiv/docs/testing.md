# Building and testing Pasiv

Run `./build` for the default flake package or `./build --dev` for a native
Cargo build of the host daemon with the same Nix guest and runtime closure.
The wrapper serializes builds across worktrees. Run
`cargo test --workspace --all-features` for local tests.

The ignored `switch_disk_descriptors` integration test needs root and
`/dev/fuse`. Build it with `cargo test --test disk --no-run`, then run
the printed test executable as root with `--ignored`. It exercises direct
I/O, size changes, descriptor switching and read-only access on a private
temporary mount without starting a VMM.

Use a dedicated NixOS test machine with root SSH access, KVM, systemd,
IP forwarding, nftables and reflink storage. The test runner copies the Nix
closure. Standalone `faults`, `crashes` and `pmem` runs use a transient
`pasiv-faults.service`, a private broker socket and catalog, and the
`pasiv_faults` nftables table. Reserve `172.29.80.0/24` and `fd2a:ba5e::/56`
for these runs. They cap reported capacity at 2048 MiB to bound snapshot
I/O while retaining the hotplug tests. Quick and full runs use
`pasiv.service` and replace a previous transient test daemon. On a host with
a runtime unit marked `Pasiv test deployment`, the runner temporarily
replaces the command and restores it on exit. Do not run these tests
against a production catalog.

```sh
tests/run.sh root@pasiv
tests/run.sh root@pasiv full
tests/run.sh root@pasiv faults
tests/run.sh root@pasiv crashes
tests/run.sh root@pasiv pmem
```

The quick suite (`tests/run.sh <host> quick`) runs directly against `/var/lib/pasiv` and exercises namespace isolation, watches, initrd disk preparation, container
startup, both VMMs, volume grants and range cloning, live disk and PMEM changes, point-to-point links, TTYs and daemon restart. The full
suite uses `172.29.80.0/29` and `fd2a:ba5e::/63` to check lease exhaustion,
IPv4 and IPv6 routing, and address reuse. It adds live copies, persistent checkpoints on both backends, repeated restore, systemd and
UEFI test images, and fault injection. It needs space for multiple full
host-sized RAM snapshots. The Windows configuration uses a Linux EFI probe
with a virtual TPM on x86-64. Actual Windows boot requires a separate
compatible guest image.

The [executable API tutorial](../tests/functional.nim) starts with creating
a VM and running a command. Later examples cover streams, copies, reciprocal links,
checkpoints, conflicts and recovery. Each block prints its title. The
[Nim client](../tests/client.nim) sends CBOR sequences over a Unix socket. The runner builds
the executable locally and copies it with the daemon. The test host does
not need a Nim compiler. To run against an existing test daemon without
deployment or optional cases, run `"$(./build .#functional)/bin/functional"`
as root on that host.

The full suite also runs the separate [fault tests](../tests/faults.nim).
Use `pmem` for the guest request protocol on both VMMs and supervisor
error and crash recovery on Firecracker. The host needs KVM and FUSE.
Use `faults` for injected errors and crashes or `crashes` for crashes alone.
The runner gives fault tests a temporary data directory on the test host
under `/var/lib`. The fault-injection daemon consumes one matching entry
in `$PASIV_TEST_ROOT/fault` (default `/var/lib/pasiv/fault`). A fault point
such as `storage.ready` returns an error. The runner issues real API requests
and exercises two ways to recover from process loss.

- `crash:storage.ready` exits with status 86 without running cleanup guards.
  Systemd restarts the failed service under `Restart=on-failure`.
- For supervisor requests, the suite also replays each point with a
  `cold:` prefix. The supervisor exits immediately with status zero so
  systemd leaves it down. The runner restarts the broker and waits for
  its socket. Normal startup must find interrupted work and launch the
  necessary supervisors, including those for stopped VMs.

After a committed deletion the VM no longer has a supervisor. The suite
restarts the broker to clean up the retired disks, then checks that the
VM is absent. The host stays up throughout these tests.

The fault binary inventories server and guest hook names at compile time.
For each request scenario it traces a successful operation, then rebuilds
the fixture for each distinct name and injection mode. Repeated calls with
the same name exercise the first match. Startup, background threads, guest
locks and the guest checkpoint protocol have separate drivers. The sweep
fails if any inventoried hook is missed in a requested mode. Hosts below
2048 MiB skip live resize. Coverage is by hook name. Other
execution orders, later occurrences, combinations of faults and host power
loss are outside this sweep.

Before retrying a request, `pasivd check-invariants` checks SQLite integrity
and foreign keys, empty provisioning journals, VM state and disks,
leases, checkpoint disks, VMM processes and network namespaces. The tests
also compare pre- and post-operation state. After a crash they exercise
every VM in the recovered catalog. They boot stopped VMs with the tools
initrd, run a command in each VM, kill it, verify it
stopped and repeat the storage and runtime checks. After an interrupted
restore they also retry the restore and verify the guest still responds.
The checker is available only in fault builds and never runs recovery.

The concurrency test holds a file lock at RAM sparsification, resumes the VM,
restores its memory target and tries conflicting requests before releasing
the worker. It verifies that publication keeps the updated generation.

The storage scenarios include interrupted creation, deletion, copying
and replacement. The replacement regression stages a VM with a checkpoint,
checks rollback and retries through the API. It checks source locking,
stale hashes, identity and lease preservation, checkpoint slots,
independent storage and metadata ownership.

Lock points run immediately after acquisition. For example, use
`lock.vm.command` for a stopped VM or `lock.catalog.replace` for replacement.
Guest lock points use `/run/pasiv-fault` inside the guest.
Only fault builds read these markers at runtime.

## Local control plane pressure test

Run [the pressure lab](../tests/pressure/run.sh) from the Pasiv directory as
an ordinary user. It needs x86-64 Linux, nested KVM, systemd with cgroup v2,
sudo for systemd-run, Nix, QEMU, e2fsprogs, binutils and OpenSSL. Allow
7 GiB free under /var/tmp after builds and at least 3 GiB available RAM.
Build Weirwall as described in its guide.

```sh
WEIRWALL="$PWD/../weirwall/target/debug/weirwall" tests/pressure/run.sh
```

Set `PASIV_PACKAGE` to an existing Pasiv Nix store output to skip the
default `./build`. The builds and image preparation run on the host. The
load runs inside a Firecracker VM managed by Pasiv in a disposable NixOS
VM. QEMU runs as the invoking user with KVM access, no NIC, no host shares,
two vCPUs, 1792 MiB RAM and fresh root and catalog disks. The outer
systemd service caps QEMU at 2304 MiB, 150% CPU and four minutes.
Temporary disks are removed on exit. Never run probe.py on a real host.

The [lab configuration](../tests/pressure/system.nix) groups transient
VMMs under guests.slice. The broker, supervisor and Weirwall are in
control.slice. The [probe](../tests/pressure/probe.py) checks placement,
times a Pasiv VM lookup followed by an authenticated Weirwall session
lookup, then repeats under CPU load and while filling guest tmpfs.
Each pair must complete within one second. Creating and deleting an
unrelated stopped VM must finish within five seconds under load. After
observing reclaim at 480 MiB, the test lifts only the soft threshold to
exercise the 640 MiB hard limit. If reclaim keeps the VM alive there,
the lab lowers the cap to 192 MiB to force a recovery test. Look for CPU
throttling, memory.high events, an intentional guest cgroup OOM kill,
successful cleanup and PRESSURE-PASS. This checks one workload and
a few API paths.
It does not exercise Wasm policies, storage saturation or network floods.

### Applying the experiment

Treat the numbers as test thresholds. Size the guest pool from physical
capacity minus measured peak control usage, kernel and system services,
and recovery headroom. Include VMM overhead. Pasiv currently derives
capacity from MemTotal per VM. Admit starts, restores and resizes against
a shared budget and reject excess work before allocating. Use MemoryHigh
for reclaim and MemoryMax as a failure boundary. A pool OOM can kill a
different guest. Add per-VM limits to contain individual failures.
MemoryLow protects active memory from reclaim on a best-effort basis.

Cap aggregate guest CPU below host capacity. CPUWeight only changes shares
under contention. For tighter latency, exclude a physical core and its SMT
siblings from guest CPUs. Keep supervisor lifecycle work available, but
account for guest-driven disk workers and snapshot copies separately.
Bound queue depth, concurrent requests, per-client connections and timeouts.
Reserve workers for stop and recovery. The broker currently spawns a
thread for each accepted connection.

Limit disk bandwidth and IOPS on the backing device and reserve bytes and
inodes for the catalog and logs. Use separate filesystems or quotas.
Shape VM traffic at the tap and reserve management bandwidth. Limit tasks,
file descriptors and log rates. Track cgroup pressure, throttling, OOM
events and tail latency alongside mutation and recovery probes. A shared
kernel, storage device or network can still stall both groups. Use an
independent management host and recovery channel for host-wide failures.

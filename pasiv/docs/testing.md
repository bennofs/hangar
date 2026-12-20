# Building and testing Pasiv

Run `./build` for the default flake package or `./build --dev` for a native
Cargo build of the host daemon with the same Nix guest and runtime closure.
The wrapper serializes builds across worktrees. Run
`cargo test --workspace --all-features` for local tests.

Use a dedicated NixOS test machine with root SSH access, KVM, systemd,
IP forwarding, nftables and reflink storage. The test runner copies the Nix
closure and runs a transient `pasiv.service`. It replaces a previous transient
test daemon. On a host with a runtime unit marked `Pasiv test deployment`,
it temporarily replaces the command and restores it on exit. Do not run these
tests against a production catalog.

```sh
tests/run.sh root@pasiv
tests/run.sh root@pasiv full
tests/run.sh root@pasiv faults
tests/run.sh root@pasiv crashes
tests/run.sh root@pasiv pmem
```

The quick suite (`tests/run.sh <host> quick`) runs directly against `/var/lib/pasiv` and exercises namespace isolation, watches, initrd disk preparation, container
startup, both VMMs, point-to-point links, TTYs and daemon restart. The full
suite uses `172.29.80.0/29` and `fd2a:ba5e::/63` to check lease exhaustion,
IPv4 and IPv6 routing, and address reuse. It adds live copies, persistent mixed-backend checkpoints, repeated restore, systemd and
UEFI test images, and fault injection. It needs space for multiple full
host-sized RAM snapshots. The Windows configuration uses a Linux EFI probe
with a virtual TPM on x86-64. Actual Windows boot requires a separate
compatible guest image.

The [executable API tutorial](../tests/functional.nim) starts with creating
a VM and running a command. Later examples cover streams, copies, sidecars,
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
such as `storage.ready` returns an error. A `crash:` prefix, as in
`crash:storage.ready`, exits the process
with status 86 before cleanup guards run. The crash suite waits for systemd
to restart the affected process, then checks storage and VM recovery.
The test service needs `Restart=on-failure`. These tests simulate process
loss while the host stays up.

Lock points run immediately after acquisition. For example, use
`lock.pod.command` for a stopped pod or `lock.catalog.move` for the move
transaction. Guest lock points use `/run/pasiv-fault` inside the guest.
Only fault builds read these markers at runtime.

Run `cargo test -p pasiv-server no_orphans` for the local storage regressions.
They use the same fault format in temporary directories without KVM or systemd.

For the replacement and crash recovery test, run
`cargo test -p pasiv-server atomic_replace -- --ignored` as root with
`TMPDIR` on a reflink-capable filesystem. The test uses read-only checkpoint
directories with the same permissions as the daemon.

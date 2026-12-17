# Building and testing Pasiv

Run `./build` for the default flake package or `./build --dev` for a native
Cargo build of the CLI and host daemon with the same Nix guest and runtime closure.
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
tests/run.sh root@pasiv cli
tests/run.sh root@pasiv full
```

The CLI tests require jq on the test machine. They exercise names, execution,
copies, offline trim and raw and OCI transfers. Run the `cli` suite for those
tests alone. Both quick and full runs include them.

The quick suite exercises the API, watches, initrd disk preparation, container
startup, both VMMs, point-to-point links, TTYs and daemon restart. The full
suite uses `172.29.80.0/29` and `fd2a:ba5e::/63` to check lease exhaustion,
IPv4 and IPv6 routing, and address reuse. It adds live RAM copies, mixed-backend suspend and resume, systemd and
UEFI test images, and fault injection. It needs space for multiple full
host-sized RAM snapshots. The Windows configuration uses a Linux EFI probe
with a virtual TPM on x86-64. Actual Windows boot requires a separate
compatible guest image.

The high-level cases are in [functional.ss](../tests/functional.ss). The
[Chez client](../tests/client.ss) implements CBOR framing and Unix socket
transport. Run the script from its directory with `scheme --script functional.ss`
against an already running daemon to skip deployment and optional tests.

Only the fault-injection build reads `/var/lib/pasiv/fault`. Each checkpoint
consumes one matching name and returns an error. The suite verifies the
error, checks that the checkpoint was reached and exercises the recovered
pod. These are operation failures. They do not simulate host power loss.

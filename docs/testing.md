# Functional checks

Run on a dedicated systemd host with KVM and a writable reflink filesystem. The harness runs as root to set up systemd units and networking. It uses an unprivileged CLI for workload operations. Install Bash, util-linux, jq, coreutils, grep, diffutils, iproute2, curl, awk and ping.

Build all three fixtures before timing the suite. All five arguments are required.

```sh
package=$(nix-build --no-out-link)
fixture=$(nix-build tests --no-out-link)
raw=$(nix-build tests/systemd.nix --arg raw true --no-out-link)
efi=$(nix-build tests/uefi.nix --no-out-link)
time sudo bash tests/functional.sh "$package/bin/pasiv" "$fixture" /mnt/reflinks "$raw" "$efi"
```

The suite checks OCI imports with ext4 and XFS, archive integrity, permissions, raw systemd boot, agentless UEFI networking, VMM isolation, broker recovery, snapshots and disk attachment. The UEFI guest obtains an IPv4 lease and an IPv6 address and default route. The test probes it from its router namespace without requiring Internet access.

## Separate integration checks

Run `sudo bash tests/oidc.sh "$package/bin/pasiv"` with Python 3 and OpenSSL installed for the local OIDC tests.

To test server-side downloads separately, run `sudo bash tests/registry.sh "$package/bin/pasiv" /mnt/reflinks`. This contacts Docker Hub from both the server and the explicit client fallback. An optional third argument selects another public `docker://` reference.

The timing budget includes service startup, imports and cleanup with prebuilt binaries and local fixtures. The development host has two x86-64 vCPUs on a Xeon Gold 5218, 8 GiB RAM, Linux 6.12, systemd 257 and a loop-backed Btrfs test volume. See [REVIEW.md](../REVIEW.md) for ownership, checks and release gaps.

The separate lifecycle checks exercise Firecracker memory growth and shrink, sparse capacity, recursive memory forks, a disk fork, concurrent exec, a PTY and foreground shutdown. A systemd fixture has a oneshot unit that creates /run/started. Run the latter in a disposable local scope.

```sh
sudo bash tests/lifecycle.sh "$package/bin/pasiv" "$fixture" /mnt/reflinks
pasiv image import init-test "$(nix-build tests/systemd.nix --no-out-link)"
pasiv run manager --systemd --image init-test
pasiv exec manager /bin/busybox cat /proc/1/comm
pasiv exec manager /bin/busybox test -e /run/started
pasiv stop manager
pasiv delete manager
```

Exec readiness precedes completion of the systemd boot transaction. Wait for the unit marker when testing a service that starts asynchronously.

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

## Release reliability tests

Use [the reliability harness](../tests/reliability.py) on a dedicated Linux test host with KVM, Python 3.12+, util-linux, systemd and cgroup v2 with memory and PID accounting. Run it separately from the timed functional suite. It starts its own broker and runs the CLI as UID 65534. Run one VM suite at a time on a host without another pasiv instance.

```sh
package=$(nix-build --no-out-link)
fixture=$(nix-build tests --no-out-link)
sudo python3 tests/reliability.py "$package/bin/pasiv" --seed 42 --steps 100
sudo python3 tests/reliability.py "$package/bin/pasiv" --case vm --seed 42 --steps 7 \
  --fixture "$fixture" --store /mnt/reflinks
```

Omit `--seed` for a new sequence. Save stdout and stderr together with the package path, Python version, kernel, seed, case and step count. Repeat the same command with the printed seed to replay the operations. Scheduling and error messages may vary. Each failed check makes the command exit nonzero. A broken prerequisite or a model mismatch stops the run immediately.

The default `all` runs the three broker cases below. Use `--case` to run one independently. Each run uses fresh state. Reproduce a failure from `all` with `all` so the earlier operations match.

- `pressure` fills blocks and inodes independently on a private 16 MiB tmpfs. It checks read availability, failed mutations, startup, recovery after freeing space, interrupted image replacement, a full client export volume and the broker's file descriptor limit.
- `limits` places only the test broker in disposable systemd scopes. It checks service recovery after lifting the task limit, then forces a cgroup memory kill and verifies catalog and image contents after an explicit restart.
- `random` generates up to 100 operations per seed. It varies image names, sparse content, sizes around 512-byte and 64 KiB boundaries, reimports, bad digests, remaining storage and broker kills between requests. A separate model compares image IDs, names, original bytes and staged directories after each step.

The separate `vm` case needs a writable, reflink-capable directory visible to systemd. It shuffles groups of seven operations per backend, covering writes, broker kills, guest reboots, discard, resizing, disk forks and memory snapshots. It checks persistence and offline state after each step. Use a multiple of seven for full groups. It never fills the supplied filesystem. If VM cleanup fails, the harness prints the retained store path.

The suite treats readable catalog queries under storage pressure, restart availability, actionable resource errors, clean export retries and repeated resize requests as proposed reliability goals. These checks can fail on the current implementation. The memory test expects the broker to die and checks recovery. It does not test service-manager restart policy. The tmpfs probes do not simulate guest disk exhaustion, reflink metadata exhaustion, power loss or a crash during a specific commit phase.

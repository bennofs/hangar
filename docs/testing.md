# Functional checks

Run on a dedicated systemd host with KVM and a writable reflink filesystem. The harness runs as root to set up systemd units and networking. It uses an unprivileged CLI for workload operations. Install Bash, Python 3, util-linux, jq, coreutils, grep, diffutils, procps, iproute2, curl, awk and ping. If jq is missing from the test process’s PATH, the shell tests use `./build .#jq` to resolve the pinned jq before creating any resources. This also works when sudo omits the default Nix profile from PATH.

## Building locally

Run `./build` for the release package. It prints the package path and forwards arguments to `nix build`. The script uses util-linux `flock` to queue builds across worktrees sharing the same user cache and runs one Nix job at a time. Direct `nix build` calls bypass this queue. In a Git checkout, stage new source files with `git add` so the flake includes them.

For quick host edits use `package=$(./build --dev)` with a local Rust toolchain. Cargo reuses `target/debug` across edits. Nix snapshots the `pasiv`, `pasivd` and `relai` debug executables and wraps them with the same guest and runtime dependencies as the release build. Use this package on the build host only. Run `./build` for release verification and timing.

Relai has its own Cargo manifest, lockfile and Nix flake. Pasiv imports Relai’s package with Pasiv’s pinned Nix inputs. Run `./build .#relai` to build it with those inputs or `./build ./relai#default` to use Relai’s pins. Run the [Relai process tests](../relai/OPERATIONS.md) from the `relai` directory.

Crane caches compiled dependencies separately for the Pasiv host binaries, static guest and Relai. A change to the shared guest library rebuilds the host and guest. Run `tests/build.sh` to check which derivations change after source edits.

## Running the suite

Build all three fixtures before timing the suite. All five arguments are required. Rebuild the raw fixtures after updating the tests. The systemd disk includes PID 1, its executor, runtime libraries and the oneshot service. The UEFI disk uses a minimal GRUB installation.

```sh
package=$(./build)
fixture=$(./build .#fixture)
raw=$(./build .#systemd-raw)
efi=$(./build .#uefi)
time sudo bash tests/functional.sh "$package/bin/pasiv" "$fixture" /mnt/reflinks "$raw" "$efi"
```

The suite checks OCI imports with ext4 and XFS, sparse raw exports, blank disks, initrd tools, image creation with and without memory, scope defaults, permissions, raw systemd boot, agentless UEFI networking, TCP and UDP tunnels over stdio and local listeners, VMM isolation, broker recovery, snapshots and disk attachment. The trim checks cover stopped ext4 and XFS guests, failed trim cleanup and a Linux data partition alongside the EFI system partition. The UEFI fixture checks Secure Boot variables, TPM 2.0 measurements on x86-64 and the persistent reset counter. The suite boots a restored live UEFI disk image and a disk fork, checks both for a marker written by the source, and probes the resumed source. On x86-64 the harness verifies Hyper-V enlightenments, TPM isolation and persistence across recovery and restart. It also checks that plain UEFI leaves the TPM off. The scope checks exercise membership, cross-scope copies, automation key restrictions, local and global defaults, and full memory exports on both backends. The Relai UEFI guest obtains an IPv4 lease and an IPv6 address with default routes. The suite probes it through the injection socket. Managed guests exercise TCP and UDP tunnels, IPv6 neighbor discovery and live policy changes. A temporary namespace on 192.0.2.8/30 tests outbound access through stacked Relai policies and the host firewall.

The shutdown checks verify that a SIGTERM handler persists a final write, systemd starts its poweroff target and an agentless guest responds to the ACPI power button. They also cover a timed-out stop, immediate poweroff during a pending stop and cross-scope denials.

The harness runs OCI, systemd and UEFI checks concurrently against one broker. Each backend uses distinct VM and snapshot names. Workers finish before the parent changes scope policy or restarts the broker. The attachment test reboots the restored disks and verifies persistent writes and loss of tmpfs state on both backends. Run the timing check without other builds or VM suites competing for the host.

## Separate integration checks

Run `sudo bash tests/restart.sh "$package/bin/pasiv" /mnt/reflinks` to check private error handling and attached TTY recovery after a broker crash and a normal restart. This uses a blank initrd VM without image fixtures.

Run `sudo bash tests/oidc.sh "$package/bin/pasiv" /mnt/reflinks` with Python 3 and OpenSSL installed for the local OIDC tests. The harness checks Unix sockets, systemd-style TCP descriptor passing, direct TCP binding, host selection and per-destination logins.

Run `sudo bash tests/https.sh "$package/bin/pasiv" /mnt/reflinks` with nginx, Python 3, OpenSSL and curl. This activates the broker through a transient systemd socket, terminates TLS in a temporary nginx instance, checks certificate verification, and exercises REST operations, exec, TCP and UDP tunnels, and sparse disk export through the proxy.

To test guest downloads separately, run `sudo bash tests/registry.sh "$package/bin/pasiv" /mnt/reflinks`. This contacts Docker Hub from both the tools VM and the explicit client fallback. An optional third argument selects another public `docker://` reference. Supply a public HTTPS raw disk URL and its `sha256:…` digest as the fourth and fifth arguments to verify guest disk import and export with a disconnected client.

The timing budget includes service startup, imports and cleanup with prebuilt binaries and local fixtures. The development host has two x86-64 vCPUs on a Xeon Gold 5218, 8 GiB RAM, Linux 6.12, systemd 257 and a loop-backed Btrfs test volume.

The separate lifecycle checks exercise Firecracker memory growth and shrink, sparse capacity, recursive memory forks, a disk fork, concurrent exec, live terminal attachment, detach and reattach across a fork, output draining, restart conflicts, trash marking and foreground shutdown. A systemd fixture has a oneshot unit that creates /run/started. Run the latter in a disposable local scope.

```sh
sudo bash tests/lifecycle.sh "$package/bin/pasiv" "$fixture" /mnt/reflinks
pasiv import init-test "$(./build .#systemd)"
pasiv run manager --systemd --from init-test
pasiv exec manager /bin/busybox cat /proc/1/comm
pasiv exec manager /bin/busybox test -e /run/started
pasiv stop manager
pasiv rm manager
```

Exec readiness precedes completion of the systemd boot transaction. Wait for the unit marker when testing a service that starts asynchronously.

## Release reliability tests

Use [the reliability harness](../tests/reliability.py) on a dedicated Linux test host with KVM, Python 3.12+, util-linux, systemd and cgroup v2 with memory and PID accounting. Run it separately from the timed functional suite. It starts its own broker and runs the CLI as UID 65534. Run one VM suite at a time on a host without another pasiv instance.

The default run includes all five cases, starting with `storage` and `vm`, followed by `pressure`, `limits` and `random`. It requires the [fault-injection build and storage prerequisites](#storage-faults-and-crash-recovery), a local OCI fixture and a writable reflink directory visible to systemd. The harness checks the arguments before starting tests.

```sh
faults=$(./build .#fault-injection)
fixture=$(./build .#fixture)
sudo python3 -B tests/reliability.py "$faults/bin/pasiv" \
  --fixture "$fixture" --store /mnt/reflinks --seed 42 --steps 7
```

Omitting `--case` is equivalent to `--case all`. To run a single case, pass its name. Only `storage` requires the instrumented build when selected individually. Every case except `storage` needs a host-visible reflink directory passed with `--store` because imports launch VMs. The `storage` and `vm` cases require `--fixture`.

Omit `--seed` for a new sequence. Save stdout and stderr together with the package path, Python version, kernel, seed, case and step count. Repeat the same command with the printed seed to replay the operation choices. Each failed check makes the command exit nonzero. A broken prerequisite or a model mismatch stops the run immediately.

Concurrent clients run automatically. The harness logs batches, releases workers together and bounds each concurrent CLI request to 30 seconds or less. The seed controls the workload. Scheduling, generated IDs and which client wins a race can vary. For exclusive operations the harness checks both the winner and the specific reason the other client failed.

Each case starts with fresh state and the same seed. A recorded check failure makes the final status nonzero while allowing later cases to run.

- `pressure` fills blocks and inodes independently on a private 16 MiB tmpfs. It races reads against scope creation and image deletion, checks rollback and restart, then exercises failed VM creation during import, a full client export volume and parallel requests at the broker's file descriptor limit.
- `limits` places only the test broker in disposable systemd scopes. It sends simultaneous requests at the task limit and checks recovery after lifting it, then forces a cgroup memory kill and verifies catalog and image contents after an explicit restart.
- `random` starts with a same-name import race and a deletion race, then generates up to 100 more steps. Two imports must retain both immutable IDs and publish exactly one name while another scope sees neither. Two deletes compete with an export of the same image. Exactly one delete must succeed. The export must return the original bytes or a clean lookup failure. After restart the harness compares IDs, names, backing bytes and staged directories against a model. Other steps exercise sparse content, sizes around 512-byte and 64 KiB boundaries, bad digests, storage pressure and broker kills.

The `vm` case needs a writable, reflink-capable directory visible to systemd and room for three guests at once. It deletes the source image while the guest writes, then shuffles groups of seven operations per backend. Use a multiple of seven for full groups. It checks persistence and Relai mode after each step, including discard and resizing. A resize check deliberately blocks catalog publication and verifies rollback before retrying and repeating a successful request. It never fills the supplied filesystem. If VM cleanup fails, the harness prints the retained store path.

Each group kills the broker with two exec sessions active, races two starts against a scope network change, and races stop against delete. It also creates a memory snapshot alongside a disk fork, races two restores to one name and checks exclusive ownership when two stopped VMs request the same disk.

The storage tests require an existing, consistent catalog to stay readable across broker restarts with no free blocks or inodes. Creating a home scope or persisting recovery changes still requires writable storage. The client must preserve existing export destinations and clean up failed transfers. Exports use a temporary file in the destination directory and publish it with a no-replace rename after syncing the data.

The memory test expects the broker to die and checks recovery after an explicit restart. It does not test service-manager restart policy. The tmpfs probes do not simulate guest disk exhaustion, reflink metadata exhaustion, power loss or a crash during a specific commit phase.

### Storage faults and crash recovery

Build the instrumented broker separately. The default package and NixOS service compile out the checkpoints. Use the instrumented package only on a dedicated test host with KVM, systemd, loop devices, Btrfs, btrfs-progs and at least 4 GiB free under `/var/tmp`. Do not run another VM suite concurrently.

```sh
faults=$(./build .#fault-injection)
fixture=$(./build .#fixture)
sudo python3 -B tests/reliability.py "$faults/bin/pasiv" \
  --case storage --fixture "$fixture" --seed 42 --steps 30
```

The storage harness creates its own preallocated 1.5 GiB loop filesystem. It takes no device path. The controller lives in a separate private directory under `/run`. A checkpoint consumes one request, records a hit and raises an error or kills the broker. Missing hits, unexpected exits and the wrong binary fail the test.

- The fixed matrix replaces and deletes named images at four boundaries. These are before opening a SQLite transaction, before writes, before commit and immediately after a durable commit. Every boundary gets a broker kill, simulated I/O error and simulated out-of-space error. An error after successful sync models a failure returning from a completed commit.
- The seed shuffles the matrix and snapshot failures. `--steps` sets the number of additional randomized imports, replacements and deletes against one persistent catalog. Use zero to run just the mandatory scenarios. After each restart, the harness compares catalog references, visible objects and on-disk files, checks raw data hashes and tests retries.
- The power-loss simulation uses an inner Btrfs loop filesystem. After syncing a baseline, the harness kills the broker before or after the SQLite commit. It reflinks the backing file before unmount, then mounts the copy to exercise filesystem recovery without the original mount's final writes. This simulates losing the inner filesystem's volatile state. It cannot reproduce a physical drive losing cached writes or a torn sector.
- Both VMMs exercise interrupted creation before and after boot, disk attachment and detachment, paused snapshots, memory capture and failed resume. Retries restore disk and tmpfs markers after snapshot deletion. The test also fills the Btrfs backing store until allocation returns ENOSPC, first during a snapshot attempt and then during a guest write with fsync. It releases the filler and verifies earlier writes and successful retries. This exercises host storage exhaustion, distinct from exhausting a guest filesystem internally.

Failure lines identify the operation and checkpoint. Several assertions can report the same underlying fault. Keep the seed and complete log.

An injected error after commit is reported to the client even though the catalog change is already visible. Check the current state before retrying. The suite checks that published images and snapshots keep their backing files, deleted objects stay deleted, and failed VM creation leaves no pending record. After a failed resume request the broker queries the VMM and retries if it is still paused. The test verifies both guest markers before restarting the broker.

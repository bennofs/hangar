# pasiv

Run untrusted Linux workloads on one host. Require KVM, including in tests.
Support Firecracker (default) and Cloud Hypervisor. Interfaces are open.

## Isolation

- Distrust images and all guest input. Protect the host and other scopes.
  Resource exhaustion is out of scope.
- Keep the frontend unprivileged and outside private storage. The privileged
  service independently authenticates and authorizes every operation.
- Verify each VMM's unique nonroot identity, private filesystem, minimal
  devices, syscall filtering, zero capabilities and blocked privilege gain.
  Fail closed on start, restore and recovery.
- Isolate imports and extract offline. Never mount guest-writable disks or
  copies on the host. Keep snapshot backing read-only to VMs.
- **Humans (OIDC)** are trusted to act in good faith. They may administer
  and issue keys only for private or shared scopes they belong to.
- An OIDC user can join a shared scope by presenting any valid key for
  that scope. Membership persists independently of the key.
- **Automation (scope keys)** is untrusted. A key alone grants access to
  one scope without membership, public publishing, key issuance or policy
  changes.
- Provide unique dual-stack addresses and outbound access without host or
  peer access. Support offline VMs and immediate, permanent scope-wide
  disconnection covering existing VMs and snapshots.

## Behavior

- Import digest-verified OCI images from registries or archives. Preserve
  filesystem and workload semantics. Support sharing, per-scope defaults
  and original image export.
- Run OCI commands or systemd. Support detached starts, interactive launches
  that stop on disconnect, independent offline terminal sessions, inspection,
  persistent restarts and deletion.
- Share disk blocks copy-on-write, report physical usage and reclaim discards.
  Allow attaching a stopped VM’s disk to another VM in the same scope.
  Enforce exclusive access and preserve writes after detachment.
- Restore consistent snapshots repeatedly on the original backend, even after
  source deletion. Disk restores reboot. Memory restores resume execution.
  Each copy has independent writes, identity and lifetime.
- Run independent operations concurrently. Serialize conflicts. Failures
  and crashes leave complete operations or clean, retryable rollbacks.

## Memory

- Configure CPUs and RAM. Default to heavy overcommit with host reclaim,
  swap and zswap. Leave scheduling and automatic resizing external.
- Support virtio-balloon (off by default) and live virtio-mem growth and
  shrink. Expose bounds, targets and actual state separately.
- Report timestamped host and VM memory, swap, zswap, memory and I/O PSI,
  major faults and OOMs without ballooning. Flag stale or missing readings.
  Treat guest pressure and available RAM as untrusted hints.

## Review and testing

- Make each component reviewable from its code, tests and dependency
  contracts alone. Keep dependencies explicit and acyclic. Map each
  invariant to its owner and tests, including cross-component guarantees.
- Default functional suite **under 30 seconds** including setup and cleanup
  on a documented host with built binaries and local fixtures. Test denials,
  confinement, conflicts and recovery deterministically. Exercise start,
  exec, restore and cleanup on both VMMs.
- Run extended isolation, crash, stress and performance tests separately,
  only before deployment or release.

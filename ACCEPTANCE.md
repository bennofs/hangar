# pasiv

Run untrusted Linux workloads on one host with Firecracker (default) and
Cloud Hypervisor. Require KVM even in tests.

Provide a clutter-free CLI for all core operations. Use sensible defaults,
clear subcommand names and at most two subcommand levels after `pasiv`
(e.g. `pasiv import`). Other interfaces are open.

Provide a self-contained NixOS module for x86-64 and AArch64 (ARM64).
Build all binaries, runtimes, guest kernel and initrd reproducibly from
source with Nix. No prebuilt binaries.

## Isolation

- Distrust images and guest input. Protect the host and other scopes.
  Resource exhaustion is out of scope.
- Keep the frontend unprivileged and outside private storage. The privileged
  service independently authenticates and authorizes every operation.
- Jail every VMM using Firecracker's jailer or an equivalent mechanism
  for the selected backend. Verify a unique
  nonroot identity, private filesystem, minimal devices, syscall filtering,
  zero capabilities and blocked privilege gain. Fail closed on start,
  restore and recovery.
- Isolate imports and extract offline. Never mount guest-writable disks or
  copies on the host. Keep snapshot backing read-only to VMs.

## Access and networking

- Trust humans to act in good faith. Support OIDC and independently
  configurable single-user local access authenticated solely by Unix
  socket permissions. Either method can be disabled.
- Only human members administer scopes and issue keys. An OIDC user can
  join a shared scope with any valid key for it. Membership persists
  independently of the key.
- Treat automation as untrusted. A key alone grants access to one scope
  without membership or administrative rights. Enforce identical visibility
  for listings, names, IDs and digests.
- Everyone can read images in the reserved global scope. Any human can
  publish, replace or delete them. Private cross-scope copies require
  membership in both scopes. New VMs use the local image named `default`
  or fall back to `global/default` when no source is specified.
- VMs have dual-stack networking behind the host firewall. Relai is the
  default and starts with no outbound grants. Online is opt-in. VM settings
  survive restarts and restores. Only human members may set scope policy.
  One Relai instance checks the VM policy before the scope policy. Direct
  connections require every enabled policy to pass. Hooks skip remaining
  policies and require a claimed provider. TCP and UDP tunnels work through
  the private injection socket even when Relai denies all outbound traffic.

## Behavior

- Import digest-verified OCI images from registries or archives. Preserve
  filesystem and workload semantics. Export disk-only images as raw files
  and memory images with settings and saved state. Replacing names never
  alters existing VMs or snapshots.
- Run OCI commands or systemd. Signal readiness when commands can execute.
  Support detached starts, interactive launches that stop on disconnect,
  inspection, persistent restarts and deletion. Independent exec sessions
  work offline with bidirectional streams, terminal resizing, interrupts
  and exit status.
- Report physical disk usage and reclaim discards. Allow exclusive attachment
  of a stopped VM's disk within its scope, even across backends. Preserve writes.
- Fork running VMs recursively from consistent snapshots. Restore repeatedly
  on the original backend, even after source deletion. Disk restores reboot.
  Memory restores resume execution with captured device state. Share unchanged
  disk blocks and RAM pages on demand. Isolate writes, identities and lifetimes.
- Run independent operations concurrently. Serialize conflicts. Failures
  and crashes leave complete operations or clean, retryable rollbacks.

## Memory

- Preserve configured CPUs and RAM across restarts. Default to heavy
  overcommit with host reclaim, swap and zswap. Leave scheduling and
  automatic resizing external.
- Support virtio-balloon (off by default) and live virtio-mem growth and
  shrink. Expose bounds, targets and actual state separately.
- Report timestamped host and VM memory, swap, zswap, memory and I/O PSI,
  major faults and OOMs without ballooning. Include per-VM PSS, shared clean
  and private dirty memory. Flag stale or missing readings. Treat guest
  pressure and available RAM as untrusted hints.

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

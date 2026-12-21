# Scaling the Pasiv Nix mount namespace

## Reproduction

Run from the Pasiv directory with KVM access, a static libc and a Pasiv
guest kernel. The executable runs only as PID 1 and powers down the guest.

```sh
tmp=$(mktemp -d)
gcc -O2 -static tests/mount-namespace.c -o "$tmp/init"
(cd "$tmp" && echo init | cpio -o -H newc --quiet) > "$tmp/bench.cpio"
cloud-hypervisor --kernel "$guest/kernel" --initramfs "$tmp/bench.cpio" \
  --cmdline 'console=ttyS0 quiet panic=1' --cpus boot=2 --memory size=4G \
  --serial tty --console off </dev/null
```

The test takes 51 samples per point on fresh children. It times the
unshare syscall alone except for the attach-32 series, which also makes
the store private, clones 32 known source paths, attaches them and verifies
device and inode identity. Fork, FD table copying, exit and namespace
destruction are outside the timer. The source directories are in the
initramfs. This measures mount topology without EROFS or Nix I/O.

The first phase creates distinct mountpoint directories under a shared
tmpfs and keeps the source clones detached. The second attaches those same
mounts, retaining all FDs. Each attach-32 child uses source paths in its
own namespace. Cloning a detached FD inherited from the parent failed
with EINVAL in this guest. The experiment does not implement transparent
first access or live updates.

Median microseconds on the x86-64 Pasiv 6.18.67 guest, one run:

| Entries | Detached | Detached + attach 32 | Attached |
|---:|---:|---:|---:|
| 0 | 10.0 | — | 12.7 |
| 100 | 8.2 | 165.8 | 95.1 |
| 1,000 | 8.8 | 179.3 | 1,106.7 |
| 5,000 | 10.6 | 163.7 | 9,798.2 |
| 10,000 | 13.3 | 221.5 | 24,757.0 |

Host scheduling varied. A separate 51-sample run without the working
set phase measured 10,656 µs attached and 9.9 µs detached at 10,000.
These measurements do not predict the speedup of an end-to-end Nix command.

## Proposed guest kernel change

Linux 6.18 fs/namespace.c copy_mnt_ns() calls copy_tree() to clone each
mount and then walks the tree again to populate the new namespace and
translate root and cwd. Sharing a propagation group still requires a
distinct mount object in each namespace. Filtering individual mounts
inside that walk would still cost linear time.

Use an opt-in store root with a shared table of immutable, read-only
leaf bindings. Scope the first implementation to a trusted publisher,
one user namespace, no nested mounts under managed entries and no
per-namespace changes to the store. Leave other mounts alone.

1. Publish a pinned source path (EROFS mount and dentry) for each target
   dentry under the writable root. Keep the table on the root mount,
   shared by reference on clone. Preserve the existing ordering and
   validity barrier. The original mount reference preserves DAX identity.
   Do not allow arbitrary mount graph cycles or a less privileged namespace
   to supply a source. Keep local inputs and literal symlinks ordinary.
2. In fs/namei.c, make a managed entry with no local mount force
   __follow_mount_rcu() into ref-walk. At __traverse_mounts() resolve
   the binding on first access, including stat. Ordinary follow_automount()
   deliberately skips some stat calls. Respect LOOKUP_NO_XDEV and mount
   restrictions. Recheck the binding and concurrent winners under the
   mount lock. Clone a private leaf from the pinned source and attach
   locally. Subsequent walks hit the usual mount hash. Never propagate
   the materialized leaf to all peers. New registry entries are visible
   through the shared table even to an evaluator already in a child.
3. Keep materialized leaves in a separate per-root cache list so both
   namespace copy passes can skip the entire group. Retain normal mount
   accounting, enumeration, teardown, and locking. Explicitly materialize
   a leaf containing root or cwd in the child. Fall back to an eager
   copy for unsupported namespace transitions, including user namespace
   changes. A private mount must never expose an empty placeholder.
4. GC first removes the binding under the same lock as installation.
   Detach materialized leaves through a per-binding reverse list. Existing
   descriptors and mappings retain their original mount references and
   device leases. Release the registry's source reference after excluding
   new lookups. Keep using the client device journal for reclamation.

Target cost for cloning is proportional to ordinary mounts and independent
of the number of registered paths. First touches and cleanup cost work
proportional to the accessed subset. Verify this after warming every
parent leaf, and test nested unshare, cwd, stat, concurrent publication,
IFD, GC races, namespace isolation and physical pin release before enabling it.

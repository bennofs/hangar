# pasiv

Run untrusted Linux workloads on one host with Firecracker (default) and
Cloud Hypervisor. Support only hosts with KVM.

Provide a self-contained NixOS module for x86-64 and AArch64 (ARM64).
Build all binaries, runtimes, guest kernel and initrd reproducibly from
source with Nix. No prebuilt binaries.

The Pasiv daemon provides isolation. The CLI is a separate client of its Unix socket API.
The core goal is simple, composable primitives.
The pasiv core (without tests or guest agent) should be kept to below 8k lines of rust.

## Isolation

- Protect the host, API access must never grant host code execution.
- Minimize attack surface to guests (guests are fully untrusted). VM isolation is key.
- Resource exhaustion is out of scope.
- Jail every VMM using systemd transient service sandboxing (for both
  Firecracker and Cloud Hypervisor). Verify a unique
  nonroot identity, private filesystem, minimal devices, syscall filtering,
  zero capabilities and blocked privilege gain. Fail closed on start,
  restore and recovery.
- Never mount guest-writable disks or copies on the host. Keep snapshot backing read-only to VMs.

## Conceptual model

**Pods**: made of 1 main vm and optional sidecar VMs whose lifetimes are bound to the main VM.
Create each VM in its own pod. Move a stopped standalone VM into another pod as a sidecar. Remove links before deleting a sidecar.
Every VM has a unique ID. Use it alone to address that VM. Point-to-point L2 links use VM IDs and interface numbers. Links can be configured between VMs using preallocated interfaces, and at most one VM (main or a sidecar) can have its uplink enabled.
Pods can be freely copied, including RAM (subject to vm configuration).
Pods support a "frozen" attribute, which means that they cannot be started, but can still be copied (the copy is not frozen).

**VMs**: single disk, backend firecracker or cloud-hypervisor, vcpus matching host.
Persistent modes are container, systemd, UEFI and Windows. A temporary start can boot the main VM into the tools initrd or the installed filesystem with the image command suppressed. Use exec for custom commands. Main exec workloads survive disconnection and support attach.
Each VM selects none, disk or full checkpoint capture. Restore resumes full checkpoints, cold boots disk checkpoints from saved storage and boots other members from current storage.

The VM spec boolean `exportable` defaults to true. Copies inherit it and
can change it independently through a spec update, even while running.
Export always requires a stopped VM. With `exportable: false`, the stream
contains only `begin` with the complete VM resource (including the flag
and unchanged checkpoint status) followed by `done`. It omits the disk,
TPM state and all checkpoint files. Copies and hashes still include storage.

A VM with full capture may opt in to pod-wide guest requests through the
live `guest_checkpoint` boolean (default false). See the
[raw memory protocol](#guest-checkpoint-protocol).
API and guest checkpoints capture the current plugged RAM without syncing
filesystems or resizing memory. To flush a running managed Linux guest,
send `{"op":"sync","vm":"…"}` before capture. It returns `{}` on success.
Live copies still sync managed guests. Guest requests acknowledge capture
before checkpoint publication. The device remains attached when
permission is off so the host can enable or revoke it while running.

On x86-64, set `"nested": true` in the VM spec to expose hardware virtualization.
It defaults to false. Both backends require nested KVM enabled on the host for
opt-in VMs. Firecracker masks VMX and SVM by default, and Cloud Hypervisor
uses its `cpus.nested` setting. The same initrd loads the host vendor's KVM
driver only for opted-in guests. Firmware guests supply their own drivers.
Stop the VM and discard its checkpoint before changing this setting.
Discard old Firecracker RAM checkpoints before upgrading, since they can
restore the previous CPU features. Avoid RAM checkpoints with an active
inner VM because the backends may not preserve nested CPU state.

**Metadata and watches** — Each metadata object belongs to one extension and has a global, pod or VM owner. Named objects are unique by extension and name within a namespace. Pods, VMs and metadata objects have independent generations. Watches can follow a namespace or an individual object. Lifecycle events publish the full affected pod or VM resource without changing its generation. Status and host capacity are read-only.

**Shared Linux boot** — Container, exec, systemd and tools boots start from
a host-local, read-only memory checkpoint. The first boot builds it in the
usual VMM sandbox with a blank disk and no uplink. The guest preloads common
drivers, including filesystems and networking, and waits on vsock before
loading virtio-blk. The broker supplies fresh randomness, wall time and the
systemd choice on each restore. Only then does Linux discover the current
disk. UEFI, Windows and explicit full checkpoint restores bypass this path.

Each backend has one slot under `/var/lib/pasiv/templates` per nested KVM
setting, initrd (tools or installed Linux), and interface count. Cloud
Hypervisor also has a slot per fixed RAM size because copy-on-write restore
requires fixed RAM. A hash inside the slot covers
the guest and VMM store paths, host kernel and CPU features, and virtual
hardware including interface count and disk capacity. Supervisors share
a read lock during restore. On a mismatch one supervisor rebuilds the same
slot under an exclusive lock and writes the hash last. Allow temporary disk
space for a full guest RAM image during generation. Firecracker captures only
boot RAM and plugs additional memory after restore, so different targets
share one template.
Both enable balloon free-page reporting and deflation on OOM.

Set `spec.memory_mib` to the desired plugged RAM in MiB. Zero (the default)
uses host capacity. Explicit targets range from 256 MiB to host capacity.
Firecracker accepts multiples of 2 MiB and keeps at least 512 MiB plugged
during a tools initrd boot. Cloud Hypervisor uses fixed RAM, so change it
only while stopped without a full checkpoint and provide at least 512 MiB
for a tools boot.

Firecracker applies the target at boot, restore, supervisor recovery and live
update. Before shrinking, the guest tries to offline movable memory blocks.
The supervisor waits up to 30 seconds for resizing, returning after two
seconds without progress. Pinned pages can prevent complete unplug.
Watch `status.memory_mib` for actual plugged RAM before subtracting balloon
usage. It is null while stopped. Keep the balloon target below desired RAM.

Controllers set `spec.balloon_mib` to the amount of RAM to reclaim in MiB.
Zero (the default) releases the balloon. The target applies at boot, after
restore and on live changes. Watch `status.balloon_mib` for the actual
inflated size, which is null while stopped or unavailable. Pasiv retries
unmet targets at five-second intervals.

Pasiv Linux guests report global kernel OOM events even when balloon
deflation avoids a kill. `status.oom` stays true until the controller changes
the balloon target or the VM starts again. It is null for stopped VMs and
firmware guests. Controllers should reduce the target on OOM. Deflation
cannot guarantee that a workload survives sustained memory pressure.

**Guest modules** — The guest checks the root filesystem signature after
restore and tries the other supported filesystems if necessary. The tools
initrd can mount a freshly formatted disk without specifying its type.

The guest build packages a compressed subset of the kernel modules with their
dependencies and aliases. To add a driver, include its name in the module list
in `guest/default.nix`. Disk-backed guests bind the packaged tree at
`/lib/modules/$(uname -r)`, covering any existing directory for that release
until shutdown. Linux uses `/run/modprobe` for late requests, including filesystem
mounts and network link creation. Use `/run/modprobe dummy` for an explicit load
even in an image without kmod. In the tools initrd, use `modprobe dummy`.

**Guest agent and metrics**: Pasiv has a guest agent to support exec functionality (also with tty) inside initrd, container and systemd guests.

**No fixed allocations**: By default guests see the full host RAM, disk and CPU capacity. Pasiv enforces no quotas for now. Keep it easy to add resource limits via systemd slices later.

**Firewalling/uplink networking**: Use one IPv4 and one IPv6 prefix with a fixed gateway address per family. Route traffic between pods through the host without direct L2 connectivity.

## Clarification

- Preallocate ten interfaces per VM by default. Interface 0 connects to the host when `uplink` is true. Otherwise it can be disconnected or used as a point-to-point link to another VM in the pod. Interfaces 1 and above are guest-managed peer interfaces. Change the count only while the pod is stopped. Rewire links or toggle a VM’s `uplink` flag while running without disturbing the other interfaces.
- An uplink lets a VM reach the internet and other uplinked pods and lets the host reach that VM. Without an uplink, direct host access is limited to guest agent exec over vsock.
- Lifecycle operations target pods. Only kill can also target a single VM, which always restarts, even if it is the main VM. Restart sidecars that exit unexpectedly while the main VM runs.
- Each pod can hold one persistent checkpoint independent of its running or stopped state. Pause all VMs together and capture each according to its checkpoint policy. Continue running after capture. Backend upgrades may invalidate saved state.
- Frozen pods can be edited, copied or unfrozen. They cannot run while frozen.
- Pause the source pod during a live copy, then resume it. Copy current storage and any existing checkpoint independently. Leave the copy stopped. Applications handle consistency beyond backend guarantees.
- Use sparse disks matching host disk capacity. The API offers no explicit sizing or resizing. Image import is orchestrated by the CLI inside the tools initrd VM. Provide `export` (sparse CBOR block stream), `hash` (content digest) and `replace` (atomic replacement guarded by `if_hash` CAS). Require a reflink-capable filesystem for copy-on-write clones.
- Each host uplink has a DHCPv4 server and advertises a dedicated IPv6 /64 for SLAAC. The network status reports the assigned IPv4 address, IPv4 gateway, expected EUI-64 address and IPv6 gateway. Guests using privacy addresses may choose a different address in that prefix. Peer links have no host lease.
- The guest agent runs BusyBox udhcpc on connected eth0 and lets Linux process router advertisements. It refreshes networking on restore and when the endpoint changes. Wire links before launching container commands, starting upstream services first. For a host uplink, wait up to eight seconds for DHCP and a usable SLAAC address. For a peer link, wait up to five seconds for DHCP and continue discovery in the background. Firmware guests manage their own networking.
- Use CBOR sequences on Pasiv streams. With `watch` enabled on `get` or `get_by_name`, send initial state first, then deliver changes without a gap. VM changes send only the full VM resource to pod watchers and leave the pod generation unchanged.
- Record main workload exit codes and timestamps.
- Persistent VM modes are `container`, `systemd`, `uefi` and `windows`. Temporary `start` flags (`initrd`, `exec`) override only the main VM for one boot: `initrd` boots the fixed tools initrd to prepare the root filesystem, and `exec` boots the installed filesystem with the `/.pasiv.json` default command suppressed. Container mode boots the guest initrd and launches the default command configured in `/.pasiv.json`.
- Windows requires Cloud Hypervisor on x86-64.
- Cold start uses current disks. Restore requires a stopped pod and uses writable clones of the checkpoint disks. Preserve the checkpoint until explicitly discarded or replaced. Host reboot recovery is outside the daemon’s scope.
- Inside each VM network namespace, `tap0` input is intentionally open so guests can reach namespace services (such as DHCP/RA), while bridge input from `br*` is dropped. Host isolation is enforced in a single `table inet pasiv` using `vmap` verdict maps (`vm_input`, `vm_out`, `vm_in`) dispatching to per-VM chains (`in_*`, `out_*`, `fwd_in_*`). VM-to-VM forwarding rules return from `out_*` so `fwd_in_*` also enforces the destination policy.

## Guest checkpoint protocol

Each VM has a 2 MiB virtio-pmem device backed by a private FUSE mount.
The supervisor checks `guest_checkpoint` when handling a request.
Revocation leaves any capture in progress alone. An authorized guest can
repeatedly pause the pod and replace its checkpoint.

Map the device as shared memory and only read from it. Start at offset
`0x1fe000` and alternate with `0x1ff000` after every result, including
errors. All callers must consume the current result before anyone starts
the next round. Keep storage drivers away from these pages.

On x86-64, set `rdi` to the current request byte. For an 8 KiB-aligned
mapping, this loop returns the result in `al` and selects the next page.

```asm
.retry:
    mov al, [rdi]
    test al, al
    jnz .done
    pause
    jmp .retry
.done:
    xor rdi, 0x1000
```

| Byte | Meaning |
| --- | --- |
| 0 | Retry the same load |
| 0x41 | Capture succeeded in the original VM |
| 0x42 | Execution resumed from the requested checkpoint |
| 0x45 | Request denied, interrupted or failed before acknowledgement |

The helper returns zero on the initial fault and invalidates both pages
on completion. Publication can still fail after acknowledgement, leaving
the previous checkpoint in place. API checkpoints preserve the last result.

The helper survives supervisor restarts. Recovery fails pending requests,
preserves completed results and resumes paused VMs. If the helper exits,
systemd stops its VMM. Runtime cleanup detaches the mount. Discard full
snapshots created before the device was added because they lack its state.

## CBOR v1 API

- **Envelope**: Unix socket `/run/pasiv.sock`, definite-length CBOR sequence items with no length prefix. Requests carry `{"version": 1, "namespace": "<name>", "op": "<op>", ...}`. The namespace can be omitted or empty for `list_namespaces`. Errors return `{"error": "<message>"}`.
- **Broker ops**: `list_namespaces` (optional `prefix`), `get` (`kind`: `namespace` | `pod` | `vm` | `metadata`, `id`, optional `watch`), `get_by_name` (`extension`, `name`, optional `watch`), `create` (`kind`: `vm` | `metadata`, `spec`), `update` (`kind`: `pod` | `vm` | `metadata`, `id`, `generation`, `spec`), `delete` (`kind`: `pod` | `vm` | `metadata`, `id`), `metrics` (namespace summary), `exec` (`vm`, `args`, `main`, optional `tty`), `attach` (`vm`).
- Only VM specs have an `extensions` map. Each key has a nonempty extension name and a nonempty path separated by the first slash, such as `app/theme/v1`. Values may be any JSON value, including null. Copies inherit the entire map.
- `create`, `update`, `replace` and `delete` accept a top-level `allowed_extensions` array of exact extension names, defaulting to `[]`. For example, `{"op":"create","kind":"vm","allowed_extensions":["app"],"spec":{"extensions":{"app/theme/v1":{"dark":true}}}}` sets an app preference. A request must list every extension whose keys it adds, changes or removes. Full VM updates (including moves) remove omitted keys. Send unchanged entries back to preserve them without listing their names. Replacement compares VMs by position, including added and removed members. Deleting a VM or pod removes its inline keys with the owner and needs no extension list.
- Standalone metadata create, update and direct delete also require the extension name. Both `app` and `app/cli/v1` require `"app"`. Deleting an owner still cascades to its metadata. Permission failures leave the entire request unapplied.
- `list_namespaces` returns a sorted array of distinct namespace names containing pods or metadata. A literal owner prefix such as `alice` selects names beginning with `alice::` followed by a nonblank suffix. The response retains the full names.
- **Supervisor ops**: `sync` (`vm`), `metrics` (`vm`), `serial` (`vm`), `export` (`vm`), `start` (`pod`, optional `initrd`, `exec`), `restore` (`pod`), `stop` (`pod`), `kill` (`pod` or `vm`), `hash` (`pod`), `replace` (`pod`, `from`, `if_hash`), `copy` (`pod`, optional `to_namespace`), `checkpoint` (`pod`), `discard` (`pod`).
- **Binary streams**: `Frame::Data`, `Frame::Error`, `serial` (`{"data": <bytes>}`) and `export` data chunks encode payloads as CBOR major type 2 byte strings (`serde_bytes`). Mid-stream `export` errors close the socket without appending a trailing error map; EOF before `{"type": "done"}` signals an incomplete export.
- **Watches**: `get` and `get_by_name` with `watch: true` emit the initial object followed by live events. Deletions end the stream; deleting a VM or its pod emits `{"pod": ..., "vm": ..., "deleted": true}` to VM watchers.
- **Kill & ownership**: `kill` with `{"pod": id}` shuts down the pod without restarting. `kill` with `{"vm": id}` restarts that VM (including the main VM). Moving a standalone VM into another pod preserves `Owner::Vm` metadata (re-parented to the destination pod) and deletes `Owner::Pod` metadata from the retired source pod.

## Implementation details

- Package Pasiv as a Nix flake.
- Use lightweight zstd compression wherever practical.
- The Pasiv daemon brokers API requests and catalog queries, while a per-pod supervisor (`pasivd supervise <pod>`) manages VM lifetimes, drains TTYs and collects serial logs across daemon restarts. Stopped idle supervisors flush up to 64 KiB of serial output to `serial.log` and exit after an idle timeout once pending exports finish, releasing their socket and being respawned on demand.
- Lifecycle:
    + systemd, uefi, and windows vms run until guest poweroff. Rebooting is supported.
    + Main workload exit stops the pod on the primary VM and restarts a sidecar.
- Use a simple versioned binary API over a Unix domain socket. Keep it easy to parse from WebAssembly and to extend compatibly.
- Metadata is stored as CBOR, use sqlite as storage engine
- Only update requires the expected generation. Reject missing or mismatched generations on update.
- Where custom nft rules are needed, provide plug in points for deployment that support live reloading (`incoming` chain in `table inet pasiv`).
- Extension metadata should be clearly separated from built-in fields in the schema
- Enable free page reporting for guests where possible
- Metrics should give access to actual usage: actual disk usage on host (including `disk`, `tpm-state` and checkpoints).
- Pasiv can be restarted without any interruption to running VMs: VMs should keep running, reattaching to VM ttys should be possible, etc
- Continuously drain the main workload while detached. Replay and clear the latest 64 KiB of terminal or pipe output on attach.
- API should provide access to VM serial logs, these do not need to be persistent and can be kept in a fixed size ringbuffer, containers/initrd should log stdout/stderr to serial
- Stop a pod gracefully (shutdown or SIGTERM). Killing a pod powers it off without restarting its VMs.

## NixOS module & operations

- `services.pasiv.enable`, `services.pasiv.ipv4Subnet` (default `10.192.0.0/10`), `services.pasiv.ipv6Subnet` (default `fd84:7061:7370::/44`) and `services.pasiv.incomingRules` (nftables snippet loaded into `chain incoming` of `table inet pasiv`).
- Store `/var/lib/pasiv` on a reflink-capable filesystem (e.g. XFS with reflink, Btrfs) for copy-on-write disk and snapshot clones.
- Reload firewall rules live without restarting running VMs using `pasivd reload` (wired to `ExecReload`).
- The module defaults `boot.kernel.sysctl."vm.overcommit_memory"` to `1` via `lib.mkDefault` so sparse guest RAM mappings and host-sized snapshots succeed without failing on commit accounting.

## Testing

- Write the functional tests in Nim. Keep the high-level cases in one file, starting with common uses and progressing to edge cases. Keep the API client and protocol helpers separate.
- Inject faults throughout the code and verify at each fault point that running pods can still be stopped or killed, stopped pods started and existing checkpoints restored.

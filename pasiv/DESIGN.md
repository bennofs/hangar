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
- Jail every VMM using Firecracker's jailer or an equivalent mechanism
  for the selected backend. Verify a unique
  nonroot identity, private filesystem, minimal devices, syscall filtering,
  zero capabilities and blocked privilege gain. Fail closed on start,
  restore and recovery.
- Never mount guest-writable disks or copies on the host. Keep snapshot backing read-only to VMs.

## Conceptual model

**Pods**: made of 1 main vm and optional sidecar VMs whose lifetimes are bound to the main VM.
Create each VM in its own pod. Move a stopped standalone VM into another pod as a sidecar. Remove links before deleting a sidecar.
Every VM has a unique ID. Use it alone to address that VM. Point-to-point L2 links use VM IDs and interface numbers. Links can be configured between VMs using preallocated interfaces, and at most one vm (main or a sidecar) gets an uplink interface.
Pods can be freely copied, including RAM (subject to vm configuration).
Pods support a "frozen" attribute, which means that they cannot be started, but can still be copied (the copy is not frozen).

**VMs**: single disk, backend firecracker or cloud-hypervisor, vcpus matching host.
Persistent modes are container, systemd, UEFI and Windows. A temporary start can boot the main VM into the tools initrd or the installed filesystem with the image command suppressed. Use exec for custom commands. Main exec workloads survive disconnection and support attach.
Each VM selects none, disk or full checkpoint capture. Restore resumes full checkpoints, cold boots disk checkpoints from saved storage and boots other members from current storage.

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

**Guest agent and metrics**: Pasiv has a guest agent to support exec functionality (also with tty) inside initrd, container and systemd guests.

**No fixed allocations**: Guests see the full host RAM, disk and CPU capacity. Pasiv enforces no quotas for now. Keep it easy to add resource limits via systemd slices later.

**Firewalling/uplink networking**: Use one IPv4 and one IPv6 prefix with a fixed gateway address per family. Route traffic between pods through the host without direct L2 connectivity.

## Clarification

- Preallocate five interfaces per VM by default, including any uplink. Change the count only while the pod is stopped. Rewire point-to-point links at runtime within a pod only.
- An uplink lets a VM reach the internet and other uplinked pods and lets the host reach that VM. Without an uplink, direct host access is limited to guest agent exec over vsock.
- Lifecycle operations target pods. Only kill can also target a single VM, which always restarts, even if it is the main VM. Restart sidecars that exit unexpectedly while the main VM runs.
- Each pod can hold one persistent checkpoint independent of its running or stopped state. Pause all VMs together and capture each according to its checkpoint policy. Continue running after capture. Backend upgrades may invalidate saved state.
- Frozen pods can be edited, copied or unfrozen. They cannot run while frozen.
- Pause the source pod during a live copy, then resume it. Copy current storage and any existing checkpoint independently. Leave the copy stopped. Applications handle consistency beyond backend guarantees.
- Use sparse disks matching host disk capacity. The API offers no explicit sizing, resizing, import or export. Require a reflink-capable filesystem for copy-on-write clones.
- Allocate uplink addresses automatically. Give each copy a new address and update it via the guest agent in initrd, container and systemd modes.
- For agentless UEFI and Windows guests, provide a small Rust DHCP/RA daemon offering each guest its assigned address. Guests apply the configuration themselves.
- Use CBOR sequences on Pasiv streams. With `watch` enabled on `get`, send initial state first, then deliver changes without a gap. VM changes send only the full VM resource to pod watchers and leave the pod generation unchanged.
- Record main workload exit codes and timestamps.
- Initrd mode boots a fixed tools initrd. Clients use it to prepare the disk root filesystem. Container mode boots a separate initrd that launches the main process from disk. The entry point may be fixed.
- Windows requires Cloud Hypervisor. ARM64 Windows support remains unverified.
- Cold start uses current disks. Restore requires a stopped pod and uses writable clones of the checkpoint disks. Preserve the checkpoint until explicitly discarded or replaced. Host reboot recovery is outside the daemon’s scope.

## Implementation details

- Package Pasiv as a Nix flake.
- Use lightweight zstd compression wherever practical.
- Use a persistent per-pod supervisor to manage VM lifetimes, drain TTYs and collect serial logs across Pasiv daemon restarts.
- Lifecycle:
    + systemd, uefi, and windows vms run until guest poweroff. Rebooting is supported.
    + Main workload exit stops the pod on the primary VM and restarts a sidecar.
- Use a simple versioned binary API over a Unix domain socket. Keep it easy to parse from WebAssembly and to extend compatibly.
- Metadata is stored as CBOR, use sqlite as storage engine
- Only update requires the expected generation. Reject missing or mismatched generations on update.
- Where custom nft rules are needed, provide plug in points for deployment that support live reloading (e.g. named extension chains etc)
- Extension metadata should be clearly separated from built-in fields in the schema
- Enable free page reporting for guests where possible
- Metrics should give access to actual usage: actual disk usage on host,
- Pasiv can be restarted without any interruption to running VMs: VMs should keep running, reattaching to VM ttys should be possible, etc
- Continuously drain the main workload while detached. Replay and clear the latest 64 KiB of terminal or pipe output on attach.
- API should provide access to VM serial logs, these do not need to be persistent and can be kept in a fixed size ringbuffer, containers/initrd should log stdout/stderr to serial
- Stop a pod gracefully (shutdown or SIGTERM). Killing a pod powers it off without restarting its VMs.

## Testing

- Write the functional tests in Nim. Keep the high-level cases in one file, starting with common uses and progressing to edge cases. Keep the API client and protocol helpers separate.
- Inject faults throughout the code and verify at each fault point that running pods can still be stopped or killed, stopped pods started and existing checkpoints restored.

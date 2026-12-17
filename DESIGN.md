# pasiv

Run untrusted Linux workloads on one host with Firecracker (default) and
Cloud Hypervisor. Support only hosts with KVM.

Provide a self-contained NixOS module for x86-64 and AArch64 (ARM64).
Build all binaries, runtimes, guest kernel and initrd reproducibly from
source with Nix. No prebuilt binaries.

Pasiv is the isolation substrate. CLI, Auth and other services are out-of-scope.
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
Arbitrary point-to-point l2 links can be configured between VMs using preallocated interfaces, and at most one vm (main or a sidecar) gets an uplink interface.
Pods can be freely copied, including RAM (subject to vm configuration).
Pods support a "frozen" attribute, which means that they cannot be started, but can still be copied (the copy is not frozen).

**VMs**: single disk, backend firecracker or cloud-hypervisor, vcpus matching host. 
Boot modes are initrd (boots into an initrd with disk available and tools + nix installed for setting up), container, systemd (launches full-system), uefi, windows (windows adds secure boot in non-enforcing mode + vtpm).
In container/initrd modes, there is a main process to execute. VMs can choose whether main process exit stops the vm or not. Pasiv records when a vm was stopped due to main process exit, with what exit code, and at what time.
VMs can set whether pod copies preserve RAM contents or not. Container/initrd boot modes can choose whether to run with TTY or not.

**Metadata and watches**: Global, Pods and VMs can contain arbitrary additional metadata, scoped below namespace (which includes a version). Pasiv supports watching for changes globally, on pod or on vm level. Each object has a generation that is incremented on change. Pod and VM lifecycle events (started, starting, exited due to main process exit, etc) are part of vm metadata and trigger watches on change, but they are not generation-controlled and do not update the generation on change, they also cannot be modified via api. Keep these readonly attributes clearly separate from the generation-controlled modifiable attributes in the schema. Changes always include the full pod/vm spec.

**Guest agent and metrics**: Pasiv has a guest agent to support exec functionality (also with tty) inside initrd, container and systemd guests.  

**No fixed allocations**: Guests see the full host RAM, disk and CPU capacity. Pasiv enforces no quotas for now. Keep it easy to add resource limits via systemd slices later.

**Firewalling/uplink networking**: Use one IPv4 and one IPv6 prefix with a fixed gateway address per family. Route traffic between pods through the host without direct L2 connectivity.

## Clarification

- Preallocate five interfaces per VM by default, including any uplink. Change the count only while the pod is stopped. Rewire point-to-point links at runtime within a pod only.
- An uplink lets a VM reach the internet and other uplinked pods and lets the host reach that VM. Without an uplink, direct host access is limited to guest agent exec over vsock.
- Lifecycle operations target pods. Only kill can also target a single VM, which always restarts, even if it is the main VM. Restart sidecars that exit unexpectedly while the main VM runs.
- Suspended and stopped are distinct pod states. Suspend saves every VM to disk, including RAM regardless of copy settings. Resume restores the pod. Backend upgrades may invalidate saved state.
- Frozen pods can be edited, copied or unfrozen. They cannot run while frozen.
- Pause the source pod during a live copy, then resume it. RAM preservation is per VM. Applications handle consistency beyond backend guarantees.
- Use sparse disks matching host disk capacity. The API offers no explicit sizing, resizing, import or export. Require a reflink-capable filesystem for copy-on-write clones.
- Allocate uplink addresses automatically. Give each copy a new address and update it via the guest agent in initrd, container and systemd modes.
- For agentless UEFI and Windows guests, provide a small Rust DHCP/RA daemon offering each guest its assigned address. Guests apply the configuration themselves.
- Send initial state first on each watch, then deliver changes without a gap. VM changes send only the full VM spec to pod watchers and leave the pod generation unchanged.
- Treat guest agent exit reports as authoritative for metadata only.
- Initrd mode boots a fixed tools initrd. Clients use it to prepare the disk root filesystem. Container mode boots a separate initrd that launches the main process from disk. The entry point may be fixed.
- Windows requires Cloud Hypervisor. ARM64 Windows support remains unverified.
- Reuse the copy machinery for suspend and resume. Host reboot recovery is outside the daemon’s scope.

## Implementation details

- Use `~/pasiv` as a reference implementation.
- Package Pasiv as a Nix flake.
- Use lightweight zstd compression wherever practical.
- Use a persistent per-pod supervisor to manage VM lifetimes, drain TTYs and collect serial logs across Pasiv daemon restarts.
- Lifecycle: 
    + systemd, uefi, and windows vms run until guest poweroff. Rebooting is supported.
    + initrd and container VMs can stop or keep running on main process exit.
- Use a simple versioned binary API over a Unix domain socket. Keep it easy to parse from WebAssembly and to extend compatibly.
- Metadata is stored as CBOR, use sqlite as storage engine
- Require the expected generation for every mutation of an existing object. Reject missing or mismatched generations.
- Where custom nft rules are needed, provide plug in points for deployment that support live reloading (e.g. named extension chains etc)
- Extension metadata should be clearly separated from built-in fields in the schema
- Enable free page reporting for guests where possible
- Metrics should give access to actual usage: actual disk usage on host, 
- Pasiv can be restarted without any interruption to running VMs: VMs should keep running, reattaching to VM ttys should be possible, etc
- VM tty should not buffer anything, but support attaching and detaching (but make sure to still drain it if no client is attached)
- API should provide access to VM serial logs, these do not need to be persistent and can be kept in a fixed size ringbuffer, containers/initrd should log stdout/stderr to serial
- Stop a pod gracefully (shutdown or SIGTERM). Killing a pod powers it off without restarting its VMs.

## Testing

- For testing, build a simple API client using chez scheme and structure the tests clearly: first "basic/normal" use cases, then edge cases. the high level test cases should be in a single file (scaffolding/api client can be in another file) which clearly shows which functionality is tested, from easy to complex
- Inject faults throughout the code and verify at each fault point that running pods can still be stopped or killed, stopped pods started and suspended pods resumed.


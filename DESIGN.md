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

**Pods**: made of 1 main vm and optional sidecards vms, lifetime if bound to main vm, sidecars are kept running exactly as long as main vm runs. 
Arbitrary point-to-point l2 links can be configured between vms (using hotplug), and at most one vm (main or a sidecar) gets an uplink interface.
Pods can be freely copied, including RAM (subject to vm configuration).
Pods support a "frozen" attribute, which means that they cannot be started, but can still be copied (the copy is not frozen).

**VMs**: single disk, backend firecracker or cloud-hypervisor, vcpus matching host. 
Boot modes are initrd (boots into an initrd with disk available and tools + nix installed for setting up), container, systemd (launches full-system), uefi, windows (windows adds secure boot in non-enforcing mode + vtpm).
In container/initrd modes, there is a main process to execute. VMs can choose whether main process exit stops the vm or not. Pasiv records when a vm was stopped due to main process exit, with what exit code, and at what time.
VMs can set whether pod copies preserve RAM contents or not. Container/initrd boot modes can choose whether to run with TTY or not.

**Metadata and watches**: Global, Pods and VMs can contain arbitrary additional metadata, scoped below namespace (which includes a version). Pasiv supports watching for changes globally, on pod or on vm level. Each object has a geenration that is incremented on change. Pod and VM lifecycle events (started, starting, exited due to main process exit, etc) are part of vm metadata and trigger watches on change, but they are not generation-controlled and do not update the generation on change, they also cannot be modified via api. Keep these readonly attributes clearly separate from the generation-controlled modifiable attributes in the schema. Changes always include the full pod/vm spec.

**Guest agent and metrics**: Pasiv has a guest agent to support exec functionality (also with tty) inside initrd, container and systemd guests.  

**No fixed allocations**: guest sees full host capacity for ram/disk/cpu, for limits we implement quotas. 

**Firewalling/uplink networking**: there is a single ipv4 + one ipv6 prefix, the gateway has a fixed IP for all VMs, VMs get a interface on the host and are reachable from the host under their IP and can reach each other via the host (routed mode, no direct L2). 

## Implementation details

- Lifecycle: 
    + systemd, uefi, and windows vms run until guest poweroff. Rebooting is supported.
    + initrd and container have two modes: stop on main process exit, 
- Use a simple binary API (but versioned) that's easy to keep backward-compat and easy to parse from webassembly
- Metadata is stored as CBOR, use sqlite as storage engine
- Use optimistic concurrency: generation may not be
- Where custom nft rules are needed, provide plug in points for deployment that support live reloading (e.g. named extension chains etc)
- Extension metadata should be clearly separated from built-in fields in the schema
- Enable free page reporting for guests where possible
- Metrics should give access to actual usage: actual disk usage on host, 
- Pasiv can be restarted without any interruption to running VMs: VMs should keep running, reattaching to VM ttys should be possible, etc
- VM tty should not buffer anything, but support attaching and detaching (but make sure to still drain it if no client is attached)
- API should provide access to VM serial logs, these do not need to be persistent and can be kept in a fixed size ringbuffer, containers/initrd should log stdout/stderr to serial
- support both stop (graceful shutdown/SIGTERM) and kill (hard poweroff)

## Testing

- For testing, build a simple API client using chez scheme and structure the tests clearly: first "basic/normal" use cases, then edge cases. the high level test cases should be in a single file (scaffolding/api client can be in another file) which clearly shows which functionality is tested, from easy to complex
- Include regular "fault points" in the code. Make a test suite that checks that for every fault point, if a fault occurs at that point, no vm is left in an inconsistent state (it can still be stopped/killed if it is running, or started if no)


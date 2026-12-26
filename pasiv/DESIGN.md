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
- Preserve capacity for host recovery and emergency VM control under guest load.
- Jail every VMM using systemd transient service sandboxing (for both
  Firecracker and Cloud Hypervisor). Verify a unique
  nonroot identity, private filesystem, minimal devices, syscall filtering,
  zero capabilities and blocked privilege gain. Fail closed on start,
  restore and recovery.
- Never mount guest-writable disks or copies on the host. Keep snapshot backing read-only to VMs.

## Design decisions for the reconciliation model

The broker and supervisors divide responsibility as follows.

- The broker owns persistence, applies backing-file edits transactionally and publishes watch events.
- The spec records intent. Status records observed state and transitions. Boot IDs let the broker reject stale reports.
- All asynchronous configuration changes go through supervisor reconciliation. Boot, recovery and live updates use the same path.
- Each subsystem reconciles directly against the latest spec. New intent supersedes old intent without queuing intermediate changes.
- The broker derives effective links from both endpoints and notifies both supervisors through their configuration watches.
- The broker records device transitions before execution and confirms completion by operation ID. Transitional status reserves the resource until the outcome is known.
- Volumes keep immutable IDs in the VM spec. Desired or observed attachments block grant revocation. PMEM replacement or remapping requires confirmed detachment.
- Capture selects disk or full state. Discard drops RAM only or the entire checkpoint.
- Supervisors sleep until an event or a pending retry. One thread mutates each VM. During blocking work an admission thread serves serial reads and rejects conflicting commands.
- Report failures per subsystem and retain desired state. Roll back only to protect safety or data integrity.

## Conceptual model

Each VM has a globally unique ID and an independent supervisor. API requests
address it within its namespace. Reciprocal network links and volume imports use global IDs. Neither grants control of the remote VM.

**VMs** have one virtio block disk, optional virtio-pmem slots and host-matched vCPUs. The backend is Firecracker or Cloud Hypervisor.
Linux is the default boot mode. UEFI and Windows use firmware. The flat spec
fields `backend`, `mode`, `nested`, `interfaces`, `tty` and `init_args` form
the cold boot configuration. Changing any of them requires a stopped VM
with no checkpoint. Other settings have their own live update rules.
Each capture request selects disk or full state. Restore resumes full checkpoints and cold boots disk checkpoints from saved storage.

The VM spec boolean `exportable` defaults to true. Copies inherit it and
can change it independently through a spec update, even while running.
Export always requires a stopped VM. With `exportable: false`, the stream
contains only `begin` with the complete VM resource (including the flag
and unchanged checkpoint status) followed by `done`. It omits the disk,
TPM state and all checkpoint files. Copies and hashes still include storage.

Full checkpoints capture the current plugged RAM without syncing
filesystems or resizing memory. To flush a running managed Linux guest,
send `{"op":"sync","vm":"…"}` before capture. It returns `{}` on success.
Live copies still sync managed guests.

On x86-64, set `"nested": true` in the VM spec to expose hardware virtualization.
It defaults to false. Both backends require nested KVM enabled on the host for
opt-in VMs. Firecracker masks VMX and SVM by default, and Cloud Hypervisor
uses its `cpus.nested` setting. The same initrd loads the host vendor's KVM
driver only for opted-in guests. Firmware guests supply their own drivers.
Stop the VM and discard its checkpoint before changing this setting.
Discard old Firecracker RAM checkpoints before upgrading, since they can
restore the previous CPU features. Avoid RAM checkpoints with an active
inner VM because the backends may not preserve nested CPU state.

**Metadata and watches** — A metadata object belongs to one extension. Its owner is either `"global"` or `{"vm":"<id>"}` in the same namespace. Named objects are unique by extension and name within a namespace. VMs and metadata objects have independent generations. Lifecycle events publish the affected VM. Restore increments the generation if it changes the volume spec. Status and host capacity are read-only.

### Updating a VM

Send the complete spec and current generation. The broker validates references,
grants, extension permissions and cold-boot restrictions in the transaction
that publishes intent. A successful response acknowledges that commit.
A newer update can supersede it while a worker is still applying changes.

Watch the VM with `get` and `watch: true`. Check the returned generation
before using these fields.

- `status.applied_generation` identifies the latest configuration applied in
  this boot. A submitted RAM target counts even while pages remain pinned.
  Stopped VMs have no live device work. A paused or CPU-frozen guest can
  defer live work until resume or thaw.
- `status.errors` maps failing subsystems to diagnostic strings for the
  current generation. The desired spec survives errors. A retry or a new
  update can clear the failures.
- `status.boot_id` identifies the current boot and is null when stopped.
  Lifecycle requests remain imperative. A supervisor report from a previous
  boot cannot change the new one.

The broker signals both endpoints when a link or its peer's lifecycle
changes. It resolves reciprocal links in a consistent catalog snapshot.
Supervisors re-read the latest configuration on startup, after reconnecting
and on change. They wait on sockets, process descriptors, guest reports and
worker completion. Timers cover pending observations, retries and idle exit.
The broker handles CPU and kill independently of the VM's mutation worker.

**Shared Linux boot** — Linux and tools boots start from
a host-local, read-only memory checkpoint. The first boot builds it in the
usual VMM sandbox with a blank disk and no uplink. The guest preloads common
drivers, including virtio-blk with automatic probing disabled, then waits
on vsock before binding the disk. The broker supplies fresh randomness, wall
time and init settings on each template restore. Only then does Linux discover
the current disk. UEFI, Windows and explicit full checkpoint restores bypass this path.

Each backend has one slot under `/var/lib/pasiv/storage/templates` per nested KVM
setting, initrd (tools or installed Linux), and interface count. Cloud Hypervisor
also has a slot per fixed RAM size. A hash inside
the slot covers the guest and VMM store paths, host kernel and CPU features,
and virtual hardware including interface count and disk capacity. Supervisors share
a read lock during restore. On a mismatch one supervisor rebuilds the same
slot under an exclusive lock and writes the hash last. Allow temporary disk
space for a full guest RAM image during generation. Firecracker guests share
one template across RAM targets for each boot mode.
Tools boots honor the configured memory target with a 512 MiB minimum; zero
(the default) uses full host RAM. Firecracker boots tools guests with 512 MiB
and hotplugs the remaining target RAM. Cloud Hypervisor uses fixed RAM and
applies the same tools minimum when a target is configured.
Both enable balloon free-page reporting and deflation on OOM.

Set `spec.memory_mib` to the desired disk boot RAM in MiB. Zero (the default)
uses host capacity. Explicit targets range from 256 MiB to host capacity.
Firecracker accepts multiples of 2 MiB. Live updates can unplug only memory
added after boot. Cloud Hypervisor uses fixed RAM, so change it only while
stopped without a full checkpoint.

Firecracker applies the target at boot, restore, supervisor recovery and live
update. The supervisor reports the current size while Firecracker adds or
removes memory asynchronously. Before shrinking, the guest tries to offline
movable memory blocks. Pinned pages can prevent complete unplug. Balloon
inflation waits for memory growth to reach the requested size.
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
initrd leaves the disk unmounted. Tools can mount a freshly formatted disk
without specifying its type and build disk contents with the static Nix CLI.
The standard guest preloads EROFS, device mapper, loop and extrofs.

The guest build packages a compressed subset of the kernel modules with their
dependencies and aliases. To add a driver, include its name in the module list
in `guest/default.nix`. Disk-backed guests bind the packaged tree at
`/lib/modules/$(uname -r)`, covering any existing directory for that release
until shutdown. Linux uses `/run/modprobe` for late requests, including filesystem
mounts and network link creation. Use `/run/modprobe dummy` for an explicit load
even in an image without kmod. In the tools initrd, use `modprobe dummy`.

### Image-provided Linux init

For the default `"mode":"linux"`, install an executable `/.pasiv-init` on the root disk.
After mounting the disk, the initrd exposes the static infrastructure agent
at `/run/pasiv-agent` and executes the image init as PID 1 with the strings
in `spec.init_args` (default `[]`). `PASIV_TTY` reflects `spec.tty` and
`PASIV_EXEC` reflects the one-boot `start.exec` flag. Both use `1` or `0`.
The image init should suppress its default workload when `PASIV_EXEC=1`.

Start `/run/pasiv-agent` without arguments and with null stdin. It listens
on vsock 1024 for infrastructure requests. After identity and network setup,
the agent creates `/run/pasiv-start`. Publish `ok` or an error message in
`/run/pasiv-ready` when initialization finishes. A full restore resumes PID 1 and
checks the existing readiness marker after refreshing identity and networking.
Publish a decimal exit code in `/run/pasiv-exit` to end the VM. Write each
marker once or rename it into place. The agent watches the directory and
checks existing markers on startup. It connects to host vsock port 1028
only when an exit is pending, retrying until the supervisor acknowledges
the saved status. The message is a big-endian signed 32-bit exit code and
the acknowledgement is one byte (`0x01`). For graceful
shutdown the agent runs an executable `/run/pasiv-poweroff` if present or
sends SIGUSR2 to PID 1.

### Guest sessions

Tools and Linux images use the same raw stream. The tools initrd supplies
the session server. Linux images supply their own, independently of the
private infrastructure agent on 1024. Send the usual version and namespace
with `{"op":"vsock","vm":"…","port":1025}`. Only 1025 is accessible.
The broker transfers the client socket and any buffered input to the VM supervisor.
The supervisor connects to the guest and relays the session. Connection failures return an error. Success switches immediately
to a duplex byte stream without a broker acknowledgement or final frame.

Send one CBOR request followed by CBOR frames. For example,
`{"Run":{"args":["sh","-c","echo hello"],"tty":false}}` runs a command.
`Main` takes the same job and survives disconnection. Send the text item
`"Attach"` to reconnect. Main and attach return `{"Attached":true}` for a
terminal or `{"Attached":false}` for pipes. Use `Data` and `Error` maps with
byte strings for I/O, `{"Size":[rows,cols]}` for resizing, and text items
`"Eof"`, `"Interrupt"` and `"Detach"` for control. Final frames are
`{"Exit":code}`, `{"ShellExit":code}` or `"Detached"`.

**No fixed allocations**: By default guests see the full host RAM, disk and CPU capacity. Pasiv enforces no quotas for now. Keep it easy to add resource limits via systemd slices later.

## Networking and lifecycle

A configured IPv6 /P provides 2^(64−P) global VM IDs, one per /64.
The default /44 gives 20 bits. Pasiv accepts /26 through /64, reserving
eight MAC bits for the interface index and two for local unicast flags.
The low 38 MAC bits hold the ID. For example, VM `abcde` gets eth0
`02:00:00:0a:bc:de` and `fd84:7061:737a:bcde::/64` in the default pool.

Create and copy reserve an ID even without an uplink. Each new VM gets a
random, immutable `incarnation` that survives reboots, spec updates and
in-place content replacement. A copy gets a new incarnation. After deletion
the ID can be reused as soon as storage cleanup and all client bindings
are complete. Exhaustion fails the request.
Deletion also revokes grants to that ID. A smaller pool must fit every
existing ID at startup. The API zero-pads hexadecimal IDs to the pool
width (at least one digit). Catalog keys and disk paths omit leading zeros.
Stop affected VMs before changing the IPv6 base address.

Clients that depend on a VM ID, its MAC addresses or its IPv6 subnet should
bind the observed ID and incarnation before installing external state.
Bindings live in SQLite and survive deletion, disconnection and daemon
restarts. They never expire and do not reserve IPv4 addresses. Each client
uses a stable name within the namespace and reconciles its own bindings
against the namespace snapshot on startup and periodically. After removing
dependent state, unbind the old incarnation. Watches can prompt earlier
reconciliation. Serialize reconciliation for each client so cleanup cannot
race its own installation of new state.

A VM has two interfaces by default. Change the count while stopped without a checkpoint. The guest manages interfaces 1 and above. Interface 0 can carry peer links when `spec.uplink` is `"none"`, the default.

- `"outbound"` permits internet access and IPv6 connections to shared VMs. Only established replies from other VMs are accepted.
- `"shared"` also accepts IPv6 connections from every uplinked VM across all namespaces. IPv4 between VMs requires a peer link. The guest is responsible for filtering.
- Both modes validate source addresses, protect host services and apply the configured incoming chain to new external connections. The host can reach either kind of uplink. Switching between them preserves the lease.
- For a direct Ethernet link, set VM A's `spec.links` to `{"0":{"vm":"B","interface":1}}` and VM B's to `{"1":{"vm":"A","interface":0}}`, substituting their actual IDs. Direct links forward Ethernet frames intact, including guest VLAN tags.
- Each interface can instead carry multiple 802.1Q peer links. Set A's `spec.links` to `{"1.12":{"vm":"B","interface":0,"vlan":47}}` and B's to `{"0.47":{"vm":"A","interface":1,"vlan":12}}`. A sends and receives VLAN 12 on eth1, B uses VLAN 47 on eth0. Create VLAN devices inside each guest, for example `ip link set eth1 up`, `ip link add link eth1 name eth1.12 type vlan id 12` and `ip link set eth1.12 up`. The agent brings up a trunk on eth0 without starting DHCP. A tagged endpoint can also connect to a direct endpoint by omitting the remote `vlan` on the tagged side and using a plain key on the direct side.
- Interface numbers and VLAN IDs in keys are canonical decimal strings. VLAN IDs range from 1 to 4094. Direct and VLAN keys cannot share an interface. The host uses tc ingress redirects on TAPs and veth pairs. A VLAN endpoint removes one matching outer tag on send and adds its local tag on receive. Untagged traffic and unconfigured tags on trunks are dropped.
- The endpoints must match exactly, including VLAN IDs. A missing, stopped, deleted or unmatched peer leaves the link disconnected. Each VM retains its own configuration. Updates and restarts preserve unrelated pairs.
- `kill` powers off a VM. `restart` boots it again in its configured mode. `pause` and `resume` keep the VMM alive. A paused VM has `status.state == "paused"` and `status.running == true`.
- A stopped VM can be frozen via `spec.frozen`. It can still be edited and copied. Copies start stopped, unfrozen and with empty links. The broker copies current storage and every committed checkpoint, preserving checkpoint IDs. It pins files by descriptor before releasing the storage lock. Copy leaves the source running or paused as it was. Running disks may change during cloning, even between volumes. For a consistent branch, capture a checkpoint first and restore its ID on the copy.
- `hash` covers the stopped VM's spec, excluding the local freeze flag and broker-assigned local volume IDs, and its storage and all committed checkpoints. Replacement retains the target ID, metadata, freeze flag and any still-applicable lease. Both VMs must be stopped.
- Use sparse [named volumes](#volumes) for the disk and PMEM. Image import is orchestrated by the CLI inside the tools initrd VM. Provide `export` (sparse CBOR block stream), `hash` (content digest) and `replace` (atomic replacement guarded by `if_hash` CAS). Require a reflink-capable filesystem for copy-on-write clones.
- Each host uplink has a DHCPv4 server and advertises a dedicated IPv6 /64 for SLAAC. The network status reports the assigned IPv4 address, IPv4 gateway, expected EUI-64 address and IPv6 gateway. Guests using privacy addresses may choose a different address in that prefix. Peer links have no host lease.
- The guest agent runs BusyBox udhcpc on eth0 for a host uplink or a direct peer and lets Linux process router advertisements. It refreshes networking on restore and when the endpoint changes. Wire links before launching image workloads, and start upstream services first when boot depends on them. For a host uplink, wait for DHCP and a usable SLAAC address. For a peer link, wait up to five seconds for DHCP and continue discovery in the background. Firmware guests manage their own networking.
- Use CBOR sequences on Pasiv streams. With `watch` enabled on `get` or `get_by_name`, send initial state first, then the latest state of changed resources. Intermediate states may be skipped. Status changes preserve the VM generation.
- Record main workload exit codes and timestamps.
- Persistent modes are `linux`, `uefi` and `windows`. The mutually exclusive `start` flags apply to one boot. Use `initrd` to prepare a disk with the tools initrd, or `exec` to ask the installed Linux init to skip its default command.
- Windows requires Cloud Hypervisor on x86-64.
- Cold start uses current disks. Restore requires a stopped VM and uses writable clones of the checkpoint disks. Keep each checkpoint until explicitly discarded or the VM is deleted or replaced. Host reboot recovery is outside the daemon’s scope.
- Inside each VM network namespace, only a host uplink passes TAP traffic into the network stack for routing and DHCP/RA. Other TAPs redirect to peers or drop frames at ingress. Host isolation is enforced in a single `table inet pasiv` using `vmap` verdict maps (`vm_input`, `vm_out`, `vm_in`) dispatching to per-VM chains (`in_*`, `out_*`, `fwd_in_*`). VM-to-VM forwarding rules return from `out_*` so `fwd_in_*` also enforces the destination policy.

### Optional Weirwall forwarding

Set `services.pasiv.weirwallAddress = "127.0.0.1:8080";` on NixOS or pass
`--weirwall-address 127.0.0.1:8080` to `pasivd`. Use a numeric host socket
address. The default is disabled. For a routed IPv6 service such as a
NetBird peer, use a bracketed address like `[fd95::12]:8080`. Use IPv4 for
host loopback. The target must safely accept requests from all outbound
and shared VMs and authenticate callers as appropriate.

With a lease, `status.weirwall_url` advertises the gateway of the target
family, for example `http://10.192.0.1:1055` or `http://[fd84:7061:7370::1]:1055`.
Without a lease or configuration it is null. The IPv6 address is the first
host address of the VM's /64. The router namespace DNATs only TCP 1055
arriving on tap0 for this gateway. Its forward filter blocks direct access
to the translated endpoint. The host checks the lease source and exact
destination and port. Routed traffic uses normal host masquerading, including
IPv6 ULA targets. A local service sees the guest source address.

For IPv4 loopback the router translates to `169.254.105.5:1055` and the
host's per-interface `vm_nat` entry translates that hop to the service.
Only the host veth enables `route_localnet`. The NixOS module admits these
DNAT connections through its input firewall. Other host firewalls must
permit the corresponding traffic. Detach removes the veth and forwarding
rules. Reloading incoming rules preserves each VM's policy.

Supervisors survive broker restarts and retain their startup configuration.
Before changing this option, stop affected VMs and let their supervisors
exit, then restart the daemon and start the VMs again.

## Volumes

A volume belongs to a VM ID and has a name of 1–128 ASCII letters, digits,
underscores, hyphens or dots. The first character cannot be a dot.
The default spec includes `"volumes":{"root":{}}`, `"disk":{"volume":"root"}`,
`"pmems":0` and `"pmem_links":{}`. An omitted `size_bytes` creates a sparse
file as large as the host filesystem. Explicit sizes are positive byte counts.
Sparse PMEM works, but writing to it requires free storage.

Each owned volume has a broker-assigned immutable `id`. Omit it on creation.
Updates can repeat or omit the current ID. Removing and recreating a name
creates a fresh identity. Copies receive new local IDs. Replacement and
restore keep IDs for surviving names and allocate fresh IDs for new names.

For example, the following spec boots from a local disk, attaches local
scratch space and imports another VM's volume into the third slot.

```json
{
  "volumes": {
    "root": {},
    "scratch": {"size_bytes": 67108864, "share": {"reader-id": "ro", "writer-id": "rw"}}
  },
  "disk": {"volume": "root"},
  "pmems": 3,
  "pmem_links": {
    "0": {"volume": "scratch"},
    "2": {"volume": "logs", "vm": "owner-id"}
  }
}
```

The owner of `logs` must grant this VM's ID access. Both disk and PMEM
references use the same format. Omit `vm` for local storage. Grants work
across namespaces. Pasiv checks the current grant each time it opens an
import. Remove desired references, even on stopped VMs, and wait for actual
detachment before changing a grant. Desired, attached and in-flight imports
also prevent deletion, replacement or restore of the imported volume.
A copy keeps external references, needs its own grants and starts with
private copies of all owned volumes. Remove the copied import before
granting the new VM access, then reattach it.

Send the complete spec with `update` to change capacity, select a disk, edit
grants or attach and detach PMEM. Slots use canonical decimal keys below
`pmems`. Empty slots consume no PCI device or address space. The separate
2 MiB checkpoint device stays attached. Linux assigns device numbers
dynamically. PMEM hotplug requires available PCI resources and guest
cooperation for removal. Firecracker uses the managed guest's PCI rescan
and removal operations. Cloud Hypervisor uses ACPI and requires PMEM sizes
aligned to 2 MiB. Its read-only PMEM grants use private mappings, so guest
writes may appear successful but never reach the owner's volume.

The broker applies `volumes.NAME.size_bytes` to the backing file. Each
`disk` or `pmem_links` reference can specify its own `size_bytes`. New
attachments and boots must match the backing size exactly. Omitting the
field selects the full file on attachment. Resizing the file leaves existing
mappings unchanged, even if they omitted the field.

- Stop the VM before changing the disk owner or volume. A live disk can
  expose a sector-aligned prefix. To grow, extend the file first, then
  increase `disk.size_bytes` on each consumer.
- To shrink, quiesce guest I/O and shrink filesystems and partitions first.
  Reduce `disk.size_bytes` and wait for `status.disk` to confirm the new
  size with state `attached` before shrinking the file. The broker rejects
  the entire update if any live or pending disk or PMEM mapping exceeds
  the proposed size. This includes paused VMs.
- Unmount PMEM, remove its slot from `pmem_links` and wait for it to leave
  `status.pmem_links` before remapping it. An unmapped tail can be truncated
  without detaching. Sharing an ordinary filesystem between writers can
  corrupt it.

The VMM opens a pinned disk directly through a per-VM bind mount. Read-only
grants use a read-only mount and a read-only virtio device. PMEM uses
per-slot hard links in separate writable and read-only mounts. A template
builder receives only a blank disk.

`status.disk` is null without a disk attachment. `status.pmem_links` is
keyed by slot. Each entry contains `reference`, the resolved volume `id`,
`size_bytes`, `access` (`ro` or `rw`) and `state` (`attaching`, `attached` or
`detaching`). `pci` is the device's PCI address in the guest, such as
`0000:00:06.0`. Find its block device through `/sys/block/pmem*`, since the
kernel numbers PMEM devices in probe order. The address can change on a cold boot
or reattachment. It is null until the device is attached and for UEFI and Windows
boots. The supervisor requests a slot. The broker resolves the current grant,
reserves the mapping and pins the file before replying. It checks boot and
operation IDs on completion. During disk resize both capacities
remain reserved. Cancelling intent leaves reservations in force until
the operation finishes. Recovery stops the VM before releasing ambiguous
pins. A separate storage journal preserves old files and truncated data
until the broker confirms the materialized volume revision.

A running or paused attachment prevents removing that volume, deleting or
replacing the owner, or restoring that volume. Checkpoints include every owned
volume by default, even unused ones. Restoring a default checkpoint recovers
the complete saved volume set. Surviving names keep current grants and
revived names start private. Copy, hash and export include all current owned
volumes. Export stores local `root` at `disk` if present, other volumes at
`volumes/NAME` and checkpoint files under `checkpoint-ID/`.

An explicit list restores only the named volumes. Other volumes keep their
current contents, sizes and grants, including volumes added later. Resuming
RAM with a changed mounted filesystem can corrupt data due to stale caches.

Use `{"volume":"data"}` for owned storage or `{"vm":"0000a","volume":"data"}`
for an attached imported disk or PMEM volume. The CLI accepts `--volume data`
and `--volume 0000a/data` respectively.
Pasiv clones its live backing into the checkpoint under a private name
`import-CHECKPOINT_ID-INDEX`. The owner and other writers can still change
the shared backing during capture. Quiesce them first for consistency.
On successful restore, matching attachments switch to the private copies
and the owner keeps the original data. Full restore preserves the saved
device layout, sizes and access mode. A later cold boot uses normal local
volume permissions. Unselected imports still require their original grants.
Match each disk and PMEM mapping to its backing size before a full checkpoint.

Use `clone_range` to copy between volumes owned by the VM named in the
request. Each endpoint accepts only `{"volume":"name"}`. Sharing grants
apply to disk and PMEM attachments and do not allow cross-VM clones.
Offsets and length are bytes. Both ranges
must be in bounds, nonempty and disjoint if they share an inode. The result
is `{}`. Matching block alignment lets Linux share complete extents through
`FICLONERANGE`. Pasiv copies unaligned edges, or the entire range when the
two offsets have different block alignment. Coordinate concurrent writers.

```json
{"op":"clone_range","vm":"owner-id","source":{"volume":"logs"},
 "destination":{"volume":"root"},"source_offset":0,"destination_offset":4096,"length":8192}
```

## CBOR v1 API

- **Envelope**: Unix socket `/run/pasiv.sock`, definite-length CBOR sequence items with no length prefix. Requests carry `{"version": 1, "namespace": "<name>", "op": "<op>", ...}`. The namespace can be omitted or empty for `list_namespaces`. Errors return `{"error": "<message>"}`.
- **Broker ops**: `list_namespaces` (optional `prefix`), `get` (`kind`: `namespace` | `vm` | `metadata`, `id`, optional `watch`), `get_by_name` (`extension`, `name`, optional `watch`), `create` (`kind`: `vm` | `metadata`, `spec`), `update` (`kind`: `vm` | `metadata`, `id`, `generation`, `spec`), `delete` (`kind`: `vm` | `metadata`, `id`), `metrics` (namespace summary), `vsock` (`vm`, `port`), `kill` (`vm`), `copy` (`vm`, optional `to_namespace`), `replace` (`vm`, `from`, `if_hash`).
- Only VM specs have an `extensions` map. Each key has a nonempty extension name and a nonempty path separated by the first slash, such as `app/theme/v1`. Values may be any JSON value, including null. Copies inherit the entire map.
- `create`, `update`, `replace` and `delete` accept a top-level `allowed_extensions` array of exact extension names, defaulting to `[]`. For example, `{"op":"create","kind":"vm","allowed_extensions":["app"],"spec":{"extensions":{"app/theme/v1":{"dark":true}}}}` sets an app preference. A request must list every extension whose keys it adds, changes or removes. Full VM updates remove omitted keys. Send unchanged entries back to preserve them without listing their names. Replacement compares the source and target specs. Deleting a VM removes its inline keys with the owner and needs no extension list.
- Standalone metadata create, update and direct delete also require the extension name. Both `app` and `app/cli/v1` require `"app"`. Deleting an owner still cascades to its metadata. Permission failures leave the entire request unapplied.
- `list_namespaces` returns a sorted array of distinct namespace names containing VMs, metadata or outstanding bindings. A literal owner prefix such as `alice` selects names beginning with `alice::` followed by a nonblank suffix. The response retains the full names.
- All supervisor operations require `vm`. They include [`clone_range`](#volumes), `sync`, `metrics`, `serial`, `export`, `start` (optional `initrd` or `exec`), `restore`, `stop`, `restart`, `pause`, `resume`, `hash`, `checkpoint` and `discard`.
- `bind` and `unbind` take `vm`, `incarnation` and `client` and return `{}`. A client name is a nonblank string up to 255 bytes. It identifies a logical consumer within the namespace and carries no authentication. Bind atomically checks the current incarnation and records one binding per client and VM. Repeating a bind on the live VM is harmless. Unbind removes only the matching binding and succeeds if already absent.
- `list_bindings` takes `client` and returns `[{"vm":"<id>","incarnation":"<token>"},...]` in the requested namespace, including deleted VMs. Use the current display width for IDs when comparing snapshots.
- A namespace lookup returns `{"vms":[...],"metadata":[...],"global":{...}}`. VM create, update, lookup and copy return `{"vm":"<id>","incarnation":"<token>","generation":1,"spec":{...},"status":{...}}`. The status includes `state` and a `checkpoint` string of `none`, `disk` or `full`.
- `checkpoint` accepts `"kind":"full"` (default) or `"kind":"disk"`. The spec has no `checkpoint` field. `discard` accepts `"kind":"all"` (default) or `"kind":"ram"`. Both `restore` and `discard` accept an optional `checkpoint` ID. Restore defaults to the newest checkpoint. Discard defaults to all checkpoints. RAM-only discard keeps the same ID and disk. Unknown IDs fail without changing storage.
- On a full checkpoint restore, `pasiv-agent` performs a non-blocking open and single atomic write to `/run/pasiv-restore` if a FIFO reader is waiting, then closes it. `restore` accepts an optional `data` byte string (up to 4096 bytes) delivered through that FIFO; omitting `data` wakes the reader with EOF. Passing `data` on a disk-only checkpoint or exceeding 4096 bytes fails before restore.
- `attach` keeps the connection to a VM's supervisor open as a session. The broker resolves the VM and hands over the stream. Later items carry no namespace or VM and always apply to that VM, even across starts. Authorizing the first item is therefore enough.
  - Commands take an `id`, for example `{"id":1,"op":"start","initrd":true}`. The reply is `{"id":1,"result":...}` or `{"id":1,"error":"..."}`. A `checkpoint` first sends `{"id":1,"progress":{"type":"captured"}}`. Commands run in order and wait while the VM is busy, up to 64 at a time. All supervisor operations work except `export`. Guest streams use `vsock` on their own connection.
  - The first item from the supervisor is the current state. Every change follows in order as `{"event":"state","seq":2,"state":"running"}`. In addition to the public states, a resettable VM without a guest is `ready`. Events never wait for a slow client. The supervisor disconnects it instead, and it can attach again.
  - `stopped` and `ready` tell how the last guest `ended`, for example `{"reason":"exited","status":0}`. Reasons are `exited`, `requested`, `killed`, `reset`, `out_of_memory`, `crashed` and `failed` (the supervisor gave up, e.g. during boot). `status` is the exit code of the main command or of a sandbox's VMM, negative for a signal. Without a sandbox the supervisor cannot see how a VMM ended, so a crash shows as `exited` without `status`.
  - `kill` in a session acts at once and cancels waiting commands. Killing a boot that has no VMM yet replaces the supervisor, which ends the session. The broker's own `kill` works without the supervisor.
  - Closing a session leaves the VM as it is. Sessions survive a broker restart and keep the supervisor of a stopped VM alive. Up to 16 can attach to one VM.
- `reset` runs one short task after another in a single sandbox. It replaces the VMM, rewinds the VM to its newest full checkpoint and keeps the namespaces, cgroup, UID and TAP devices. It accepts `reseed` and `data` like `restore` and replies once the guest runs. Attach to learn when it ends. Set `spec.reset` while stopped to enable it, which requires a Linux guest on Firecracker without uplink or links. Such a VM only supports `reset`, `stop` and `kill`.
  - A reset during a running guest kills it first. `"prepare":true` only sets up the sandbox and an idle VMM.
  - `spec.reset` maps PMEM slots to volumes of other VMs that a reset may use in place of the slot's own volume, for example `{"1":[{"vm":"0000a","volume":"b"}]}`. They must match its size and access. `reset` selects them with `pmem_links`. Listed volumes count as mapped while the sandbox runs, so their owner cannot shrink, revoke or delete them, and a reset does not write to the catalog.
  - `pasiv-launch` is PID 1 of the sandbox. It is not dumpable, starts one VMM at a time and kills every other process in between. The supervisor then empties all directories that the VMM could write. If a VMM ends with anything but status 0 or a requested kill, the supervisor removes the whole sandbox. The next `reset` sets up a new one. The same happens if the supervisor dies.
  - Consecutive guests share a UID and kernel namespaces, so only group tasks that may trust each other's VMM sandbox.
- Both checkpoint kinds accept `volumes`. Omit the field or send `null` for all owned volumes and no imports. Send `[]` for no volumes. For example, `{"op":"checkpoint","vm":"v","volumes":[{"volume":"root"},{"vm":"0000a","volume":"logs"}]}` saves RAM, the local root disk and the attached logs volume from VM 0000a. Unknown names fail before capture. TPM state is independent of the volume selection.
- `status.checkpoints` lists committed captures oldest first, each with `id`, `kind`, `boot` and the `volumes` selection (`null` for the default). The CLI derives the latest checkpoint kind and ID from the last entry. The CLI prints one ID per captured VM in argument order.
- `checkpoint` captures into a fresh directory. A running VM is paused automatically and resumes before `{"type":"captured"}`. An explicitly paused VM remains paused until `resume`. After capture, resume and live memory or balloon updates can proceed while RAM is sparsified. Conflicting lifecycle commands fail until publication. Storage and device changes can be submitted and apply after publication. The final item is `{"type":"done","checkpoint":"<id>","vm":<resource>}`. An error at either stage returns `{"error":"..."}` and leaves the previous checkpoint selected. Wait for the final item before relying on the new checkpoint.
- **Binary streams**: `Frame::Data`, `Frame::Error`, `serial` (`{"data": <bytes>}`) and `export` data chunks encode payloads as CBOR major type 2 byte strings (`serde_bytes`). Mid-stream `export` errors close the socket without appending a trailing error map; EOF before `{"type": "done"}` signals an incomplete export.
- Watches send the initial resource or namespace followed by whole changed objects. Deletion emits `{"vm":"<id>","deleted":true}` or the corresponding metadata identity. An individual watch then ends. Namespace watches continue. The broker registers watches while reading the initial snapshot under the catalog lock. After commit it publishes one shared CBOR frame per changed object. Individual watches share a channel per resource. Each namespace watcher keeps only the newest pending frame per resource. Updates to different resources can arrive in any order. If a reader falls too far behind or the broker restarts, the connection closes. Reconnect and use the fresh snapshot to replace local state.

## CPU and emergency control

Set `spec.cpu_weight` with a generation-checked VM update. The broker applies
changes directly to the cgroup even if the supervisor is unresponsive.
Copy and replace carry the source weight with the rest of the spec.
Integer weights 1–10000 (default 100) divide CPU time between busy VM
slices. Idle CPU remains available to any VM.

Zero freezes the VMM through cgroup v2. It leaves the supervisor and
storage helper available and preserves the explicit pause state. Set a
positive weight before requesting guest or lifecycle operations. A paused
VM still needs `resume`. A VM started with zero completes boot setup
before freezing, so guest code can run during startup. Freezing during an
in-flight guest request suspends progress until thaw or kill.

Startup, VMM and guest requests, snapshots, restores and device ejection
wait for readiness, completion or process exit without a wall-clock limit.
A hung guest can keep a request pending indefinitely. Use `kill` from a
second connection to cancel the boot or terminate the VM. Closing a client
connection alone does not roll back an operation.

During start or restore, `kill` interrupts the supervisor for rollback even
before a VMM exists. After boot, the broker pins the published cgroup and
checks its inode for `kill` and CPU weight changes. The kill reply acknowledges the signal
and can still show the previous state. Watch for `stopped` before restarting
or reusing storage. Cleanup runs asynchronously. If the same boot is still
live in the catalog after one second, the broker requests a supervisor
restart for recovery. Broker startup reconnects in the background. CPU policy
is reapplied on launch and recovery.

The broker rejects VM creation, VM copies and metadata creation when the
catalog filesystem has less than 50 MiB available. It checks after any queue
wait and reserves no space. Updates and deletion remain eligible.

The broker admits one storage request at a time by default. Four more can
wait in FIFO order. Further requests return `storage busy`. Set
`PASIV_STORAGE_WORKERS` (positive) and `PASIV_STORAGE_WAITERS` (zero or more)
on the broker to tune these limits. Namespace disk usage metrics, VM creation,
copy, replacement, deletion and spec edits that change backing files hold a
permit through cleanup.
A spec update needs a read to classify it and rechecks its generation after
waiting. Metadata and other spec edits bypass this queue. Supervisors
continue to schedule their own operations.

The broker accepts public and private sockets asynchronously. A fair mutex
serializes broker access to one SQLite connection. Blocking work runs off
the socket loop. Storage workers release the catalog lock during file edits,
copies and rollback. Supervisors report lifecycle changes over a separate
private socket. The global volume lock still serializes conflicting file work.

The root-only public listener caps open clients at 4096, including incomplete
requests and watches. Excess connections close. Up to 16 supervisor handoffs
can run concurrently. Further handoffs return a busy error. Passing the client
descriptor transfers responsibility for the reply, freeing the broker slot
before the command finishes. Each supervisor accepts up to 128 simultaneous
guest sessions. Disk stalls, kernel hangs and exhaustion of host resources
can still delay recovery.

## Implementation details

- Package Pasiv as a Nix flake.
- Use lightweight zstd compression wherever practical.
- The Pasiv daemon brokers API requests and catalog queries, while a per-VM supervisor (`pasivd supervise <vm>`) manages VM lifetimes and collects serial logs across daemon restarts. Stopped idle supervisors flush up to 64 KiB of serial output to `serial.log` and exit after an idle timeout once pending exports finish, releasing their socket and being respawned on demand.
- Lifecycle:
    + UEFI and Windows VMs run until guest poweroff. Rebooting is supported.
    + Main workload exit stops its VM.
- Use a simple versioned binary API over a Unix domain socket. Keep it easy to parse from WebAssembly and to extend compatibly.
- Metadata is stored as CBOR, use sqlite as storage engine
- Only update requires the expected generation. Reject missing or mismatched generations on update.
- Where custom nft rules are needed, provide plug in points for deployment that support live reloading (`incoming` chain in `table inet pasiv`).
- Extension metadata should be clearly separated from built-in fields in the schema
- Enable free page reporting for guests where possible
- Metrics should give access to actual usage: actual disk usage on host (including all owned volumes, `tpm-state` and checkpoints).
- Pasiv can be restarted without any interruption to running VMs: VMs should keep running, reattaching to VM ttys should be possible, etc
- Continuously drain the main workload while detached. Replay and clear the latest 64 KiB of terminal or pipe output on attach.
- API should provide access to VM serial logs, these do not need to be persistent and can be kept in a fixed size ringbuffer, images and the tools initrd should log stdout/stderr to serial
- Stop a VM gracefully with guest shutdown or SIGTERM.

## NixOS module & operations

- `services.pasiv.enable`, `services.pasiv.ipv4Subnet` (default `10.192.0.0/10`), `services.pasiv.ipv6Subnet` (default `fd84:7061:7370::/44`) and `services.pasiv.incomingRules` (nftables snippet loaded into `chain incoming` of `table inet pasiv`).
- The public API stays at `/run/pasiv.sock`. The root-only directory `/run/pasiv/` holds private broker and supervisor sockets and the broker, volume and network lock files. Keep this directory intact across broker restarts because supervisors can remain alive. Stop all supervisors and the broker together when upgrading from the old lock paths.
- The catalog stays in `/var/lib/pasiv`. VM directories and boot templates share `/var/lib/pasiv/storage` so snapshots can reflink from VM staging into template slots. This directory can be a separate reflink-capable mount (e.g. XFS with reflink or Btrfs).
- To upgrade from the flat layout, stop all VMs, supervisors and the broker first. Move every hexadecimal storage directory (including staged replacements) and `templates` into `storage/` before starting the new broker. Preserve hard links across the entire tree if copying to a new filesystem.
- Reload firewall rules live without restarting running VMs using `pasivd reload` (wired to `ExecReload`).
- The module defaults `boot.kernel.sysctl."vm.overcommit_memory"` to `1` via `lib.mkDefault` so sparse guest RAM mappings and host-sized snapshots succeed without failing on commit accounting.

The module assigns CPU and I/O weights 1000 to `recovery.slice`, 500 to
`control.slice` and 100 to `pasiv.slice`. Recovery covers SSH, logind,
D-Bus, NetBird and essential networking. On dedicated hosts SSH sessions
stay with sshd through PAM class `none`. Set
`services.pasiv.protectSshSessions = false` on multi-user hosts to keep
logind registration and per-user scopes. Control contains the broker and
Weirwall, with systemd memory pressure notifications enabled for Weirwall.
Supervisors and per-VM workloads share the aggregate Pasiv budget.

Recovery and control each default to `MemoryMin=128M` and `MemoryLow=256M`.
Override these via `systemd.slices.<name>.sliceConfig`. These settings
protect memory in use. The aggregate workload ceiling leaves
`services.pasiv.hostHeadroomMiB` (default 512 MiB, at most half of RAM)
for host services. An explicit `systemd.slices.pasiv.sliceConfig.MemoryMax`
overrides this calculation. Size it for the host's other services too.
At the ceiling a workload or supervisor can be OOM-killed. VMs share
memory cooperatively within the ceiling.

## Testing

- Write the functional tests in Nim. Keep the high-level cases in one file, starting with common uses and progressing to edge cases. Keep the API client and protocol helpers separate.
- Inject faults throughout the code and verify at each fault point that running VMs can still be stopped or killed, stopped VMs started and existing checkpoints restored.

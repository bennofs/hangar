# Pasiv API v1

This development version requires a new catalog. Old pod records with
`copy_ram` or suspended state cannot be loaded. Export any disks you need
with the previous version before upgrading.

Import the flake's `nixosModules.default` and enable `services.pasiv.enable`.
The host needs KVM and a reflink-capable filesystem at `/var/lib/pasiv`.
The module enables forwarding. The default routed guest networks are
`10.192.0.0/10` and `fd84:7061:7370::/44`. Choose ranges that do not overlap
other networks on the host. Set `services.pasiv.ipv4Subnet` and
`services.pasiv.ipv6Subnet` in NixOS or pass CIDRs directly at startup.

```sh
pasivd --ipv4-subnet 172.29.80.0/24 --ipv6-subnet fd2a:ba5e::/56
```

Use network addresses with prefix lengths 1–30 for IPv4 and 1–64 for IPv6.
The first IPv4 host address is the gateway. Each uplink consumes one remaining
IPv4 host address and one IPv6 /64. For example, a /63 allows two uplinks.
VMs without an uplink consume neither. Changing the options affects new
leases, including copies. Existing leases persist across daemon restarts.
Remove and re-add the uplink on a stopped VM to assign a fresh lease.

The optional
`services.pasiv.incomingRules` adds nftables rules for new inbound traffic.
Reloading the service replaces the contents of the `inet pasiv incoming`
chain without stopping VMs.

Connect to the root-only Unix stream socket `/run/pasiv.sock`. Each connection
carries one operation. Use separate connections for concurrent operations,
watches and terminals. Each direction carries a CBOR sequence (RFC 8742).
Write complete CBOR values back to back with no length prefix or delimiter.
Decode one item at a time and retain buffered bytes for the next item.
Each client item is limited to 4 MiB. Requests
are maps with text keys, integer `version` equal to 1, and required text fields
`namespace` and `op`. A failure
is a map with a text `error`. The examples show decoded values in JSON.

## Namespaces

Every request specifies a namespace. Names are case-sensitive,
contain at least one non-whitespace character and take up to 255 UTF-8 bytes.
The server requires an explicit namespace. An unused namespace starts with
no pods or metadata objects. No registration or authentication is required.
Anyone with socket access can select any namespace.

Global metadata, generations, metrics, and watch history belong to the
selected namespace. A foreign pod or VM ID returns the same error as an unknown
ID, including on copy and process requests. Follow-up items on an open stream
inherit its namespace.

On `copy`, the optional string `to_namespace` selects the destination
and defaults to the request namespace. The same namespace validation rules
apply. Only the destination catalog and watch stream receive the new pod.

Uplinks use distinct addresses from the host pools. The host routes guest
traffic between pods only within a namespace. Host access, internet access
and the host's physical capacity remain unchanged. Global `metrics` returns
`pods`, `vms`, `running_vms` and allocated `disk_bytes` for this namespace.

The CLI sends `default` unless overridden with `--namespace` or `PASIV_NAMESPACE`.

## Creating and connecting VMs

Create a VM with `kind: "vm"`. Direct pod creation is invalid. Omit `spec.pod` to
create a stopped, unfrozen pod with no links. The first VM is its main VM.

```json
{"version":1,"namespace":"build","op":"create","kind":"vm","spec":{"args":["sh"],"tty":true,"uplink":true}}
```

The response includes the VM ID in `vm` and its parent pod ID in `pod`.
Supply the pod ID in `spec.pod` on another VM create request to append a sidecar.

```json
{"version":1,"namespace":"build","op":"create","kind":"vm","spec":{"pod":"0123456789abcdef01234567"}}
```

The first VM remains the main VM. In a running pod the sidecar boots immediately
without restarting existing VMs. In a stopped pod it boots on the next start.
Discard any checkpoint before adding a VM. Adding a VM publishes the updated pod to watchers and
leaves the pod spec generation unchanged. Each new VM starts at generation 1.

Read the pod to get its generation. For links, use the two returned VM IDs
and interface numbers. Here the main VM has an uplink on interface 0, so
the link uses its interface 1. The update returns the new pod generation.

```json
{"version":1,"namespace":"build","op":"get","kind":"pod","id":"0123456789abcdef01234567"}
{"version":1,"namespace":"build","op":"update","kind":"pod","id":"0123456789abcdef01234567","generation":1,"spec":{"frozen":false,"links":[[["aaaaaaaaaaaaaaaaaaaaaaaa",1],["bbbbbbbbbbbbbbbbbbbbbbbb",0]]]}}
{"version":1,"namespace":"build","op":"start","pod":"0123456789abcdef01234567"}
```

For control operations, target a VM with `vm` alone. Target a pod with `pod` alone. Requests that
supply both are invalid. The same rule applies to metadata owners. Each ID
is resolved within the request namespace.

For example, the first kill below restarts one VM and leaves its peers running.
The second powers off the whole pod.

```json
{"version":1,"namespace":"build","op":"kill","vm":"aaaaaaaaaaaaaaaaaaaaaaaa"}
{"version":1,"namespace":"build","op":"kill","pod":"0123456789abcdef01234567"}
```

## Operations

| Operation | Target and arguments | Response |
| --- | --- | --- |
| `get` | `kind`, `id`, optional `watch` | Namespace snapshot or requested resource, followed by changes if watching |
| `get_by_name` | `extension`, `name`, optional `watch` | Metadata object, followed by changes if watching |
| `create` | `kind` (`vm` or `metadata`), `spec` | New VM or metadata object |
| `update` | `kind`, `id`, current `generation`, complete `spec` | Updated resource |
| `start`, `stop`, `kill` | Pod | Pod after transition |
| `kill` | VM | Pod after restarting just that VM |
| `copy` | Running or stopped pod | Independent stopped, unfrozen pod |
| `hash` | Stopped pod | Map with the pod content `hash` |
| `replace` | Stopped target `pod`, stopped source `from`, required `if_hash` | Updated target pod |
| `checkpoint` | Running pod | Running pod with a new checkpoint |
| `restore` | Stopped, unfrozen pod with a checkpoint | Running pod restored to its checkpoint |
| `discard` | Running or stopped pod | Pod without a checkpoint |
| `delete` | `kind` and `id` of a metadata object or stopped pod | Map with `deleted` true |
| `metrics` | Global or VM | Usage sample, including allocated and logical VM disk bytes |
| `serial` | VM | `data` array of bytes from the last 64 KiB |
| `exec` | VM, `args` array and optional `tty` | Process stream |
| `attach` | VM | Main process stream |

The `kind` values are `namespace`, `pod`, `vm` and `metadata`. The namespace is
read-only and requires an explicit empty ID. For example, send
`{"version":1,"namespace":"build","op":"get","kind":"namespace","id":""}`.
All other IDs must be nonempty strings. Both read operations default to
`watch: false`. Deleting a pod removes its VMs together.

Only the fields listed for the selected operation and target are accepted.
Omit unrelated fields even when their value would be `false` or `null`.

`checkpoint` pauses all VMs together to save their memory, execution state,
copy-on-write disks and TPM state, then lets the pod continue running. Each
pod has one persistent checkpoint. A replacement becomes visible for every VM
at once. A failed replacement leaves the previous checkpoint intact.

`start` always cold boots a stopped pod from its current disks. `restore`
replaces those disks with writable clones of the saved disks and resumes
execution. Changes since the checkpoint are lost on successful restore.
Both operations preserve the checkpoint, as do `stop` and `kill`. To restore
again, stop or kill the pod first. `discard` removes the checkpoint without
changing the active disks or the running guests.

`copy` clones current disks and any existing checkpoint independently. A live
copy pauses the source for disk consistency and never captures new RAM.
To clone execution state, checkpoint the source, copy it, then restore the
copy. Copies start without
pod-owned or VM-owned metadata. The server rewrites link endpoints to use
the copied VMs’ new IDs. To freeze a copy, update its pod spec.

`stop` waits for every VM to shut down without a deadline. The pod remains in
`stopping` until all VMs exit. A client can enforce its own deadline by sending
`kill` with the pod ID on another connection. Disconnecting leaves shutdown in progress.

## Applying maintenance changes

Copy the pod and hash the stopped copy before editing it. After maintenance,
stop the copy and pass its **original** hash as the condition on the target.
Both pods must be stopped, distinct and in the request namespace.

```json
{"version":1,"namespace":"build","op":"copy","pod":"A"}
{"version":1,"namespace":"build","op":"hash","pod":"B"}
{"version":1,"namespace":"build","op":"replace","pod":"A","from":"B","if_hash":"<original hash of B>"}
```

Here `B` stands for the pod ID returned by `copy`. The `hash` response is
`{"hash":"<64 lowercase hex digits>"}`. Treat the value as opaque.
`replace` compares it to A's current contents and returns
`{"error":"pod hash mismatch"}` on a conflict. The comparison detects
content differences, so a change that was fully reverted will match again.
A busy source may require a retry. The source stays unchanged.

The hash covers exactly the contents transferred by `replace` and `copy`.

- VM membership and machine settings in order, and links with endpoints
  identified by VM position and interface number.
- Current disks and optional TPM state, plus the active checkpoint's disks,
  TPM state, RAM and backend state files. File names, logical sizes and
  bytes count. Sparse holes and physically stored zeros compare equally.

The target keeps its pod ID, frozen flag, metadata and existing VM identities
by position. The uplink keeps the target lease if both pods have an uplink.
IDs, addresses, generations, runtime status, checkpoint slot and storage
allocation do not affect the hash. Removing a VM that owns metadata fails
atomically. Move or delete its metadata first.

A successful replacement publishes a single complete pod event. The pod and
retained VM generations advance, and added VMs start at generation 1.
A watch on a removed VM ends with its pod and VM IDs and `deleted: true`.

## Exporting a stopped VM

Send `{"version":1,"namespace":"example","op":"export","vm":"<VM ID>"}`.
The pod must be stopped. The supervisor captures the VM resource and anonymous
reflinks of its files before sending the first item. The pod can then start,
discard its checkpoint or be deleted while the client reads the export.

Read the following CBOR maps in sequence.

1. `{"type":"begin","vm":<VM resource>}` contains the same object as a VM
   `get`. Clients can write settings from this object. No `settings.json` is sent.
2. Each file starts with `{"type":"file","path":<text>,"size":<u64>}`.
   Create a new sparse file with that logical length.
3. Zero or more `{"type":"data","offset":<u64>,"data":<byte string>}` maps
   carry at most 256 KiB each. Write the bytes at the absolute offset.
   Ranges are ascending and nonoverlapping. Gaps, including trailing holes,
   read as zeros.
4. `{"type":"end_file"}` closes the file. Repeat steps 2–4 for each file.
5. Only `{"type":"done"}` confirms success. Discard incomplete output on
   `{"error":<text>}`, premature EOF or a malformed sequence.

Paths are relative. Expect `disk` and optional `tpm-state`. Only the active
checkpoint contributes `checkpoint/disk`, optional `checkpoint/tpm-state`
and one `checkpoint/state/<filename>` per backend state file. Firecracker
saves `vm` and `ram`. Cloud Hypervisor saves `memory-ranges` and its other
snapshot files. File order is unspecified. Reject unexpected paths and
symlinks when extracting. Treat disk, RAM and TPM contents as sensitive.

## Updates and watches

A plain `get` returns one value. Set `watch` to true on the same request to
receive the initial value and each matching change on the open connection.
For example, to follow a pod and its VMs, send this CBOR map.

```json
{"version":1,"namespace":"build","op":"get","kind":"pod","id":"0123456789abcdef01234567","watch":true}
```

Resource identity and `generation` are top-level fields. The writable fields
are in `spec`. Read-only runtime state is in `status` for pods and VMs.
A pod's `vms` array contains its full VM resources.

To update a resource, take its `spec` from `get`, edit it and send it back
with the target and current `generation`. An update replaces the entire spec. The namespace itself cannot be updated.

| Resource | Identity | Spec | Status |
| --- | --- | --- | --- |
| Pod | `pod` | `frozen`, `links` | `state`, `checkpoint` |
| VM | `vm` and parent `pod` | Immutable `pod` and flat machine settings below | `running`, `exit`, `checkpoint`, `checkpoint_slot`, `network` |
| Metadata | `metadata`, `extension`, `name` | `extension`, optional `name`, `owner`, `data` | None |

Pod specs require both fields. VM updates may omit `pod` or repeat the current parent ID. Omitted machine settings take
their defaults. VM configuration changes require a stopped VM without a
checkpoint. Pod updates can replace links live or set `frozen` while stopped.

`update` requires and advances the generation. VM updates publish the full VM to
global, pod and VM subscribers without changing the pod generation.
Status changes also publish events. A watch that falls more than 4096 events
behind in its namespace can receive an error. Reconnect to get fresh state.
Pod deletion events carry the pod ID and `deleted` set to true.

## Metadata objects

The snapshot's `metadata` array contains independently versioned objects.
Each has a generated `metadata` ID, a required nonempty `extension` string
and an optional nonempty `name`. Both strings are immutable and compared
exactly. Within a namespace each (`extension`, `name`) pair must be unique
across all owners. Multiple unnamed objects are allowed per extension.
The `spec.data` payload accepts any JSON-compatible CBOR value.

```json
{"version":1,"namespace":"build","op":"create","kind":"metadata","spec":{"extension":"example.org/jobs/v1","name":"build","owner":"global","data":{"queued":true}}}
{"version":1,"namespace":"build","op":"get_by_name","extension":"example.org/jobs/v1","name":"build"}
{"version":1,"namespace":"build","op":"update","kind":"metadata","id":"0123456789abcdef01234567","generation":1,"spec":{"extension":"example.org/jobs/v1","name":"build","owner":"global","data":{"queued":false}}}
{"version":1,"namespace":"build","op":"delete","kind":"metadata","id":"0123456789abcdef01234567"}
```

Use `get` by ID or `get_by_name` with both strings. Updates and deletes
require the ID so that name reuse cannot redirect a write. Updates require
the current generation, starting at 1, and the original extension and name.
Only the metadata object's generation advances.
Global watches include these changes. An object watch follows its initial
ID and ends with a `deleted` event carrying that ID.

Set `spec.owner` to `"global"` for the namespace, `{"pod":"<id>"}` for a pod, or
`{"vm":"<id>"}` for a VM. Owners must exist in the same namespace.
Set `spec.owner` to `"global"` to release a pod or VM association. Deleting a pod
deletes all objects still owned by it or its VMs and releases their names
in the same transaction.

## Machines

The read-only `global` object reports the host's available CPU count and
physical memory rounded down to an even number of MiB. Pasiv uses these
values for each VM's configured capacity. They are shared across namespaces.

- `backend` defaults to `firecracker`. The alternative is `cloud-hypervisor`.
- `mode` defaults to `initrd`. A tools initrd with Nix boots alongside a
  sparse host-sized disk at `/dev/vda`. Use exec to prepare that disk.
  The host never mounts guest filesystems.
- `container` mounts the disk as root. Provide a `/run` directory. The optional
  guest file `/.pasiv.json` supplies default `args`, `env` (an array of
  `NAME=value` strings), `dir` and `user`. `systemd` runs the disk's init as PID 1.
- `uefi` and `windows` require Cloud Hypervisor. Windows mode is x86-64 only
  and adds a software TPM and Secure Boot firmware without enrolled keys.
  Both modes are agentless and use DHCP and IPv6 router advertisements.
- Managed Linux guests boot with 256 MiB (512 MiB for the tools initrd).
  Once the guest agent is ready, Pasiv requests the rest of the host-sized
  allocation through virtio-mem. Growth is asynchronous, so applications
  may initially see less RAM. VM metrics report plugged RAM in `actual_bytes`.
  Firmware guests boot with the full allocation.
- In initrd and container modes, `args` selects the main process. Empty
  arguments use the image defaults or leave the agent available for exec.
  `tty` and `stop_on_exit` default to false. The agent reports the exit code.
  `status.exit` holds the code and Unix time in seconds, or null.
- `interfaces` defaults to five. One VM may set `uplink` true, reserving
  interface 0. Its `status.network` array contains IPv4 address, IPv4 gateway,
  IPv6 address and IPv6 gateway in that order. Without a lease it is null.
  Each point-to-point link pairs two `[vm_id, interface]` endpoints on
  different VMs in the same pod. An interface can be used only once. Configure their addresses
  inside the guests.
- `status.checkpoint` indicates a persistent checkpoint. On VMs,
  `status.checkpoint_slot` is the current storage slot (`a` or `b`) or null.
- Before saving RAM,
  Pasiv tries to unplug available memory from managed guests. It keeps at
  least the boot allocation and reserves the larger of 128 MiB or 25% of
  used memory from Linux's `MemAvailable` estimate. The guest first takes
  whole movable blocks offline within that budget. If the hypervisor leaves
  any of those blocks plugged, the guest brings them back online before
  capture or when the supervisor disconnects. Pasiv accepts partial
  reclamation after two seconds without progress or 30 seconds of waiting.
  Live sources and restored guests request their full allocation again.
- Once every VM has been captured, Pasiv resumes the source pod.
  For both hypervisors Pasiv then scans staged RAM in 1 MiB chunks and
  punches holes in zero-filled pages. The checkpoint becomes visible only
  after Pasiv syncs the saved files.
  Copies of saved Firecracker VMs share the same read-only RAM file via
  hard links. Each restore maps it privately, so guest writes use copy-on-write.
  Allow space for the uncompressed snapshot while the VMM writes it.
  Filesystems such as XFS may flush dirty pages before reclaiming the space.
  Backend snapshot limitations apply, including compatibility across upgrades.
  Applications must handle duplicated in-memory state and broken connections.

Stopping the main VM ends the pod. An unexpected sidecar exit restarts that
VM. Killing the whole pod skips graceful shutdown. Supervisors and VMMs
survive API daemon restarts. Host reboot orchestration is outside Pasiv.

## Process streams

Continue the CBOR sequence in each direction. Send `{"Data":[97,10]}` for stdin,
`{"Size":[24,80]}` for rows and columns, or a CBOR text value `Eof`,
`Interrupt` or `Detach` (attach only). An attachment starts with
`{"Attached":true}` for a TTY, false for pipes. The server sends `Data`
and `Error` byte arrays for stdout and stderr. The final item is
`{"Exit":0}`, `{"ShellExit":0}` or the text `Detached`. While detached, the guest drains the main
workload continuously and keeps the newest 64 KiB of output across both
streams. Each successful attachment takes and clears this buffer, then
receives its contents after `Attached` and before live output. The guest
preserves the distinction between stdout and stderr for pipes. If the
workload exits while detached and the VM is still running, one final
attachment can retrieve the remaining output and exit item. The serial
log is independent of this buffer.

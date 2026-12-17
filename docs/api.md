# Pasiv API v1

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
watches and terminals. Each frame has a four-byte unsigned big-endian byte
count followed by a CBOR value. Client frames are limited to 4 MiB. Requests
are maps with text keys, integer `version` equal to 1, and required text fields
`namespace` and `op`. A failure
is a map with a text `error`. The examples show decoded values in JSON.

## Namespaces

Every operation selects exactly one namespace. Names are case-sensitive,
contain at least one non-whitespace character and take up to 255 UTF-8 bytes.
The server requires an explicit namespace. An unused namespace starts with
no pods or metadata objects. No registration or authentication is required.
Anyone with socket access can select any namespace.

Global metadata, generations, metrics, and watch history belong to the
selected namespace. A foreign pod ID returns the same error as an unknown
ID, including on copy and process requests. Copies stay in the source
namespace. Follow-up frames on an open stream inherit its namespace.

Uplinks use distinct addresses from the host pools. The host routes guest
traffic between pods only within a namespace. Host access, internet access
and the host's physical capacity remain unchanged. Global `metrics` returns
`pods`, `vms`, `running_vms` and allocated `disk_bytes` for this namespace.

The CLI sends `default` unless overridden with `--namespace` or `PASIV_NAMESPACE`.

## First boot

```json
{"version":1,"namespace":"build","op":"create","vms":[{"args":["sh"],"tty":true,"uplink":true},{}],"links":[[[0,1],[1,0]]]}
```

The response is a stopped pod. Use its generated `pod` and current
`generation` in the next request.

```json
{"version":1,"namespace":"build","op":"start","pod":"0123456789abcdef01234567","generation":1}
```

VM 0 is the main VM. Other entries are sidecars. VM indices are stable
within the pod. Specify a VM with both `pod` and zero-based `vm`.

| Operation | Target and arguments | Response |
| --- | --- | --- |
| `get` | Global, metadata object, pod or VM | Read-only host capacity (`global.cpus` and `global.memory_mib`), metadata objects and pods, or the requested spec |
| `watch` | Same as get | Initial state followed by each matching change |
| `create` | `vms` array of configs and optional `links` and `frozen` | New pod |
| `create_metadata` | `extension` and optional `name`, `owner` and `data` | New metadata object |
| `update` | Metadata object, pod fields or VM config | Updated spec |
| `start`, `stop`, `kill` | Pod | Pod after transition |
| `kill` | VM | Pod after restarting just that VM |
| `copy` | Pod, optional `fresh` and `frozen` | Independent stopped pod, unfrozen by default |
| `trim` | Pod | Pod after trimming the main VM disk |
| `suspend`, `resume` | Pod | Suspended or running pod |
| `delete` | Metadata object or stopped or suspended pod | Map with `deleted` true |
| `metrics` | Global or VM | Usage sample, including allocated and logical VM disk bytes |
| `serial` | VM | `data` array of bytes from the last 64 KiB |
| `exec` | VM, `args` array and optional `tty` | Process stream |
| `attach` | VM | Main process stream |

Set `fresh` on copy to skip saved memory on all VMs. Set `frozen` to
publish the copy as an image. Copies start without any pod-owned or VM-owned metadata.

The optional positive `timeout` on stop gives the main VM that many seconds
to power off. On timeout the request fails and the VM may still shut down.
Without this field the supervisor uses its normal ten-second grace period
and then forces shutdown. Trim works on a running container or systemd root
and on a cold stopped disk via a temporary isolated initrd boot.

## Updates and watches

Include the target object's current `generation` on update, lifecycle, copy
and delete requests. Only spec updates advance it. VM updates publish the
full VM spec to global, pod and VM subscribers without changing the pod
generation. Status changes also publish events. A watch that falls more than
4096 events behind in its namespace can receive an error. Reconnect to get fresh state.
Deletion events carry the pod ID and `deleted` set to true.

Updates replace each supplied field in full. A VM update
uses `config` to replace the entire machine configuration. Configuration
changes require a stopped VM without saved RAM. Pod updates can replace
`links` live or set `frozen` while the pod is stopped or suspended.

## Metadata objects

The snapshot's `metadata` array contains independently versioned objects.
Each has a generated `metadata` ID, a required nonempty `extension` string
and an optional nonempty `name`. Both strings are immutable and compared
exactly. Within a namespace each (`extension`, `name`) pair must be unique
across all owners. Multiple unnamed objects are allowed per extension.
The `data` payload accepts any JSON-compatible CBOR value and defaults to `{}`.

```json
{"version":1,"namespace":"build","op":"create_metadata","extension":"example.org/jobs/v1","name":"build","data":{"queued":true}}
{"version":1,"namespace":"build","op":"get","extension":"example.org/jobs/v1","name":"build"}
{"version":1,"namespace":"build","op":"update","metadata":"0123456789abcdef01234567","generation":1,"data":{"queued":false}}
{"version":1,"namespace":"build","op":"delete","metadata":"0123456789abcdef01234567","generation":2}
```

Get and watch accept either the ID or both `extension` and `name`.
Update and delete require the ID and generation. Generations start at 1.
An update replaces `data`, transfers `owner`, or does both. Omitted fields
are preserved. Only the metadata object's generation advances.
Global watches include these changes. An object watch follows its initial
ID and ends with a `deleted` event carrying that ID.

The owner is `"global"` by default, `{"pod":"<id>"}` for a pod, or
`{"pod":"<id>","vm":0}` for a VM. Owners must exist in the same namespace.
Set `owner` to `"global"` to release a pod or VM association. Deleting a pod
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
  IPv6 address and IPv6 gateway in that order. Without a lease it is null. Each point-to-point link pairs two
  `[vm, interface]` endpoints in the same pod. Configure their addresses
  inside the guests.
- `status.saved` means the next boot will restore a saved memory snapshot.
  It clears after successful restore.
- `copy_ram` defaults to false. Copies pause all running VMs, reflink disks
  and save selected memory. Starting the copy restores those VMs and
  cold-boots the rest. Suspension saves RAM for every VM. Before saving RAM,
  Pasiv tries to unplug available memory from managed guests. It keeps at
  least the boot allocation and reserves the larger of 128 MiB or 25% of
  used memory from Linux's `MemAvailable` estimate. The guest first takes
  whole movable blocks offline within that budget. If the hypervisor leaves
  any of those blocks plugged, the guest brings them back online before
  capture or when the supervisor disconnects. Pasiv accepts partial
  reclamation after two seconds without progress or 30 seconds of waiting.
  Live sources and restored guests request their full allocation again.
- Once every VM has been captured, live copies resume the source pod.
  For both hypervisors Pasiv then scans staged RAM in 1 MiB chunks and
  punches holes in zero-filled pages. The copy becomes visible only after
  Pasiv syncs the saved files. Suspended pods stay paused during this work.
  Copies of saved Firecracker VMs share the same read-only RAM file via
  hard links. Each restore maps it privately, so guest writes use copy-on-write.
  Allow space for the uncompressed snapshot while the VMM writes it.
  Filesystems such as XFS may flush dirty pages before reclaiming the space.
  Backend snapshot limitations apply, including compatibility across upgrades.
  Applications must handle duplicated in-memory state and broken connections.

Stopping the main VM ends the pod. An unexpected sidecar exit restarts that
VM. Stop requests allow graceful shutdown before forcing poweroff. Killing
the whole pod skips graceful shutdown. Supervisors and VMMs survive API
daemon restarts. Host reboot orchestration is outside Pasiv.

## Process streams

Use the same framing in both directions. Send `{"Data":[97,10]}` for stdin,
`{"Size":[24,80]}` for rows and columns, or a CBOR text value `Eof`,
`Interrupt` or `Detach` (attach only). An attachment starts with
`{"Attached":true}` for a TTY, false for pipes. The server sends `Data`
and `Error` byte arrays for stdout and stderr. The final frame is
`{"Exit":0}`, `{"ShellExit":0}` or the text `Detached`. While detached, the guest drains the main
workload continuously and keeps the newest 64 KiB of output across both
streams. Each successful attachment takes and clears this buffer, then
receives its contents after `Attached` and before live output. The guest
preserves the distinction between stdout and stderr for pipes. If the
workload exits while detached and the VM is still running, one final
attachment can retrieve the remaining output and exit frame. The serial
log is independent of this buffer.

# Pasiv CLI

Build the client with `cargo build --locked` or `./build` (Nix). Install it
with `nix profile install .`. Run `pasiv` as root on the daemon host. It connects to
`/run/pasiv.sock`. Use `--host unix` to select this socket or
`--host unix:///absolute/path` for another local socket. The flag overrides
`PASIV_HOST`. Select a server namespace with `--namespace` or
`PASIV_NAMESPACE`. The CLI defaults to `default`.

## Start a VM

```sh
pasiv run tools --initrd --blank -d
pasiv exec tools sh -c 'uname -a'
pasiv exec tools -t sh
pasiv metrics tools
pasiv serial tools
pasiv stop tools
pasiv cp base -f tools
pasiv run demo --from base -- sh -c 'echo hello'
pasiv rm demo
```

A name identifies a pod. For process, network, serial and VM metrics commands,
a name or pod ID selects the main VM. Supply a VM ID to target a specific
VM, including a sidecar. Use `inspect NAME` to see the full pod and its
VM IDs under `vms[].vm`, or `inspect VM_ID` for one VM.

`kill NAME` and `kill POD_ID` power off the entire pod. `kill VM_ID` restarts
only that VM. Other pod lifecycle commands take a name or pod ID.

`run` starts a stopped VM, or creates one from `--from`, the selected scope's
`default` image, or `global/default`, in that order. Use `--no-create` to
require an existing VM. Use `--initrd --blank` for a new empty disk.
Boot modes are `--initrd`, `--linux` (container), `--systemd`, `--uefi`
and `--windows`. The two firmware modes require Cloud Hypervisor.
Use `--backend cloud-hypervisor` to select it for Linux.

Foreground runs return the process status. New foreground workloads stop the
VM on exit. When restoring memory, `run` attaches to the saved workload
unless you pass `-d`. The saved stop-on-exit setting still applies.
Use `-t` for a terminal, Ctrl-P Ctrl-Q to detach and `pasiv attach NAME` to
connect again. Each attachment replays and clears the last 64 KiB of output
produced while detached, then shows live output. If the workload has
already exited and its VM is still running, attach once to retrieve the
remaining output and exit status. With `-d`, `run` prints the pod ID and
keeps newly booted VMs up after the process exits. Firmware and systemd
boots run detached. `stop` waits indefinitely for graceful shutdown.
To force poweroff while it waits, run `kill` with the pod name or pod ID
from another terminal. Use `suspend` and `resume` to preserve the entire pod.

## Images and scopes

```sh
pasiv scope team
pasiv import base docker://docker.io/library/busybox:latest
pasiv --scope team run builder -f default/image/base -t -- /bin/sh
pasiv ls team
pasiv --scope team ls vm --json
pasiv import system ./root.raw --raw
pasiv export system ./copy.raw
```

Scopes group names within a server namespace. Select one with `--scope` or
`PASIV_SCOPE`. Names default to the `default` scope. The CLI uses the
`pasiv/cli/v1` extension for name bindings (`name/<scope>/<name>`) and
scope settings (`scope/<scope>`). VMs and images share names within a scope.
Deleting a pod releases its name. An unnamed metadata object owned by the
pod stores its scope and image details independently of the name binding.
Pods without such a record appear in the default scope.

`cp NAME -f SOURCE` creates a frozen image. Use `--replace` to retain the
previous image by ID and `--public` to put the new name in `global`.
A live managed copy can include RAM. Use `--fresh` on `cp` or `run` for a
disk-only copy.

`import` builds an image in a tools VM. Supply an OCI archive or a
`docker://` reference and optionally `--fs xfs` (default ext4). Use
`--client-pull` for local Skopeo. With `--raw`, supply a file or HTTPS URL.
Use `--digest sha256:…` to verify the result. Import replaces an existing
image by name. Export requires a new destination and the system socket.
It reads frozen single-VM files in the local state directory, checks the
image again before publishing and preserves holes. A saved-memory image
produces a directory with disk, settings and backend state. Exporting an
unmodified raw import preserves its original length.

## Resources and networking

VMs use host CPU, memory and disk capacity. Each VM has one disk.

Networking defaults to isolated. Use `run --online`, `network NAME online`
or `network scope online` to enable an uplink. Use `offline` to disable it.
Changing a VM's uplink requires a stopped VM without saved RAM.

## Testing

Run `cargo test --locked` for local tests. For the end-to-end suite, use
a dedicated host with a running Pasiv daemon and jq installed. Run as root
from the checkout on that host.

```sh
PATH="$(./build)/bin:$PATH" bash tests/cli.sh
```

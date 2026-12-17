# Pasiv CLI

The default Nix package includes `pasiv` and `pasivd`. Enabling the NixOS
module installs the CLI. Run it as root on the daemon host. It connects to
`/run/pasiv.sock`. Use `--host unix` to select this socket or
`--host unix:///absolute/path` for another local socket. The flag overrides
`PASIV_HOST`.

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

A VM name identifies a pod. Process, network, trim, serial and VM metrics
commands use VM 0. Lifecycle operations apply to the entire pod. You can
also use pod IDs and main VM IDs. Use `inspect` to see the full pod, including
any sidecars created through the [API](api.md).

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
boots run detached. Use `stop --timeout SECONDS` for graceful shutdown, `kill` for
immediate poweroff, or `suspend` and `resume` to preserve the entire pod.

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

Scopes are local namespaces. Everyone with socket access has full access to
all scopes. Select one with `--scope` or `PASIV_SCOPE`. Names default to
the `default` scope. The CLI stores each name and scope separately under
`pasiv/cli/v1/name/<scope>/<name>` and `pasiv/cli/v1/scope/<scope>` in
the metadata catalog. Different names can be published concurrently. VMs
and images share a namespace within each scope. Deleting a pod releases
its name. Preserve the `pasiv/cli/v1` pod extension when updating pod
metadata through the API. It records the scope and image details.
Pods without that extension appear in the default scope.

`cp NAME -f SOURCE` creates a frozen image. Use `--replace` to retain the
previous image by ID and `--public` to put the new name in `global`.
A live managed copy can include RAM. Use `--fresh` on `cp` or `run` for a
disk-only copy, including when overriding a saved configuration.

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
Use `pasiv disk trim NAME` to trim a mounted root filesystem in a running
container or systemd VM. On a stopped VM, Pasiv boots an isolated tools
initrd to trim the disk without starting the installed workload.

Networking defaults to isolated. Use `run --online`, `network NAME online`
or `network scope online` to enable an uplink. Use `offline` to disable it.
Changing a VM's uplink requires a stopped VM without saved RAM.
TCP and UDP tunnels connect to the running VM's uplink from the host.

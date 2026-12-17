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

Foreground runs return the process status and stop on main process exit.
Use `-t` for a terminal, Ctrl-P Ctrl-Q to detach and `pasiv attach NAME` to
connect again. Each attachment replays and clears the last 64 KiB of output
produced while detached, then shows live output. If the workload has
already exited and its VM is still running, attach once to retrieve the
remaining output and exit status. A detached boot (`-d`) prints the pod ID and keeps the VM
up after the process exits. Firmware, systemd and memory restores run
detached. Use `stop --timeout SECONDS` for graceful shutdown, `kill` for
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
the `default` scope. The CLI stores the name index under the global extension
`pasiv/cli/v1`. Preserve it when updating global metadata through the API.
Unregistered pods appear by ID in the default scope.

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

## Differences from the earlier CLI

- Only Unix sockets are supported. HTTP, saved broker destinations, automatic
  terminal reconnection, authentication and keys are absent.
- VMs use host CPU, memory and disk capacity. There is no `--blank SIZE`,
  `cp --size`, CPU or RAM sizing, balloon configuration or `resize`.
  Each VM has one disk. `disk trim` works live on a managed root or offline
  in a tools boot. Secondary disk attach and detach are unavailable.
- Networking defaults to isolated. Use `run --online`, `network NAME online`
  or `network scope online`. Use `offline` to disable it. VM changes require
  a cold stopped VM. Relai policies, logs and capture are unavailable.
  TCP and UDP tunnels connect to the running VM's uplink from the host.
- `ls --json` and `inspect` include Pasiv2 pod and VM fields. The earlier
  JSON schema and shell trash flag are not fully reproduced.

# Usage

## Authentication

Run `pasiv login`. Open the displayed URL in a browser and enter the code. The provider must advertise the device authorization and token endpoints via OIDC discovery and issue RS256 JWT bearer access tokens for the configured audience. Register a public device client without a client secret. The CLI requests `openid offline_access` and sends the configured audience. The broker accepts an HTTPS JWKS URL or an absolute path to a trusted local public key set.

The CLI saves broker-validated credentials in a mode 0600 file per broker socket directory under `$XDG_STATE_HOME/pasiv` (default `~/.local/state/pasiv`). When the provider issues a refresh token, the CLI renews the access token on the next command near or after expiry. Only the provider receives the refresh token. Run `pasiv login` again if the provider declines refresh or the session has no refresh token and expires. `pasiv logout` removes the saved credentials.

Set `PASIV_TOKEN` to an automation key or an OIDC access token. The broker checks permissions for either credential. An explicit token overrides the saved login and is never refreshed by the CLI. With neither credential, the CLI uses the local human socket. Pass `--scope team` before the command or set `PASIV_SCOPE`. Human users start in a personal scope.

Only local and OIDC users can ask the broker to fetch `docker://` images or `https://` raw disks. Automation keys can upload local files or use `--client-pull` for registry images.

## Shared scope example

```sh
pasiv image import base ./rootfs.oci.tar --public
pasiv image default base
pasiv scope create team
pasiv --scope team key create
pasiv --scope team run builder -d --offline -- /bin/sleep 3600
pasiv --scope team exec builder -t /bin/sh
pasiv --scope team snapshot create builder checkpoint
pasiv --scope team restore checkpoint copy
pasiv --scope team fork copy branch --disk
pasiv --scope team inspect branch
pasiv --scope team metrics branch
pasiv --scope team trim branch
pasiv --scope team stop branch
pasiv --scope team delete branch
```

## Raw disks

```sh
pasiv image import system ./root.raw --raw
pasiv run server --image system --systemd
pasiv exec server /bin/sh -c 'cat /proc/1/comm'
pasiv image export system ./original.raw
```

Use a local file or give the broker an HTTPS URL for an uncompressed raw disk, including a partitioned UEFI disk.

```sh
pasiv image import appliance https://images.example.org/appliance.raw --raw
```

For HTTPS imports the client sends only the request. The broker downloads the disk in the same isolated network namespace used for registry pulls. The URL must be publicly reachable from that network, and redirects must use HTTPS. The broker needs temporary space for the download while it creates the sparse disk.

The disk must be nonempty and its size a multiple of 512 bytes. Pasiv keeps the original capacity and skips zero-filled blocks when storing the disk. The host never mounts or unpacks the filesystem. Use `--digest sha256:…` to verify the entire file. Export returns the original bytes, including after a VM writes to its own clone.

By default, Pasiv supplies the Linux kernel and initramfs. The guest mounts a writable ext4, XFS or Btrfs filesystem directly on `/dev/vda`. Direct Linux boot does not support partition tables. Convert container formats such as QCOW2 to raw before import. Import accepts opaque bytes, so filesystem compatibility is checked at boot. Use a root filesystem built for the host architecture.

Raw disks have no default command. For a root without systemd, supply a command such as `pasiv run shell -t --image system -- /bin/sh`, or use `-d` and start processes with `pasiv exec`. With `--systemd`, PID 1 starts before all services are ready.

## Debugging in the initrd

Run `pasiv run debug --image system --initrd` to open a root BusyBox shell before mounting the image. The agent runs from the initrd even if the disk has no usable filesystem. Pasiv ignores the image’s command, user, working directory and environment. It allocates a terminal automatically for the default shell when stdin is a terminal.

For example, inspect an ext4 root disk from the shell with these commands.

```sh
mount -t ext4 -o ro /dev/vda /mnt
ls /mnt
umount /mnt
exit
```

Exiting the foreground shell stops the VM. Files in the initrd are temporary. Writes to the VM’s disk persist. Use `--initrd -- dmesg` to run a single command or `--initrd -d` followed by `pasiv exec debug -t sh` for repeated sessions. The VM keeps initrd mode across restarts. This mode conflicts with `--systemd` and `--uefi`.

## UEFI boot

```sh
pasiv image import appliance ./appliance.raw --raw
pasiv run vm --image appliance --uefi --cpus 2 --memory 4096
pasiv inspect vm
```

Use a whole raw disk for the host architecture with an EFI system partition, a fallback bootloader (`EFI/BOOT/BOOTX64.EFI` on x86-64 or `EFI/BOOT/BOOTAA64.EFI` on AArch64) and VirtIO block and network drivers. Pasiv provides read-only Cloud Hypervisor firmware. There is no persistent EFI variable store, virtual TPM, installer or graphical console.

`--uefi` selects Cloud Hypervisor and detached operation. The VM keeps this mode across restarts. Success means the hypervisor started, with no check that the guest OS booted. Use fixed RAM. Workload commands, `--systemd`, `-t`, exec, trim, resize, ballooning, snapshots and forks are unavailable. Host metrics remain available. Configure the guest OS to shut down when it receives an ACPI power button event for `pasiv stop` to work.

Each VM has a private IPv6 /64 shown as `ipv6_prefix` in inspect. Managed Linux guests use the fixed address at `addresses[2]`. For each UEFI guest, a `pasivd` worker in its router namespace leases `addresses[0]` over DHCPv4 for two minutes and advertises the IPv6 prefix for SLAAC. Their `addresses[2]` is null because the OS chooses the interface identifier and may use privacy addresses. Pasiv permits outgoing IPv6 sources within that VM's prefix. DNS servers are 1.1.1.1 and 2606:4700:4700::1111. Address configuration stays local to the VM while offline. The host still blocks external traffic in offline mode.

## Tunnels

Use a running VM’s name or ID and a destination port. The broker connects to the VM’s assigned IPv4 address, so the service must listen on that address or all interfaces. Tunnels work when the VM or scope is offline, including for agentless UEFI guests. Opening a tunnel leaves the network policy unchanged.

```sh
ssh -o 'ProxyCommand=pasiv tunnel %h %p --stdio' user@builder
pasiv --scope team tunnel builder 80 --listen 8080
pasiv tunnel resolver 53 --udp --listen 127.0.0.1:5353
```

TCP is the default. Choose either `--stdio` or `--listen`. A bare listen port binds to 127.0.0.1. Use port 0 to choose a free port and read the address on stderr. Anyone who can reach the listener can use the tunnel with your access. The CLI opens a new broker connection for each TCP client or UDP sender. A UDP listener tracks up to 256 senders and releases each after 60 seconds of inactivity.

TCP stdio transfers raw bytes. UDP stdio prefixes each datagram in both directions with its two-byte big-endian payload length. Keep stdin open while reading replies. Closing stdin ends the UDP tunnel immediately, since UDP has no end-of-stream signal.

## OCI images and access

Use `--fs xfs` to build an XFS root disk. The default is `--fs ext4`. This works for registry pulls, client pulls and local OCI archives. Raw imports preserve the supplied filesystem and reject `--fs`.

```sh
pasiv image import builder docker://docker.io/library/busybox:latest --fs xfs
pasiv image list
pasiv run build --image builder -t -- /bin/sh
```

The `fs` field in `image list` shows the selected filesystem, or null for a raw disk. The OCI digest and exported archive are independent of this choice. If you import the same source with both filesystems, select the desired image by name or ID.

- `pasiv image import base docker://docker.io/library/busybox:latest` sends only the reference to the broker. The broker pulls anonymously over HTTPS in an isolated network namespace using DNS at 1.1.1.1. The host, private networks and other VMs are blocked. For registries requiring local credentials or private connectivity, add `--client-pull` to fetch with the client's Skopeo and upload the archive.
- Local single-platform OCI archives are always uploaded. Both paths verify and extract offline. Add `--digest sha256:…` to require an expected manifest. Export writes the original archive to a new file. Private sharing uses `image share IMAGE SCOPE`. Each image remains addressable by ID or digest when its name is reassigned.
- Human members of the owning scope can run `pasiv image delete IMAGE` with a name, ID, or digest. Use the ID from `pasiv image list` if multiple owned images match. Deletion removes the stored image and clears any scope or public defaults pointing to it. Scopes without a default fall back to the public default if one exists. Existing VMs and snapshots keep their own disks.
- `scope join` reads PASIV_INVITE for an OIDC member joining a shared scope. `key list` shows key fingerprints for `key revoke`. Issued keys can operate workloads, including deleting stopped VMs in their own scope.

## Shutting down a VM

```sh
pasiv stop worker
pasiv stop desktop --timeout 120
```

`stop` requests an orderly shutdown and waits up to 60 seconds by default. It returns an error on timeout. The guest may still finish shutting down. Check `pasiv inspect NAME` for its current state.

- Managed Linux guests with Pasiv as PID 1 send SIGTERM to applications, allow up to five seconds for them to exit, terminate remaining processes, sync filesystems and power off.
- With `--systemd`, Pasiv asks systemd to start `poweroff.target`. The guest controls service shutdown and timeouts.
- With `--uefi`, Pasiv presses the virtual power button. A guest that ignores it or requires confirmation may stay running.

**`pasiv kill NAME` cuts power immediately**, even while another client waits for `stop`. It skips guest shutdown and sync, so unsaved data can be lost. Both commands keep the VM and its disk for `pasiv start NAME`.

## Running VMs

- `run` defaults to Firecracker, one CPU, 512 MiB RAM and the image command. Arguments after `--` replace the command. Use `-d` for detached operation, `-t` for a terminal, or `--systemd` for an image with systemd. The broker stops a foreground VM on disconnect. Use `start` to boot the same disk again.
- `network VM offline` and `scope network offline` have matching online modes. The scope override preserves individual preferences. Offline mode keeps IPv4 ARP, IPv6 neighbor discovery and broker tunnels available. The host blocks external traffic even if a guest adds its own routes. Managed guests remove both default routes while offline and restore them when online. Exec uses vsock independently of IP connectivity.
- For UEFI guests, Pasiv omits the DHCPv4 router option and advertises a zero IPv6 router lifetime while offline. After a live change, the OS may keep an old route until DHCP renewal or the next router advertisement. Pasiv cannot remove static routes inside an agentless guest.
- OCI imports get a sparse 1 TiB ext4 or XFS disk. Clones and restores inherit the source capacity. In `inspect`, `disk_capacity_bytes` is logical capacity and `disk_bytes` is the allocated block count in bytes, including shared blocks. Provision enough real space for concurrent writes.
- `pasiv trim VM` asks the running guest to send discard requests for free space using Linux FITRIM. Both ext4 and XFS roots are mounted without continuous discard, so deleting files alone does not immediately release host storage. Both backends support native discard. Firecracker enables it on every writable drive using the Sync I/O engine.
- Stop both VMs, then `attach RECEIVER DONOR`. Start the receiver to access /dev/vdb in the guest. Stop it and `detach RECEIVER` before starting or deleting the donor. Snapshotting with a secondary disk is disabled.
- A snapshot captures memory and disk unless given `--disk`. Memory restores require the original backend and compatible CPU and VMM versions. A disk restore runs the boot workload again.

## Memory

- Maximum RAM defaults to the broker host's `MemTotal`, capped at 1 TiB and never below boot RAM. The growth range rounds down to 128 MiB increments on both backends. The VM starts at its boot target. Use `--max-memory` to set a different ceiling or set it equal to boot RAM to disable hotplug.
- Both backends support virtio-mem. For example, use `pasiv run NAME -d --memory 512 --max-memory 1024` then `pasiv resize NAME 768`. Both backends require the difference between maximum and boot RAM to be a multiple of 128 MiB. Resize in 2 MiB increments from boot RAM. Targets are total MiB. Check `pasiv metrics NAME` for `actual_bytes` as the guest plugs or releases memory asynchronously. Use `--balloon` at boot and `resize NAME 64 --balloon` for a 64 MiB inflation target. Metrics without a VM require human access. Guest measurements are untrusted.

## Broker restarts

- Detached VMs (including `start`, `restore`, `fork` and `--systemd`) keep running across broker stops and restarts. On startup the broker verifies each surviving VMM and reapplies network policy. Open exec sessions disconnect. Use `pasiv exec` to open a new session. Foreground VMs and VMs that fail recovery are stopped. VMs started by older brokers lack the detached flag and stop on the first upgrade. Use `pasiv start` to boot saved disks after that upgrade or a host reboot.

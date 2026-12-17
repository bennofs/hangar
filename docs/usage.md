# Usage

## Authentication

Run `pasiv login`. Open the displayed URL in a browser and enter the code. The provider must advertise the device authorization and token endpoints via OIDC discovery and issue RS256 JWT bearer access tokens for the configured audience. Register a public device client without a client secret. The CLI requests `openid offline_access` and sends the configured audience. The broker accepts an HTTPS JWKS URL or an absolute path to a trusted local public key set.

By default Pasiv connects over Unix sockets. Use `pasiv --host https://vm.example.org login` for one command or set a default for all commands, including login and logout.

```sh
config=${XDG_CONFIG_HOME:-$HOME/.config}/pasiv
mkdir -p "$config"
printf '%s\n' https://vm.example.org >"$config/host"
pasiv login
pasiv ls
```

`--host` overrides `PASIV_HOST`, which overrides the single line in
`$XDG_CONFIG_HOME/pasiv/host` (default `~/.config/pasiv/host`). Use
`--host unix` to select local sockets explicitly. A bare hostname or
`host:port` selects HTTPS. The CLI verifies the server name and certificate
using system trust roots. Use `SSL_CERT_FILE` for a private CA bundle.
For direct loopback access specify `http://127.0.0.1:7400` or
`http://[::1]:7400`. HTTP exposes credentials and VM data to anyone able to
observe the connection. See [HTTPS deployment](install.md#https) and the
[HTTP API](api.md).

The CLI saves broker-validated credentials in a mode 0600 file per TCP destination or Unix socket directory under `$XDG_STATE_HOME/pasiv` (default `~/.local/state/pasiv`). When the provider issues a refresh token, the CLI renews the access token on the next command near or after expiry. Only the provider receives the refresh token. Run `pasiv login` again if the provider declines refresh or the session has no refresh token and expires. `pasiv logout` removes the saved credentials.

Set `PASIV_TOKEN` to an automation key or an OIDC access token. The broker checks permissions for either credential. An explicit token overrides the saved login and is never refreshed by the CLI. With neither credential, the CLI uses the local human socket for Unix connections. TCP operations require authentication. Pass `--scope team` before the command or set `PASIV_SCOPE`. Human users start in a personal scope.

## Instances and scopes

Both `run` and `cp` accept `-f` as shorthand for `--from`.

An image is a frozen VM. It cannot start in place. Use `run NAME --from SOURCE` to create a VM or `cp NAME --from SOURCE` to save a frozen copy. VMs and images in one scope share a namespace. Use names, IDs or the explicit `vm/` and `image/` prefixes.

```sh
pasiv ls
pasiv ls scope
pasiv scope team
pasiv ls team
pasiv ls scope/team
pasiv --scope team ls image --json
pasiv --scope team key create
```

`ls` shows the selected scope's VMs and images alongside accessible scopes as `scope/NAME`. Use `ls vm`, `ls image` or `ls scope` to filter by kind. Add `--json` for structured output. The selected scope has `selected: true` in its scope row.

`pasiv scope NAME` creates a missing scope. If it already exists, supply a valid key for that scope through `PASIV_INVITE` or `--key`. Use `pasiv scope NAME --join` to prevent creation on a typo. Joining grants lasting membership to the authenticated human. Revoking the key does not remove members. Use `key ls` to find fingerprints for `key revoke`.

## Copying between scopes

```sh
pasiv import default ./rootfs.oci.tar --public
pasiv --scope team cp default --from global/image/default
pasiv --scope team run builder -d --relai -- /bin/sleep 3600
pasiv cp checkpoint --from team/vm/builder
pasiv run branch --from team/builder
pasiv --scope team cp prepared --from builder --fresh
pasiv run fresh --from team/image/prepared
pasiv network scope/team relai
pasiv network scope/team online
```

`--scope` selects the destination. An unqualified source uses that same scope. To copy from another scope, use `SCOPE/NAME`, `SCOPE/vm/NAME` or `SCOPE/image/NAME`. Human users need membership in both private scopes. Automation keys can use only their own scope and read global images. Each copy is independent of the source and follows the destination's network policy.

The reserved `global` scope contains public images. Everyone can read them. Any human user can publish, replace or delete them. Use `--public` on `import` or `cp` to publish there, `pasiv ls global` to list them and `pasiv --scope global rm IMAGE` to delete one. **Publishing a memory snapshot exposes its saved memory and settings.** Use `cp --fresh` to omit memory. Check the disk and boot command for sensitive data before publishing.

The CLI builds imports in a temporary VM in the selected scope. If you select `global` directly, the builder runs in your personal scope. Automation keys can build private images.

## Default images

When creating a VM without `--from` or `--blank`, Pasiv looks for an image named `default` in the selected scope, then `global/default`. If neither exists, specify a source. Replace a scope's default with `pasiv cp default --from SOURCE --replace`. Existing VMs keep their own disks.

## Raw disks

```sh
pasiv import system ./root.raw --raw
pasiv run server --from system --systemd
pasiv exec server /bin/sh -c 'cat /proc/1/comm'
pasiv export system ./original.raw
```

Use a local file or an HTTPS URL for an uncompressed raw disk, including a partitioned UEFI disk.

```sh
pasiv import appliance https://images.example.org/appliance.raw --raw
```

For a local file, the CLI streams the bytes over the guest’s standard input. For HTTPS, the CLI passes the URL through standard input and curl downloads directly to the disk inside the VM. Redirects must use HTTPS. The download must fit in the temporary 1 TiB disk. The CLI trims the snapshot to the downloaded length.

The disk must be nonempty and its size a multiple of 512 bytes. Pasiv keeps the original capacity and skips zero-filled blocks when storing the disk. The host never mounts or unpacks the filesystem. Use `--digest sha256:…` to verify the entire file. Export returns the original bytes, including after a VM writes to its own clone.

By default, Pasiv supplies the Linux kernel and initramfs. The guest mounts a writable ext4, XFS or Btrfs filesystem directly on `/dev/vda`. Direct Linux boot does not support partition tables. Convert container formats such as QCOW2 to raw before import. Import accepts opaque bytes, so filesystem compatibility is checked at boot. Use a root filesystem built for the host architecture.

A raw disk without `/.pasiv.json` has no default command. For a root without systemd, supply a command such as `pasiv run shell -t --from system -- /bin/sh`, or use `-d` and start processes with `pasiv exec`. With `--systemd`, PID 1 starts before all services are ready.

## Debugging in the initrd

Run `pasiv run debug --from system --initrd` to open a root BusyBox shell before mounting the image. The agent runs from the initrd even if the disk has no usable filesystem. Pasiv ignores the image’s command, user, working directory and environment. It allocates a terminal automatically for the default shell when stdin is a terminal.

Every `--initrd` boot includes Nix, Skopeo, umoci, curl, CA certificates, mkfs.ext4, mkfs.xfs and the Pasiv import helper. Normal boots use the smaller initrd with the core agent. To start without an image, run `pasiv run debug --initrd --blank 4GiB`. Sizes accept bytes or the suffixes KiB, MiB, GiB and TiB and must be positive multiples of 512 bytes.

Nix has `flakes` and `nix-command` enabled. Run `nix run nixpkgs#hello` or `nix shell nixpkgs#jq` inside the VM. The first use downloads Nixpkgs and dependencies, so it needs an online VM. The Nix store lives in RAM and disappears at shutdown. Tools VMs default to 2048 MiB. Increase `--memory` for larger packages or builds.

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
pasiv import appliance ./appliance.raw --raw
pasiv run vm --from appliance --uefi --cpus 2 --memory 4096
pasiv inspect vm
```

Use a whole raw disk for the host architecture with an EFI system partition, a fallback bootloader (`EFI/BOOT/BOOTX64.EFI` on x86-64 or `EFI/BOOT/BOOTAA64.EFI` on AArch64) and VirtIO block and network drivers. Pasiv provides read-only Cloud Hypervisor firmware with Secure Boot support. It boots in Setup Mode without enrolled keys, so it accepts unsigned bootloaders. EFI variables do not persist across power cycles. Pasiv does not provide an installer or graphical console.

On x86-64, use `pasiv run win --from windows-disk --windows` for a prepared Windows disk. This selects UEFI and Cloud Hypervisor, enables Hyper-V enlightenments and attaches a persistent software TPM 2.0. It defaults to two vCPUs and 4 GiB of RAM. Override these with `--cpus` and `--memory`. A later `pasiv run win` keeps the same configuration. Plain `--uefi` leaves both Hyper-V enlightenments and TPM disabled.

Each TPM runs in a separate sandbox. Its state lives outside the guest disk, survives stops and is removed when you delete the VM. Disk snapshots exclude TPM state. The host can read this state. Protect it along with the disk when backing up the host.

`--uefi` selects Cloud Hypervisor and detached operation. The VM keeps this mode across restarts. Success means the hypervisor started, with no check that the guest OS booted. Use fixed RAM. Workload commands, `--systemd`, `-t`, exec, live disk trim, resize, ballooning, memory snapshots and live memory copies are unavailable. Host metrics remain available. Configure the guest OS to shut down when it receives an ACPI power button event for `pasiv stop` to work.

Each VM has a private IPv6 /64 shown as `ipv6_prefix` in inspect. Managed Linux guests use the fixed address at `addresses[2]`. UEFI guests obtain `addresses[0]` over DHCPv4 and choose their own IPv6 address via SLAAC, so their `addresses[2]` is null. Both network modes provide default routes.

### Copying a running UEFI guest

```sh
pasiv cp checkpoint --from vm
pasiv run restored --from checkpoint
pasiv run clone --from vm --fresh
```

Both `cp` and `run --from VM --fresh` briefly pause the VM while copying its disk. The source resumes automatically. The copies are **crash-consistent**. Pasiv cannot flush the guest’s caches, so recent writes may be missing and applications may need recovery on boot. For a clean copy, shut down the guest before running `cp`.

Both copies boot without the source’s RAM or TPM state. Windows-mode copies each get a fresh TPM. If disk encryption depends on the original TPM, you may need a recovery key.

## Network policy

New VMs default to Relai with no outbound grants. A copy or restart inherits its saved VM preference and policy. Use `--online` for direct outbound access through the firewall, or `--relai` to select the saved Relai policy. Both modes block host and peer access. Exec uses vsock independently of IP connectivity.

The host routes each VM’s IPv4 address and IPv6 /64 through its `pv` interface. Direct mode forwards guest packets. Relai opens upstream sockets with the VM’s IPv4 address and the fixed `::2` address in its IPv6 prefix. Direct mode preserves any SLAAC address the guest selects. Both modes use the same host masquerading rules for internet access.

For example, save this policy as `web.toml` to allow DNS and TLS for one site.

```toml
[[rules]]
mode = "pass"
protocol = "tls"
host = "example.org"
port = 443
```

```sh
pasiv run builder -d --relai-config web.toml
pasiv network builder relai --config web.toml
pasiv network scope/team relai --config team.toml
pasiv network builder online
pasiv network scope/team online
```

The CLI reads the local file. Each update replaces the full policy. Omit the file to reuse the saved policy, or supply an empty file to deny all outbound connections. All Relai instances in a scope read the same scope policy file. Relai polls both policies for changes about every 200 ms. Changes can revoke existing flows. Switching between Relai and direct routing disconnects existing flows. Use `inspect VM` for the VM's `online`, `relai_config` and `scope_relai` settings and `ls scope --json` for scope policies. `effective_online` means a running VM has both the VM and scope set to online.

A human member can apply policy to `scope` (the selected scope) or `scope/NAME`. Automation keys can change their VMs' policies. Each VM runs one Relai instance when either policy is enabled. Relai evaluates the VM policy first, then the scope policy. Selecting online skips only the selected policy. Scopes start online.

Use the `dns`, `rules` and `fetch` sections from [Relai's policy example](../relai/policy.example.toml). Every rule and FETCH block needs a mode.

- `mode = "pass"` continues to the next enabled policy. Direct outbound connections require a pass at every enabled layer and still go through the host firewall.
- `mode = "hook"` sends matching traffic to a provider that has claimed the configured `hook_token`. A VM hook skips the scope policy. Without a provider, Relai denies the connection. Providers can connect inside the VM's network namespace on port 1094 using [Relai's claim protocol](../relai/OPERATIONS.md#hook-connections).

Pasiv manages addresses, sockets, output directories and the Relai CA. Relai checks DNS queries in the same order. A static answer ends the lookup at that layer and grants no connection. Permitted queries without a static answer go to 1.1.1.1.

Pasiv generates one CA per broker data directory on first startup and reuses it across scopes, VMs and restarts. Back up the `ca` directory under `PASIV_ROOT` securely. The broker supplies the key to Relai through systemd credentials. Policies cannot supply their own CA paths.

For HTTPS FETCH, download the public certificate over a trusted connection and give it to the guest application. Pasiv does not change guest trust stores.

```sh
curl -fsS --unix-socket /run/pasiv/api http://localhost/v1/ca.crt -o pasiv-ca.crt
pasiv exec builder sh -c 'cat >/tmp/pasiv-ca.crt' <pasiv-ca.crt
pasiv exec builder curl --cacert /tmp/pasiv-ca.crt https://registry.npmjs.org/left-pad
```

This policy allows the example request.

```toml
[[fetch]]
mode = "pass"
rule = "GET https://registry.npmjs.org/*"
```

HTTPS FETCH verifies upstream certificates by default. An explicit `tls_mitm = true` on a TLS rule also uses the broker CA for the guest connection, but skips upstream certificate validation. Ordinary TLS rules pass through unchanged.

## Relai settings and capture

Each VM has one settings file, independent of the VM and scope policies.
Pasiv supplies the network addresses, descriptors, provider port, CA, policy
paths and output directories. You can override the fields in `[limits]`,
`[log]` and `[pcap]` shown in [Relai’s settings example](../relai/settings.example.toml).
Pasiv defaults to an 8 MiB log budget. Capture starts disabled.

For example, save this as `settings.toml` to enable capture with a 64 MiB
budget and allow immediate reuse of closed capture files.

```toml
[limits]
flows = 64

[pcap]
enabled = true
budget = 67108864
retention_secs = 0
```

```sh
pasiv run builder -d --relai-settings settings.toml
pasiv relai get builder
pasiv relai set builder settings.toml
pasiv relai usage builder
pasiv relai logs builder --follow
umask 077
pasiv relai pcap builder > traffic.pcapng
pasiv relai pcap builder --follow | wireshark -k -i -
pasiv relai set builder /dev/null
```

Use `pasiv relai get builder --raw > saved.toml` to save the exact TOML
overrides, including comments. This produces an empty file when the VM
uses defaults. Edit the file and apply it with `pasiv relai set builder saved.toml`
or supply it on stdin with `pasiv relai set builder - < saved.toml`.

Each set replaces all overrides. Omitted values revert to defaults. Relai
polls for updates about every 200 ms. Reducing the flow limit preserves
existing flows and stops new admissions until usage drops below the limit.
New endpoints use the updated buffer sizes. Lower storage budgets apply on
the next reservation. If retention prevents reclaiming enough space, Relai
pauses forwarding until space is available. The default minimum retention
is five minutes for each output.

Pasiv stores logs and captures with the VM. They survive restarts and
switches to direct networking. Read them while Relai is running, even if
capture is now disabled. Retained segments count toward the same storage
budgets across restarts. Removing the VM deletes both outputs.

Following logs flushes pending records more often, which can
increase storage use. Capture files can include TLS secrets.


## Tunnels

Use a running VM’s name or ID and a destination port. The broker connects to the VM’s assigned IPv4 address, so the service must listen on that address or all interfaces. Tunnels work with an empty policy, including for agentless UEFI guests. In Relai mode the broker uses a private packet injection socket in the VM’s namespace. Opening a tunnel leaves the network policy unchanged.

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
pasiv import builder docker://docker.io/library/busybox:latest --fs xfs
pasiv ls image --json
pasiv run build --from builder -t -- /bin/sh
```

The CLI launches a temporary Firecracker VM with a blank disk and the tools initrd. It runs the importer with `exec`, stops the VM, creates a disk-only snapshot and deletes the temporary VM. If the client is killed or loses contact before cleanup, look for an `import-` VM in `pasiv ls`. Stop and delete it once you have confirmed it is unused.

- Registry pulls run anonymously in the VM. For registries requiring local credentials or private connectivity, use `--client-pull` to fetch with the client's Skopeo. Local single-platform OCI archives and client pulls stream to a VM with an empty Relai policy.
- The CLI selects an empty Relai policy before extraction. The helper checks the manifest, layers and configuration and writes the entrypoint, command, environment, user and working directory to `/.pasiv.json`. The core agent reads this file at boot. An explicit command replaces the entrypoint and command.
- Use `--digest sha256:…` to require an expected manifest or raw disk hash at import. The digest on a snapshot is a source label supplied by the creator. The broker does not authenticate it or hash the resulting filesystem. Use the immutable ID to select a specific snapshot.
- Humans can delete an image by name, ID or digest with `pasiv rm IMAGE`. Use an ID if multiple images match the digest. Existing VMs and other images keep their disks.

## Exporting images

`pasiv export IMAGE PATH` requires a new destination. A disk-only image produces a sparse raw file, including for OCI imports. The original OCI archive is discarded.

An image with saved memory produces a private directory containing the sparse `disk`, VM settings in `settings.json` and the backend's memory and device files in `state/`. To export just the disk, first make a disk-only copy with `pasiv cp disk-only --from IMAGE --fresh`. The raw importer accepts the disk file. It cannot restore an exported memory directory.

## Shutting down a VM

```sh
pasiv stop worker
pasiv stop desktop --timeout 120
```

`stop` requests an orderly shutdown and waits up to 60 seconds by default. It returns an error on timeout. The guest may still finish shutting down. Check `pasiv inspect NAME` for its current state.

- Managed Linux guests with Pasiv as PID 1 send SIGTERM to applications, allow up to five seconds for them to exit, terminate remaining processes, sync filesystems and power off.
- With `--systemd`, Pasiv asks systemd to start `poweroff.target`. The guest controls service shutdown and timeouts.
- With `--uefi`, Pasiv presses the virtual power button. A guest that ignores it or requires confirmation may stay running.

**`pasiv kill NAME` cuts power immediately**, even while another client waits for `stop`. It skips guest shutdown and sync, so unsaved data can be lost. Both commands keep the VM and its disk for `pasiv run NAME`.

Even if the VM is already stopped, `kill` clears failed transient services on the host. A new `run` also clears leftover services, network namespaces, interfaces and firewall tables before booting. Neither operation repairs disk damage. To bypass a saved systemd boot configuration, use `pasiv run NAME --linux -t`.

If `pasiv ls` or `pasiv inspect NAME` shows `cleanup-required`, Pasiv could not finish removing host resources. It reserves the disk and network slot so another VM cannot reuse them. Run `pasiv kill NAME` to retry cleanup and see any remaining host error. Once cleanup succeeds, restart the VM with `pasiv run NAME`.

## Copying instances

```sh
pasiv run builder -d --from base
pasiv exec builder sh -c 'echo ready >/marker'
pasiv cp checkpoint --from builder
pasiv inspect image/checkpoint
pasiv run resumed --from checkpoint
pasiv run sibling --from vm/builder
pasiv run fresh --from checkpoint --fresh -- cat /marker
pasiv cp prepared --from builder --fresh
pasiv stop builder
pasiv rm vm/builder
pasiv rm image/checkpoint
```

`cp NAME --from SOURCE` saves an immutable image from a VM or another image. A running source resumes automatically. A stopped source stays stopped. Detach secondary disks first. Use `--replace` to move the name while keeping the previous image by ID.

| Source | `run NAME --from SOURCE` | With `--fresh` |
| --- | --- | --- |
| Running managed VM or image with memory | Resume a copy, detached | Boot a disk copy |
| Stopped VM, UEFI VM or disk-only image | Boot a disk copy | Boot a disk copy |

By default, copying a running managed VM saves memory as well as the disk. Use `cp --fresh` to save just the disk and boot settings. Resuming memory requires compatible CPUs and VMM versions. Use `run --fresh` to change the machine or command when the source has memory.

A disk boot inherits the source settings. Supply options such as `--cpus 2`, `--memory 1GiB` or a command after `--` to override them on the new VM. Imports start with the normal managed boot defaults. OCI imports save the entrypoint followed by the command as one argument list. A raw import has no broker-supplied command. The `tty` setting controls allocation of a pseudo-terminal for the main workload.

## Running VMs

`pasiv run NAME` boots a stopped VM with its existing disk, command and machine settings. It attaches by default. Use `-d` to start detached. Systemd and UEFI boots always run detached. A running VM returns an error. Use `pasiv attach NAME` to join its main workload or `pasiv exec NAME -t sh` for a separate shell.

If the name is new, `run` creates the VM unless you pass `--no-create`. New VMs default to Firecracker, one CPU, 512 MiB RAM (2048 MiB with `--initrd`) and the image command. Arguments after `--` replace that command. Use `-t` to allocate a terminal. On restart, omit `--from`, `--blank` and `--fresh`. The VM keeps its disk.

To change a stopped VM, pass the new settings to `run`. For example, `pasiv run dev -t --cpus 2 --memory 1GiB --balloon -- /bin/sh` changes the terminal, CPU count, boot RAM, balloon device and command. A successful boot saves the changes for later runs. Use `--tty=false` or `--balloon=false` to disable those devices.

You can also change `--backend`, `--max-memory`, networking and boot mode. Setting `--memory` resets the RAM target and balloon inflation and recalculates the maximum. Pass `--max-memory` in the same command to specify a ceiling.

Switching modes with `--systemd`, `--initrd`, `--uefi` or `--windows` clears the previous workload and applies the new mode’s defaults. Use `--linux` to return to direct Linux boot with the disk’s default command, or supply a replacement after `--`. After a systemd boot, `pasiv run NAME -t` also returns to direct boot with a terminal. An explicit `--systemd` always starts detached, even with `-t`. To open a shell while systemd is running, use `pasiv exec NAME -t sh`.

```sh
pasiv run dev -dt --from base -- /bin/sh
pasiv attach dev
# Press Ctrl-P then Ctrl-Q to detach.
pasiv stop dev
pasiv run dev --no-create
```

Press **Ctrl-P then Ctrl-Q** during a terminal run or attachment to leave the workload running. Only one client can attach at a time. Pasiv drains output while detached and shows only new output on attach. Press Enter for a fresh shell prompt if the terminal is blank. If a reader falls behind and fills its output queue, Pasiv disconnects it. Copying a running VM can disconnect the terminal. Use `attach` on the source or clone to reconnect.

Exiting the main shell during a foreground run stops the VM. Pasiv marks stopped interactive shells with `"trash": true` in `ls --json` and `inspect`. This flag leaves the disk intact and clears on the next boot. Explicit stops, detaches and exits from separate `exec` shells do not set it. Detached VMs remain running after their main workload ends. Use `pasiv rm NAME` to remove a stopped VM.

- OCI imports get a sparse 1 TiB ext4 or XFS disk. Clones and restores inherit the source capacity. In `inspect`, `disk_capacity_bytes` is logical capacity and `disk_bytes` is the allocated block count in bytes, including shared blocks. Provision enough real space for concurrent writes.
- `pasiv disk trim VM` reclaims unused blocks on the primary disk with Linux FITRIM. On a running managed VM it trims the mounted root filesystem. Stop a UEFI or initrd VM before trimming.
- On a stopped VM, Pasiv boots the tools initrd with an empty Relai policy with one CPU and 512 MiB of RAM. It mounts, trims and unmounts the primary disk inside the guest, then shuts down. The normal workload and firmware never start. Boot settings and power state stay unchanged. Detach a disk from its receiver before trimming the donor.
- Offline trim tries ext4, XFS and Btrfs on the whole disk or on each partition. It skips unmountable partitions such as swap and EFI system partitions and reports an error if none can be mounted. Mounting can replay filesystem journals. Pasiv does not unlock encrypted volumes or activate LVM.
- Stop both VMs, then `disk attach RECEIVER DONOR`. Start the receiver to access /dev/vdb in the guest. Stop it and `disk detach RECEIVER` before starting or deleting the donor. Snapshotting with a secondary disk is disabled.

## Memory

`run --memory` and `--max-memory` accept whole numbers with a KiB, MiB, GiB or TiB suffix. Bare numbers are MiB. The result must be a whole number of MiB. For example, `pasiv run dev --memory 2GiB --max-memory 4GiB` starts with 2048 MiB and allows growth to 4096 MiB.

- Maximum RAM defaults to the broker host's `MemTotal`, capped at 1 TiB and never below boot RAM. The growth range rounds down to 128 MiB increments on both backends. The VM starts at its boot target. Use `--max-memory` to set a different ceiling or set it equal to boot RAM to disable hotplug.
- Both backends support virtio-mem. For example, use `pasiv run NAME -d --memory 512 --max-memory 1024` then `pasiv resize NAME 768`. Both backends require the difference between maximum and boot RAM to be a multiple of 128 MiB. Resize in 2 MiB increments from boot RAM. Targets are total MiB. Check `pasiv metrics NAME` for `actual_bytes` as the guest plugs or releases memory asynchronously. Use `--balloon` at boot and `resize NAME 64 --balloon` for a 64 MiB inflation target. Metrics without a VM require human access. Guest measurements are untrusted.

## Broker restarts

Pasiv stores the catalog in `catalog.sqlite` under the broker data directory. Keep the database and instance directories together. The broker refuses to open a legacy JSON catalog. Use a fresh data directory for this version.

- Detached VMs (including `run -d`, resumed copies and `--systemd`) keep running across broker stops and restarts. On startup the broker verifies each surviving VMM and reapplies network policy. Foreground VMs with a TTY also survive. The CLI retries terminal connections for up to 30 seconds after a disconnect, including `run -t`, `attach` to a TTY and `exec -t`. It only reconnects to the same VM boot. Output during the gap can be lost. Unclaimed exec terminals receive SIGHUP after 60 seconds. Non-terminal exec sessions disconnect. Foreground VMs without a TTY and VMs that fail recovery are stopped. Use `pasiv run --no-create` to boot saved disks after a host reboot.

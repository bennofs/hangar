#!/usr/bin/env bash
# Run with "bash tests/cli.sh" on a dedicated test deployment.
# With no Weirwall URL or token, pasiv tries /run/pasiv.sock first. Local commands
# use the exact namespace (default: default), including cp --to-namespace.
# To require local access, run pasiv --socket /run/pasiv.sock ls or export
# PASIV_SOCKET=/run/pasiv.sock for this tutorial. This overrides Weirwall settings.
# Otherwise, if the socket is unavailable, pasiv uses http://127.0.0.1:8080.
#
# For Weirwall, unset PASIV_SOCKET. Save your origin in
# $XDG_CONFIG_HOME/pasiv/config.json (default ~/.config/pasiv/config.json):
#   {"weirwall_url": "https://weirwall.example"}
# WEIRWALL_URL overrides the file. The --weirwall-url flag overrides both.
# Login and logout always use Weirwall. Run pasiv login once and approve
# the link in your browser. Each command
# requests access to the weir named pasiv using your saved login. If access
# is granted later, retry the command without signing in again.
# To skip login, set WEIRWALL_TOKEN to the token field returned by POST /session/token
# for the pasiv weir. Your proxy must allow the weirwall/1 upgrade on /stream.
# Set PASIV_SNAPSHOTS=1 to include the checkpoint examples.
set -euo pipefail

# The helpers allocate unique names ($vm, $image, $copy) and clean up on exit.
source "$(dirname "${BASH_SOURCE[0]}")/support/cli.sh"

# Browse the command groups. The VM commands include cp, rm and exec.
pasiv help

example '1. Boot a blank VM and run a command'

# The tools initrd gives us a shell before the disk has an operating system.
# -d leaves the VM running and prints its VM ID.
# Give this Firecracker VM 512 MiB. Zero (the default) uses host capacity.
id=$(pasiv run "$vm" --blank --initrd --memory-mib 512 -d)
# run and exec allocate a terminal by default. Disable it for pipes,
# binary data, exact line endings or separate standard error.
# Long-running execs keep their Weirwall stream alive, including when
# WEIRWALL_TOKEN supplies a scoped token.
test "$(pasiv exec "$vm" printf hello)" = hello
test "$(printf hello | pasiv exec --tty=false "$vm" cat)" = hello

example '2. Find the VM by name or ID'

pasiv list --json | jq -e --arg id "$id" --arg name "$vm" \
  'any(.[]; .id == $id and .name == $name)' >/dev/null
# Discover all accessible namespaces and show each VM's full namespace.
pasiv ls --all --json | jq -e --arg id "$id" \
  'any(.[]; .id == $id and (.namespace | length > 0))' >/dev/null
# Blank VMs have two interfaces. Interface 0 can be a peer link or the uplink.
pasiv inspect "$vm" | jq -e --arg id "$id" '.spec.interfaces == 2 and .vm == $id' >/dev/null
pasiv metrics "$id" | jq -e '.capacity_bytes > 0' >/dev/null

# CPU weight controls relative CPU time under contention. The default is 100.
pasiv inspect "$vm" | jq -e '.status.cpu_weight == 100' >/dev/null
pasiv cpu "$id" 10000
pasiv inspect "$vm" | jq -e '.status.cpu_weight == 10000' >/dev/null
expect_failure pasiv cpu "$vm" 10001
expect_failure pasiv cpu "$vm" -1

# Zero suspends the workload. Restoring a positive weight leaves a manual
# pause in effect until you explicitly resume the VM.
pasiv pause "$vm"
pasiv cpu "$vm" 0
pasiv inspect "$vm" | jq -e '.status.cpu_weight == 0' >/dev/null
pasiv cpu "$vm" 100
pasiv inspect "$vm" | jq -e '.state == "paused" and .status.cpu_weight == 100' >/dev/null
pasiv resume "$vm"
test "$(pasiv exec "$vm" printf ready)" = ready

# Guests cannot request checkpoints by default. Grant this permission only
# to trusted VMs. Guest requests always capture full state.
pasiv inspect "$vm" | jq -e '.spec.guest_checkpoint == false' >/dev/null
boot=$(pasiv exec --tty=false "$vm" cat /proc/sys/kernel/random/boot_id)
# Outbound permits Internet access and connections to shared VMs. Only
# established replies can come back. Shared also accepts connections from
# any uplinked VM across namespaces. You can also use run --uplink outbound.
pasiv network "$vm" outbound
pasiv inspect "$vm" | jq -e '.spec.uplink == "outbound"' >/dev/null
pasiv network "$vm" shared
pasiv inspect "$vm" | jq -e '.spec.uplink == "shared"' >/dev/null
pasiv network "$vm" none
pasiv inspect "$vm" | jq -e '.spec.uplink == "none"' >/dev/null

# Firecracker can resize live. Cloud Hypervisor requires a stopped VM
# without a full checkpoint and uses the new size at the next cold boot.
# The spec records the target. Status shows the actual plugged memory,
# which can differ when the guest cannot release all requested pages.
pasiv inspect "$vm" | jq -e '.spec.memory_mib == 512 and .status.memory_mib >= 512' >/dev/null
pasiv update "$vm" --memory-mib 0 --guest-checkpoint
# The CLI waits for Pasiv to submit the memory target. If a subsystem
# fails, inspect .status.errors and the requested settings in .spec.
pasiv inspect "$vm" | jq -e '.spec.memory_mib == 0 and
  .status.applied_generation == .generation and .status.errors == {}' >/dev/null
pasiv inspect "$vm" | jq -e '.spec.guest_checkpoint == true' >/dev/null
pasiv update "$vm" --guest-checkpoint=false
pasiv inspect "$vm" | jq -e '.spec.guest_checkpoint == false' >/dev/null
test "$(pasiv exec --tty=false "$vm" cat /proc/sys/kernel/random/boot_id)" = "$boot"

# Save a binary from the guest for the offline image example below.
guest_arch=$(pasiv exec --tty=false "$vm" uname -m)
pasiv exec --tty=false "$vm" cat /bin/busybox >"$tmp/busybox"

example '3. Copy a running VM and freeze the copy as an image'

pasiv cp "$vm" "$image"
pasiv freeze "$image"
pasiv inspect "$image" | jq -e '.frozen and (.checkpoint == "none")' >/dev/null

# The copy has its own lifecycle. Stop and remove the original.
pasiv stop "$vm"
pasiv inspect "$vm" | jq -e \
  '.state == "stopped" and .mode == "container" and .boot == null' >/dev/null
pasiv remove "$vm"

# A foreground run prints the command output and stops when the command exits.
test "$(pasiv run "$copy" -f "$image" --initrd --tty=false sh -c 'echo short')" = short
pasiv delete "$copy"
pasiv rm "$image"

example '4. Import an OCI image and run its default command twice'

# OCI import installs /.pasiv-init for the tools VM's CPU architecture.
# Copies inherit it. With --client-pull the CLI also fetches the Linux
# image for that CPU, even when the CLI runs on a different architecture.
# Build a tiny local archive whose default command prints "from-oci".
make_oci_archive "$guest_arch"
pasiv import "$image" "$tmp/archive.tar"
# The first OCI import caches the CLI init in a frozen VM in this namespace.
# Later imports copy that VM until the embedded init changes.
cache=$(pasiv inspect _internal_cli | jq -er 'select(.frozen) | .id')
# A Docker v2 manifest keeps its original digest through conversion to OCI.
manifest=$(jq -er '.manifests[0].digest' "$tmp/oci/index.json")
pasiv import "$copy" "$tmp/docker.tar" --digest "$manifest"
test "$(pasiv inspect "$copy" | jq -er .digest)" = "$manifest"
test "$(pasiv inspect _internal_cli | jq -er .id)" = "$cache"
test "$(pasiv run "$vm" --tty=false -f "$copy")" = from-oci
pasiv rm "$vm"
pasiv rm "$copy"
test "$(pasiv run "$vm" --tty=false -f "$image")" = from-oci
pasiv inspect "$vm" | jq -e '.spec.mode == "linux" and .spec.init_args == ["container"]' >/dev/null
original=$(pasiv inspect "$vm" | jq -er .id)

# Repeating --from with the same source reuses the stopped VM.
test "$(pasiv run "$vm" --tty=false -f "$image")" = from-oci
test "$(pasiv inspect "$vm" | jq -er .id)" = "$original"
# Boot without the default command. The image's /.pasiv-init accepts the same
# exec and attach commands as the tools initrd. A secondary command leaves
# the VM running.
pasiv run "$vm" --no-command
test "$(printf hello | pasiv exec --tty=false "$vm" /bin/busybox cat)" = hello
test "$(pasiv run "$vm" --tty=false /bin/busybox echo ready)" = ready
pasiv stop "$vm"
pasiv rm "$vm"
pasiv rm "$image"

# Optionally set SYSTEMD_IMAGE to the Pasiv systemd.raw test fixture.
# Raw imports keep their original bytes. Install init in a writable copy.
if [[ -n ${SYSTEMD_IMAGE:-} ]]; then
  example 'Start systemd and request shutdown as soon as the VM is ready'
  pasiv import "$image" "$SYSTEMD_IMAGE" --raw
  pasiv run "$vm" -f "$image" --initrd --memory-mib 512 -d
  pasiv install-init "$vm"
  pasiv stop "$vm"
  pasiv run "$vm" --systemd -d
  timeout 30 pasiv stop "$vm"
  # The fixture's poweroff unit writes this file during clean shutdown.
  pasiv run "$vm" --no-command
  pasiv exec --tty=false "$vm" /bin/busybox test -e /poweroff-requested
  pasiv stop "$vm"
  pasiv rm "$vm"
  pasiv rm "$image"
fi

example '5. Detach from a terminal and return to the same command'

# The shell waits for input. Ctrl-P Ctrl-Q detaches without sending EOF.
pasiv run "$vm" --initrd --blank -d -- sh -c 'printf first; read line; printf second; exit 23'
printf '\020\021' | pasiv attach "$vm" >/dev/null

# Reattaching delivers the remaining output and the shell's exit status.
printf 'go\n' | expect_exit 23 timeout 60 pasiv attach "$vm" >"$tmp/reattach"
grep -q second "$tmp/reattach"
if grep -q first "$tmp/reattach"; then exit 1; fi
pasiv rm "$vm"

example '6. Restart a VM and connect two independent VMs'

pasiv run "$vm" --initrd --blank -d
prepare_guest_disk "$vm"
# For a manually prepared root, an older image or a raw Linux filesystem,
# start a writable copy with --initrd -d and leave /dev/vda unmounted.
# Install (or update) the CLI init before restarting into the installed root.
# Raw imports preserve the source bytes, including firmware disks.
pasiv install-init "$vm"
boot=$(pasiv exec --tty=false "$vm" cat /proc/sys/kernel/random/boot_id)
pasiv restart "$vm"
pasiv exec "$vm" test -x /.pasiv-init
rebooted=$(pasiv exec --tty=false "$vm" cat /proc/sys/kernel/random/boot_id)
test -n "$rebooted"
test "$rebooted" != "$boot"

# Grant guest capture permission independently of host checkpoint choices.
# Exports normally include VM files. Restrict this VM and its copies to settings.json.
peer=$(pasiv run "$copy" --initrd --blank -d --guest-checkpoint --exportable false)
pasiv inspect "$copy" | jq -e '.spec.guest_checkpoint and (.spec.exportable == false)' >/dev/null

# Each end declares its local interface, the peer's global VM ID and the
# peer's interface. Only the exact reverse declaration connects the pair.
# For another namespace, run the second command with --namespace there.
# A direct link uses the whole interface. Pasiv carries Ethernet frames
# unchanged, including any VLAN tags added by the guests.
id=$(pasiv inspect "$vm" | jq -er .vm)
pasiv link "$vm" 0 "$peer" 1
pasiv link "$copy" 1 "$id" 0
pasiv inspect "$vm" | jq -e --arg peer "$peer" '.spec.links["0"] == {vm:$peer, interface:1}' >/dev/null
pasiv unlink "$vm" 0
pasiv inspect "$copy" | jq -e --arg id "$id" '.spec.links["1"] == {vm:$id, interface:0}' >/dev/null
pasiv unlink "$copy" 1

# Use interface.VLAN to carry several peers on one interface. Configure the
# matching VLAN subinterfaces in each guest. VLAN IDs (1–4094) are local.
pasiv link "$vm" 1.12 "$peer" 1.47
pasiv link "$copy" 1.47 "$id" 1.12
pasiv inspect "$vm" | jq -e --arg peer "$peer" '.spec.links["1.12"] == {vm:$peer, interface:1, vlan:47}' >/dev/null
# A VLAN endpoint can also connect to a direct endpoint. Each interface
# allows one direct link or multiple VLAN links. Mixing both on the same
# interface is rejected. Disable the uplink before using interface 0.
pasiv link "$vm" 1.13 "$peer" 0
pasiv link "$copy" 0 "$id" 1.13
expect_failure pasiv link "$vm" 1 "$peer" 0
pasiv unlink "$vm" 1.12
pasiv inspect "$vm" | jq -e '.spec.links | keys == ["1.13"]' >/dev/null
pasiv unlink "$copy" 1.47
pasiv unlink "$vm" 1.13
pasiv unlink "$copy" 0
# Kill returns as soon as the power-off request succeeds. Before changing
# settings, exporting, restoring or removing a VM, wait for cleanup to finish.
pasiv kill "$vm"
wait_for_stop "$vm"
# Choose the number of interfaces at creation with run --interfaces, or
# change it while the VM is stopped without a checkpoint.
pasiv update "$vm" --interfaces 3
pasiv inspect "$vm" | jq -e '.spec.interfaces == 3' >/dev/null
pasiv rm "$vm"

pasiv kill "$copy"
wait_for_stop "$copy"
pasiv export "$copy" "$tmp/settings"
test "$(ls -A "$tmp/settings")" = settings.json
jq -e '.spec.exportable == false' "$tmp/settings/settings.json" >/dev/null
pasiv rm "$copy"

example '7. Copy a checkpoint and resume a waiting shell'
if [[ ${PASIV_SNAPSHOTS:-} == 1 ]]; then
  pasiv run "$vm" --initrd --blank -d -- sh -c 'read line; printf second; exit 23'
  # Checkpoint syncs each managed guest, skipping firmware boots.
  # Choose disk alone for a cold restore. The default also saves RAM.
  pasiv checkpoint "$vm" --kind disk
  pasiv inspect "$vm" | jq -e '.checkpoint == "disk"' >/dev/null
  expect_failure pasiv checkpoint "$vm" --kind disk --compact
  pasiv checkpoint "$vm"
  # Optionally shrink full Firecracker guests for the duration of capture.
  # The CLI restores memory after capture, before waiting for publication.
  # After an interruption check each VM and use pasiv resume or
  # pasiv update VM --memory-mib ORIGINAL (0 for host capacity) as needed.
  pasiv checkpoint "$vm" --compact
  pasiv inspect "$vm" | jq -e '.spec.memory_mib == 0' >/dev/null
  pasiv inspect "$vm" | jq -e '.running and .checkpoint == "full"' >/dev/null

  # Name each VM to capture them together. Pasiv resumes the VMs it paused.
  pasiv run "$image" --blank --initrd -d
  pasiv checkpoint "$vm" "$image" --compact
  pasiv inspect "$image" | jq -e '.state == "running" and .checkpoint == "full"' >/dev/null
  pasiv pause "$image"
  pasiv checkpoint "$vm" "$image"
  pasiv inspect "$image" | jq -e '.state == "paused"' >/dev/null
  pasiv resume "$image"
  pasiv kill "$image"
  wait_for_stop "$image"
  pasiv rm "$image"

  # The copy keeps its checkpoint even after the original discards it.
  restored=$(pasiv cp "$vm" "$copy")
  pasiv inspect "$copy" | jq -e --arg id "$restored" \
    '.id == $id and .state == "stopped" and .checkpoint == "full"' >/dev/null
  pasiv discard "$vm"
  pasiv kill "$vm"
  wait_for_stop "$vm"
  pasiv rm "$vm"

  pasiv restore "$copy"
  expect_failure pasiv restore "$copy"
  printf 'go\n' | expect_exit 23 timeout 60 pasiv attach "$copy" >"$tmp/restored"
  grep -q second "$tmp/restored"

  # A cold boot preserves the checkpoint. Discarding it ends the ability to restore.
  pasiv run "$copy" --no-create --initrd -d
  pasiv inspect "$copy" | jq -e '.running and .checkpoint == "full"' >/dev/null
  pasiv kill "$copy"
  wait_for_stop "$copy"
  pasiv restore "$copy"
  pasiv inspect "$copy" | jq -e '.running and .checkpoint == "full"' >/dev/null
  pasiv kill "$copy"
  wait_for_stop "$copy"
  # Dropping RAM twice still leaves a disk checkpoint. The default drops both.
  pasiv discard "$copy" --kind ram
  pasiv discard "$copy" --kind ram
  pasiv inspect "$copy" | jq -e '.checkpoint == "disk"' >/dev/null
  pasiv discard "$copy"
  expect_failure pasiv restore "$copy"
  pasiv rm "$copy"
else
  echo 'Skipped. Set PASIV_SNAPSHOTS=1 on a host with snapshot support.'
fi

example '8. Read exit codes from a failed exec and a stopped main workload'

id=$(pasiv run "$vm" --initrd --blank -d)
expect_exit 42 pasiv exec --tty=false "$id" sh -c 'echo err >&2; exit 42' 2>"$tmp/err"
grep -qx err "$tmp/err"

# A secondary command can fail while the VM keeps running.
pasiv cp "$vm" "$image"
pasiv freeze "$image"
pasiv stop "$vm"
pasiv rm "$vm"

# A failed main command stops the VM, even in the background.
pasiv run "$copy" -d -f "$image" --initrd --tty=false -- sh -c 'printf out; printf err >&2; exit 17'
wait_for_exit "$copy" 17
expect_failure pasiv attach "$copy" </dev/null
pasiv rm "$copy"
pasiv rm "$image"

example '9. Protect existing images and exports'

dd if=/dev/urandom of="$tmp/raw" bs=512 count=32 status=none
digest=$(sha256sum "$tmp/raw" | cut -d' ' -f1)
pasiv import "$image" "$tmp/raw" --raw --digest "sha256:$digest"
original=$(pasiv inspect "$image" | jq -er .id)

# Import requires an unused name, even when the existing VM is frozen.
expect_failure pasiv import "$image" "$tmp/raw" --raw
grep -Fq 'already exists' "$tmp/failure"
test "$(pasiv inspect "$image" | jq -er .id)" = "$original"

pasiv export "$image" "$tmp/export"
cmp "$tmp/raw" "$tmp/export"
expect_failure pasiv export "$image" "$tmp/export"
pasiv rm "$image"

example '10. Register two names concurrently and check both IDs'

pasiv run "$vm" --initrd --blank -d >"$tmp/first" &
first=$!
pasiv run "$copy" --initrd --blank -d >"$tmp/second" &
second=$!
wait "$first"
wait "$second"

test "$(pasiv inspect "$vm" | jq -er .id)" = "$(cat "$tmp/first")"
test "$(pasiv inspect "$copy" | jq -er .id)" = "$(cat "$tmp/second")"
test "$(cat "$tmp/first")" != "$(cat "$tmp/second")"

example '11. Clone local byte ranges and share volumes with another VM'

# Use the two blank VMs from step 10. The default disk is the local root
# volume. Omit the byte count for a sparse, host-capacity volume.
owner=$(cat "$tmp/second")
consumer=$(cat "$tmp/first")
expect_failure pasiv remove-volume "$vm" root
pasiv volume "$copy" work 67108864
# Pasiv assigns an immutable ID. Resize and share by name.
work_id=$(pasiv inspect "$copy" | jq -er .spec.volumes.work.id)
pasiv volume "$vm" scratch
pasiv share "$copy" work "$consumer" ro
pasiv volume "$copy" work 134217728
test "$(pasiv inspect "$copy" | jq -er .spec.volumes.work.id)" = "$work_id"
pasiv inspect "$copy" | jq -e --arg peer "$consumer" \
  '.spec.volumes.work | .size_bytes == 134217728 and .share[$peer] == "ro"' >/dev/null
pasiv stop "$vm"
pasiv stop "$copy"

# Both volumes must belong to the invoking VM. Length and offsets are in
# bytes. Sharing work grants access for attachments only.
pasiv clone-range "$vm" root scratch 4096 --destination-offset 4096
pasiv clone-range "$vm" scratch root 4096 --source-offset 4096
pasiv share "$copy" work "$consumer" rw
expect_failure pasiv clone-range "$vm" work scratch 4096
expect_failure pasiv clone-range "$vm" scratch work 4096

# Reserve slots with run --pmems or update. Assign or clear individual slots
# with pmem and unpmem. A local volume needs no --owner.
pasiv update "$vm" --pmems 2
pasiv pmem "$vm" 0 scratch
pasiv pmem "$vm" 1 work --owner "$owner"
pasiv inspect "$vm" | jq -e --arg owner "$owner" \
  '.spec.pmem_links["0"].volume == "scratch" and .spec.pmem_links["1"].vm == $owner' >/dev/null
# Clear a slot before replacing its volume. A stopped VM still requests
# its configured volumes, so its grants cannot change yet.
expect_failure pasiv pmem "$vm" 1 root
expect_failure pasiv share "$copy" work "$consumer" ro
pasiv unpmem "$vm" 1
pasiv unpmem "$vm" 0
pasiv update "$vm" --pmems 0
pasiv share "$copy" work "$consumer" none

example '12. Use a shared disk and protect active attachments'

pasiv share "$copy" work "$consumer" rw
pasiv disk "$vm" work --owner "$owner"
# Exports include only owned volumes. The local root is always stored at
# disk, even when the VM boots from an imported volume.
pasiv export "$vm" "$tmp/volumes"
test -f "$tmp/volumes/disk"
test -f "$tmp/volumes/volumes/scratch"
test ! -e "$tmp/volumes/volumes/work"
pasiv run "$vm" --initrd -d
pasiv inspect "$vm" | jq -e --arg owner "$owner" \
  '.status.disk | .reference.vm == $owner and .size_bytes == 134217728 and .access == "rw"' >/dev/null
pasiv volume "$copy" work 268435456
# Shrinking a block-only volume truncates it. This blank disk is unmounted.
# With real data, shrink the guest filesystem and partitions first.
pasiv volume "$copy" work 134217728
pasiv volume "$vm" small 67108864
pasiv disk "$vm" small
pasiv disk "$vm" work --owner "$owner"
pasiv remove-volume "$vm" small
expect_failure pasiv remove-volume "$copy" work
expect_failure pasiv rm "$copy"
pasiv pause "$vm"
expect_failure pasiv remove-volume "$copy" work
expect_failure pasiv rm "$copy"
pasiv resume "$vm"
pasiv stop "$vm"

# Any active PMEM mapping prevents truncation, even for an imported volume.
pasiv disk "$vm" root
pasiv update "$vm" --pmems 1
pasiv pmem "$vm" 0 work --owner "$owner"
pasiv run "$vm" --initrd -d
pasiv inspect "$vm" | jq -e '.status.pmem_links["0"].reference.volume == "work"' >/dev/null
expect_failure pasiv share "$copy" work "$consumer" none
expect_failure pasiv volume "$copy" work 67108864
pasiv pause "$vm"
expect_failure pasiv volume "$copy" work 67108864
pasiv resume "$vm"
pasiv stop "$vm"

# Clear the desired assignment before revoking the grant. Removing the
# volume permanently deletes its data.
expect_failure pasiv share "$copy" work "$consumer" none
pasiv unpmem "$vm" 0
pasiv share "$copy" work "$consumer" none
pasiv remove-volume "$copy" work
pasiv remove-volume "$vm" scratch

# Set PASIV_TEST_NIX=1 to run these examples. The packaged CLI uploads pinned
# pasiv-nix sources once per namespace. Nix in the tools VM builds the bootstrap
# image with outbound access. For a development CLI set PASIV_NIX_BOOTSTRAP_SRC
# to a trusted source tar with flake.nix, flake.lock and nix-boot.sh at its root.
# Each disk carries its own /bin/pasiv-nix-boot alongside the image.
# The CLI freezes _nix_builder for builds. With a managed store it also
# prepares _nix_client once. This frozen disk has no network or store link.
# Every launch boots a new copy and enrolls it with a fresh identity.
# On a terminal, Nix shows native build and download counters on stderr
# for --packages, --flake and --system. Set PASIV_NIX_TIMINGS=1 for timings.
# With Weirwall it also copies the template to create the managed _nix_store.
# Use a fresh namespace for deployments with a legacy shared _nix_store.
# The CLI does not migrate those stores or their enrolled clients.
# When creating the store, pasiv uses the Weirwall origin advertised by the
# started VM (http://<gateway>:1055 with forwarding enabled), falling back
# to the login origin. If that origin is unreachable from the VM, override it
# with --guest-weirwall-url or PASIV_NIX_GUEST_WEIRWALL_URL.
# For an existing coordinator, use
# --coordinator HOST:9601 or PASIV_NIX_COORDINATOR (also works over a socket).
if [[ ${PASIV_TEST_NIX:-} == 1 ]]; then
  example '13. Start a Nix environment and reuse the installed disk'
  pasiv rm "$vm"
  if [[ -z ${PASIV_NIX_COORDINATOR:-} ]]; then
    # This capacity sets garbage collection thresholds for the shared store.
    # It leaves the volume size unchanged and does not cap allocations.
    # Supply bytes or binary units (KiB, MiB, GiB, TiB), up to 1 TiB.
    # Slow setup steps report their current stage and elapsed time to stderr.
    # Capture stdout to get just the capacity or the detached VM ID.
    # Set the capacity before creating any clients. This creates the managed
    # store if needed. --show-store-size requires an existing store.
    test "$(pasiv nix --store-size 64GiB)" = "$((64 << 30))"
    test "$(pasiv nix --show-store-size)" = "$((64 << 30))"

    builder=$(pasiv inspect _nix_builder | jq -er 'select(.frozen and .status.state == "stopped") | .vm')
    # A fresh tools boot must be able to restore the coordinator from disk.
    pasiv stop _nix_store
    test "$(pasiv nix --show-store-size)" = "$((64 << 30))"

    # Prime one single-use client. Repeating --prewarm keeps the same VM.
    # No package has been selected yet. The next launch claims that VM.
    pasiv nix --prewarm
    ready=$(pasiv inspect _nix_ready | jq -er 'select(.state == "running") | .vm')
    pasiv nix --prewarm
    test "$(pasiv inspect _nix_ready | jq -er .vm)" = "$ready"
    pasiv nix "$vm" -d --store-size 128GiB --packages hello git
    test "$(pasiv inspect "$vm" | jq -er .vm)" = "$ready"
    # Automatic refill uses a new identity. Wait for it before inspecting.
    pasiv nix --prewarm
    test "$(pasiv inspect _nix_ready | jq -er .vm)" != "$ready"
    test "$(pasiv inspect _nix_builder | jq -er .vm)" = "$builder"
    seed=$(pasiv inspect _nix_client | jq -er '
      select(.frozen and .status.state == "stopped" and .checkpoint == "none"
             and .spec.links == {} and .spec.pmem_links == {}) | .vm')
    test "$(pasiv nix --show-store-size)" = "$((128 << 30))"

    # Change the capacity while the client runs. Both standalone commands
    # print the effective size in bytes.
    test "$(pasiv nix --store-size 256GiB)" = "$((256 << 30))"
    test "$(pasiv nix --show-store-size)" = "$((256 << 30))"
  else
    pasiv nix "$vm" -d --packages hello git
  fi
  # Each managed client gets a direct link on eth1 to a separate store VLAN.
  # Both use eth0 for outbound access. The next provisioning reclaims VLANs
  # from deleted clients. Up to 253 managed clients can share one store.
  if [[ -z ${PASIV_NIX_COORDINATOR:-} ]]; then
    client=$(pasiv inspect "$vm")
    pasiv inspect _nix_store | jq -e --argjson client "$client" '
      $client.spec.links["1"] as $link |
      .spec.uplink == "outbound" and $client.spec.uplink == "outbound" and
      .spec.interfaces >= 2 and $client.spec.interfaces >= 2 and
      $link.vm == .vm and $link.interface == 1 and
      $link.vlan >= 1 and $link.vlan <= 253 and
      .spec.links["1.\($link.vlan)"] == {vm:$client.vm, interface:1}
    ' >/dev/null
  fi
  pasiv exec "$vm" hello
  pasiv exec "$vm" git --version
  pasiv stop "$vm"
  pasiv run "$vm" -d
  pasiv exec "$vm" hello
  pasiv stop "$vm"
  pasiv rm "$vm"

  # Separate the guest command from package names with --. Even with
  # a warm store, this new client evaluates nixpkgs#hello itself. A PMEM
  # cache mount and a private store database snapshot can speed up setup.
  # The coordinator publishes inputs and store registrations only.
  pasiv nix "$vm" --tty=false --packages hello -- hello
  if [[ -z ${PASIV_NIX_COORDINATOR:-} ]]; then
    test "$(pasiv inspect _nix_client | jq -er .vm)" = "$seed"
  fi
  pasiv rm "$vm"

  # Point PASIV_TEST_FLAKE at a locked flake with a devShell named dev.
  # Git flakes upload tracked files from the directory, including edits.
  # Outside Git the entire directory is sent, so keep private files elsewhere.
  # The guest sources the environment and shellHook on every exec and run.
  if [[ -n ${PASIV_TEST_FLAKE:-} ]]; then
    pasiv nix "$vm" --flake "$PASIV_TEST_FLAKE#dev" -d
    pasiv exec "$vm" bash -c 'echo "$PATH"'
    pasiv stop "$vm"
    pasiv rm "$vm"
    # With host Nix, upload the input derivations and sources directly.
    pasiv nix "$vm" --local-eval --flake "$PASIV_TEST_FLAKE#dev" -- bash -c 'echo "$PATH"'
    pasiv rm "$vm"
  fi

  # Set PASIV_TEST_NIXOS to a locked reference such as .#host. Repeat nix
  # after editing the flake to update the same VM. run boots its last system.
  if [[ -n ${PASIV_TEST_NIXOS:-} ]]; then
    # --system is an alias for --nixos. Both report the configuration name.
    id=$(pasiv nix "$vm" --system "$PASIV_TEST_NIXOS")
    test "$(pasiv nix "$vm" --nixos "$PASIV_TEST_NIXOS")" = "$id"
    pasiv stop "$vm"
    pasiv run "$vm" -d
    pasiv stop "$vm"
  fi
fi

echo 'All CLI examples passed.'

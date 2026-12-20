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

# Browse the command groups. The pod commands include cp, rm and exec.
pasiv help

example '1. Boot a blank VM and run a command'

# The tools initrd gives us a shell before the disk has an operating system.
# -d leaves the VM running and prints its pod ID.
# Give this Firecracker VM 512 MiB. Zero (the default) uses host capacity.
id=$(pasiv run "$vm" --blank --initrd --memory-mib 512 -d)
# run and exec allocate a terminal by default. Disable it for pipes,
# binary data, exact line endings or separate standard error.
test "$(pasiv exec "$vm" printf hello)" = hello
test "$(printf hello | pasiv exec --tty=false "$vm" cat)" = hello

example '2. Find the pod by name and select its main VM'

pasiv list --json | jq -e --arg id "$id" --arg name "$vm" \
  'any(.[]; .id == $id and .name == $name)' >/dev/null
# Discover all accessible namespaces and show each pod's full namespace.
pasiv ls --all --json | jq -e --arg id "$id" \
  'any(.[]; .id == $id and (.namespace | length > 0))' >/dev/null
# Blank VMs reserve ten interfaces, including interface 0 for the uplink.
pasiv inspect "$vm" | jq -e '.vms[0].spec.interfaces == 10' >/dev/null
main=$(pasiv inspect "$vm" | jq -er '.vms[0].vm')
test "$(pasiv inspect "$vm/main" | jq -er .vm)" = "$main"
pasiv metrics "$vm" | jq -e '.capacity_bytes > 0' >/dev/null

# Guests cannot request checkpoints by default. Grant this permission only
# to trusted VMs, since a request checkpoints the entire pod.
pasiv inspect "$vm/main" | jq -e '.spec.guest_checkpoint == false' >/dev/null
boot=$(pasiv exec --tty=false "$vm" cat /proc/sys/kernel/random/boot_id)
# Toggle the direct uplink without rebooting the VM.
pasiv network "$vm" online
pasiv inspect "$vm/main" | jq -e '.spec.uplink == true' >/dev/null
pasiv network "$vm/main" offline
pasiv inspect "$vm/main" | jq -e '.spec.uplink == false' >/dev/null

# Firecracker can resize live. Cloud Hypervisor requires a stopped VM
# without a full checkpoint and uses the new size at the next cold boot.
# The spec records the target. Status shows the actual plugged memory,
# which can differ when the guest cannot release all requested pages.
pasiv inspect "$vm/main" | jq -e '.spec.memory_mib == 512 and .status.memory_mib >= 512' >/dev/null
pasiv update "$vm" --memory-mib 0 --guest-checkpoint
pasiv inspect "$vm/main" | jq -e '.spec.memory_mib == 0' >/dev/null
pasiv inspect "$vm/main" | jq -e '.spec.guest_checkpoint == true' >/dev/null
pasiv update "$vm/main" --guest-checkpoint=false
pasiv inspect "$vm/main" | jq -e '.spec.guest_checkpoint == false' >/dev/null
test "$(pasiv exec --tty=false "$vm" cat /proc/sys/kernel/random/boot_id)" = "$boot"

# Save a binary from the guest for the offline image example below.
pasiv exec --tty=false "$vm" cat /bin/busybox >"$tmp/busybox"

example '3. Copy a running pod and freeze the copy as an image'

pasiv cp "$vm" "$image"
pasiv freeze "$image"
pasiv inspect "$image" | jq -e '.frozen and (.checkpoint == false)' >/dev/null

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

# Build a tiny local archive whose default command prints "from-oci".
make_oci_archive
pasiv import "$image" "$tmp/archive.tar"
test "$(pasiv run "$vm" --tty=false -f "$image")" = from-oci
original=$(pasiv inspect "$vm" | jq -er .id)

# Repeating --from with the same source reuses the stopped pod.
test "$(pasiv run "$vm" --tty=false -f "$image")" = from-oci
test "$(pasiv inspect "$vm" | jq -er .id)" = "$original"
# Boot without the default command. A command in a running pod leaves it running.
pasiv run "$vm" --no-command
test "$(pasiv run "$vm" --tty=false /bin/busybox echo ready)" = ready
pasiv stop "$vm"
pasiv rm "$vm"
pasiv rm "$image"

example '5. Detach from a terminal and return to the same command'

# The shell waits for input. Ctrl-P Ctrl-Q detaches without sending EOF.
pasiv run "$vm" --initrd --blank -d -- sh -c 'printf first; read line; printf second; exit 23'
printf '\020\021' | pasiv attach "$vm" >/dev/null

# Reattaching delivers the remaining output and the shell's exit status.
printf 'go\n' | expect_exit 23 timeout 60 pasiv attach "$vm" >"$tmp/reattach"
grep -q second "$tmp/reattach"
if grep -q first "$tmp/reattach"; then exit 1; fi
pasiv rm "$vm"

example '6. Restart one VM and add a sidecar without rebooting the pod'

pasiv run "$vm" --initrd --blank -d
prepare_guest_disk "$vm"
boot=$(pasiv exec --tty=false "$vm/main" cat /proc/sys/kernel/random/boot_id)
pasiv kill "$vm/main"
rebooted=$(pasiv exec --tty=false "$vm/main" cat /proc/sys/kernel/random/boot_id)
test -n "$rebooted"
test "$rebooted" != "$boot"

# Give the helper a bootable disk of its own. Only the helper should boot.
# Only VMs with full checkpoints can request a pod checkpoint.
expect_failure pasiv run "$copy" --initrd --blank -d --checkpoint disk --guest-checkpoint
# Exports normally include VM files. Restrict this VM and its copies to settings.json.
pasiv run "$copy" --initrd --blank -d --checkpoint full --guest-checkpoint --exportable false
pasiv inspect "$copy/main" | jq -e '.spec.guest_checkpoint == true' >/dev/null
prepare_guest_disk "$copy"
pasiv run "$vm" --sidecar helper --from "$copy" -d
pasiv inspect "$vm/helper" | jq -e '.spec.exportable == false' >/dev/null
test "$(pasiv exec --tty=false "$vm/helper" cat /proc/sys/kernel/random/boot_id)" != "$rebooted"
test "$(pasiv exec --tty=false "$vm" cat /proc/sys/kernel/random/boot_id)" = "$rebooted"
# Revoke the copied permission on just the running helper.
pasiv update "$vm/helper" --guest-checkpoint=false
pasiv inspect "$vm/helper" | jq -e '.spec.guest_checkpoint == false' >/dev/null
pasiv rm "$vm/helper"
pasiv kill "$vm"
pasiv rm "$vm"

pasiv kill "$copy"
pasiv export "$copy" "$tmp/settings"
test "$(ls -A "$tmp/settings")" = settings.json
jq -e '.spec.exportable == false' "$tmp/settings/settings.json" >/dev/null
pasiv rm "$copy"

example '7. Copy a checkpoint and resume a waiting shell'
if [[ ${PASIV_SNAPSHOTS:-} == 1 ]]; then
  pasiv run "$vm" --initrd --blank -d -- sh -c 'read line; printf second; exit 23'
  # Checkpoint syncs each managed guest, skipping firmware boots.
  pasiv checkpoint "$vm"
  # Optionally shrink full Firecracker guests for the duration of capture.
  # The CLI restores their targets on return. If interrupted, inspect each
  # member and reset any reduced target with pasiv update POD/MEMBER
  # --memory-mib ORIGINAL (0 for host capacity).
  pasiv checkpoint "$vm" --compact
  pasiv inspect "$vm/main" | jq -e '.spec.memory_mib == 0' >/dev/null
  pasiv inspect "$vm" | jq -e '.running and .checkpoint' >/dev/null

  # The copy keeps its checkpoint even after the original discards it.
  restored=$(pasiv cp "$vm" "$copy")
  pasiv inspect "$copy" | jq -e --arg id "$restored" \
    '.id == $id and .state == "stopped" and .checkpoint' >/dev/null
  pasiv discard "$vm"
  pasiv kill "$vm"
  pasiv rm "$vm"

  pasiv restore "$copy"
  expect_failure pasiv restore "$copy"
  printf 'go\n' | expect_exit 23 timeout 60 pasiv attach "$copy" >"$tmp/restored"
  grep -q second "$tmp/restored"

  # A cold boot preserves the checkpoint. Discarding it ends the ability to restore.
  pasiv run "$copy" --no-create --initrd -d
  pasiv inspect "$copy" | jq -e '.running and .checkpoint' >/dev/null
  pasiv kill "$copy"
  pasiv restore "$copy"
  pasiv inspect "$copy" | jq -e '.running and .checkpoint' >/dev/null
  pasiv kill "$copy"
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

# A secondary command can fail while the pod keeps running.
pasiv cp "$vm" "$image"
pasiv freeze "$image"
pasiv stop "$vm"
pasiv rm "$vm"

# A failed main command stops the pod, even in the background.
pasiv run "$copy" -d -f "$image" --initrd --tty=false -- sh -c 'printf out; printf err >&2; exit 17'
wait_for_exit "$copy" 17
expect_failure pasiv attach "$copy" </dev/null
pasiv rm "$copy"
pasiv rm "$image"

example '9. Replace a raw image by name and protect an existing export'

dd if=/dev/urandom of="$tmp/raw" bs=512 count=32 status=none
digest=$(sha256sum "$tmp/raw" | cut -d' ' -f1)
pasiv import "$image" "$tmp/raw" --raw --digest "sha256:$digest"
old_image=$(pasiv inspect "$image" | jq -er .id)

# Reimporting moves the name. The old image remains accessible by ID.
pasiv import "$image" "$tmp/raw" --raw
pasiv inspect "$old_image" | jq -e '.name == null and .size == 16384' >/dev/null
pasiv rm "$old_image"
unset old_image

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

echo 'All CLI examples passed.'

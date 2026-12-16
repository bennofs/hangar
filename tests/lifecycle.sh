#!/usr/bin/env bash
# Additional functional checks for session and fork semantics, in a fresh store.
set -euo pipefail
test -c /dev/kvm
test "$(id -u)" = 0
bin=$1
source "$(dirname "$0")/jq.sh"
export PASIV_ROOT=$(mktemp -d "$3/pasiv.XXXXXXXX")
export PASIV_RUN=$(mktemp -d /run/pasiv.XXXXXXXX)
export PASIV_LOCAL_UID=${SUDO_UID:-65534}
export PASIV_HOST=unix
unset PASIV_TOKEN PASIV_SCOPE
chmod 755 "$PASIV_RUN"
p() { setpriv --reuid "$PASIV_LOCAL_UID" --regid "$PASIV_LOCAL_UID" --clear-groups "$bin" "$@"; }
cleanup() {
  set +e
  for vm in $(p ls vm --json | jq -r '.[].id'); do p stop "$vm"; done
  kill "$broker"; wait "$broker"
  rm -rf "$PASIV_ROOT" "$PASIV_RUN"
}
"$(dirname "$bin")/pasivd" & broker=$!
trap cleanup EXIT
for _ in {1..100}; do if p ls >/dev/null 2>&1; then break; fi; sleep .02; done
p import default "$2"
setpriv --reuid "$PASIV_LOCAL_UID" --regid "$PASIV_LOCAL_UID" --clear-groups python3 "$(dirname "$0")/attach.py" "$bin"
# Targets are absolute MiB. The plugged portion converges asynchronously.
wait_ram() {
  local vm=$1 target=$2 reading
  for _ in {1..100}; do
    reading=$(p metrics "$vm")
    if jq -e --argjson target "$target" '
      .bounds_mib == [256,384] and .target_mib == $target and
      .actual_bytes == ($target * 1048576)' <<<"$reading" >/dev/null; then return; fi
    sleep .05
  done
  echo "RAM did not converge for $vm: $reading" >&2
  return 1
}
if p run invalid -d --memory 256 --max-memory 320; then exit 1; fi
for invalid in 1KiB 1.5GiB 256MB 18446744073709551615GiB; do
  if p run invalid -d --memory "$invalid"; then exit 1; fi
done
p run a -d --memory 262144KiB --max-memory 384MiB --relai --balloon -- sh -ec 'echo ready >/run/ready; sleep 3600'
p inspect a | jq -e '.disk_capacity_bytes == 1099511627776 and .disk_bytes < 1073741824' >/dev/null
test "$(p exec a cat /sys/block/vda/size)" = 2147483648
test "$(p exec a cat /sys/block/vda/queue/discard_max_bytes)" -gt 0
wait_ram a 256
for invalid in 254 257 386; do
  if p resize a "$invalid"; then exit 1; fi
done
p resize a 384
wait_ram a 384
p resize a 256
wait_ram a 256
p resize a 320
wait_ram a 320
p resize a 8 --balloon
p resize a 0 --balloon
p exec a cat /run/ready | grep -qx ready
p exec a sh -ec 'echo original >/persistent; echo original >/run/volatile'
p run b -d --from a
wait_ram b 320
test "$(p exec b cat /sys/block/vda/queue/discard_max_bytes)" -gt 0
p disk trim b >/dev/null
p resize b 384
wait_ram b 384
wait_ram a 320
p exec b sh -ec 'echo child >/run/volatile; echo child >/persistent'
p run c -d --from b
wait_ram c 384
p exec a cat /persistent | grep -qx original
p stop b
p rm b
p exec c cat /run/volatile | grep -qx child
p inspect c | jq -e '.online==false' >/dev/null
p run d -d --from c --fresh
wait_ram d 384
p stop d
p run -d --no-create d
wait_ram d 384
p resize d 256
wait_ram d 256
p exec d cat /persistent | grep -qx child
if p exec d cat /run/volatile; then exit 1; fi
# Two sessions rendezvous inside the guest, so a global exec lock would hang.
p exec a sh -ec 'touch /one; while ! test -f /two; do sleep .05; done' & session=$!
p exec a sh -ec 'touch /two; while ! test -f /one; do sleep .05; done'
wait "$session"
p exec a -t sh -ec 'test -t 0'
p run foreground --memory 256MiB --max-memory 1GiB -- sh -ec 'echo foreground' | grep -qx foreground
p inspect foreground | jq -e '.running == false and .memory == 256 and .max == 1024' >/dev/null
# Firecracker must also advertise discard on secondary writable drives.
p stop d
p disk attach d foreground
p run -d --no-create d
test "$(p exec d cat /sys/block/vdb/queue/discard_max_bytes)" -gt 0
p exec d sh -ec 'mount /dev/vdb /tmp; busybox fstrim /tmp; umount /tmp'
p stop d
p disk detach d
p run vm/copied -d --from vm/foreground --relai --cpus 2 --balloon -- sleep 3600
p inspect vm/copied | jq -e '.memory == 256 and .max == 1024 and .cpus == 2 and .online == false and .balloon == 0'
p cp image/frozen -f vm/copied --fresh
p stop copied
p rm vm/copied
p run copied -d --from image/frozen --memory 384 --max-memory 512 -- sleep 600
p inspect copied | jq -e '.memory == 384 and .max == 512 and .cpus == 2 and (.online | not) and .balloon == 0 and .job.args == ["sleep","600"]'
p stop copied
p run copied -d --backend cloud-hypervisor --cpus 1 --memory 256 --max-memory 384 --balloon=false -- sleep 900
p inspect copied | jq -e '.backend == "CloudHypervisor" and .cpus == 1 and .memory == 256 and .max == 384 and .target == 256 and .balloon == null and .job.args == ["sleep","900"]'
p stop copied
p run copied -d --balloon
p inspect copied | jq -e '.backend == "CloudHypervisor" and .max == 384 and .balloon == 0 and .job.args == ["sleep","900"]'
p stop copied
p rm copied
p rm frozen
p rm foreground
host_mib=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)
if (( host_mib > 1048576 )); then host_mib=1048576; fi
for backend in firecracker cloud-hypervisor; do
  max=$((256 + (host_mib - 256) / 128 * 128))
  p run auto -d --memory 256 --backend "$backend" -- sleep 3600
  p metrics auto | jq -e --argjson max "$max" '.bounds_mib == [256,$max] and .target_mib == 256'
  p resize auto 320
  p stop auto
  p rm auto
done
# This OCI archive is large enough to exhaust the import initrd's /var/tmp.
if (( $# >= 4 )); then
  p import init-test "$4"
  p run manager --systemd --from init-test
  p exec manager /bin/busybox cat /proc/1/comm | grep -qx systemd
  # The guest agent can accept exec before the oneshot service finishes.
  for _ in {1..100}; do
    if p exec manager /bin/busybox test -e /run/started; then break; fi
    sleep .1
  done
  p exec manager /bin/busybox test -e /run/started
  p stop manager
  p rm manager
fi
echo "lifecycle checks passed"

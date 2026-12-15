#!/usr/bin/env bash
# Run as root on a dedicated systemd host with KVM and reflink storage.
set -euo pipefail

if (( $# != 5 )); then
  echo "Usage: $0 PASIV OCI_ARCHIVE REFLINK_DIR SYSTEMD_RAW UEFI_RAW" >&2
  exit 2
fi
bin=$1
fixture=$2
store=$3
raw=$4
efi=$5
test -c /dev/kvm
test "$(id -u)" = 0
test -x "$bin"
test -d "$store"
for file in "$fixture" "$raw" "$efi"; do
  test -s "$file" || { echo "Missing fixture: $file" >&2; exit 2; }
done

# Isolate this run and exercise the CLI as the unprivileged socket owner.
PASIV_ROOT=$(mktemp -d "$store/pasiv.XXXXXXXX")
PASIV_RUN=$(mktemp -d /run/pasiv.XXXXXXXX)
export PASIV_ROOT PASIV_RUN
export PASIV_LOCAL_UID=${SUDO_UID:-65534}
unset PASIV_TOKEN PASIV_SCOPE
chmod 755 "$PASIV_RUN"
tmp=$(mktemp -d)
chown "$PASIV_LOCAL_UID" "$tmp"

section() { printf '\n== %s ==\n' "$1"; }
p() { setpriv --reuid "$PASIV_LOCAL_UID" --regid "$PASIV_LOCAL_UID" --clear-groups "$bin" "$@"; }
deny() {
  if "$@" >/dev/null 2>&1; then
    echo "Unexpected success: $*" >&2
    exit 1
  fi
}
eventually() {
  local deadline=$((SECONDS + 30))
  until "$@"; do
    if (( SECONDS >= deadline )); then
      echo "Timed out: $*" >&2
      return 1
    fi
    sleep .05
  done
}
broker_ready() { p list >/dev/null 2>&1; }
boot() {
  "$bin" serve >>"$PASIV_RUN/log" 2>&1 &
  broker=$!
  eventually broker_ready
}
restart_broker() {
  kill -KILL "$broker"
  wait "$broker" 2>/dev/null || :
  boot
}
cleanup() {
  local status=$?
  set +e
  if (( status != 0 )); then tail -30 "$PASIV_RUN/log" >&2; fi
  if [[ -f $PASIV_ROOT/catalog ]]; then
    for vm in $(p list | jq -r '.[].id'); do p stop "$vm"; done
  fi
  kill "$broker"
  wait "$broker"
  rm -rf "$PASIV_ROOT" "$PASIV_RUN" "$tmp"
}
trap cleanup EXIT
boot

section "OCI import, filesystem selection and export"
p image import base "$fixture" --public
private=$(p image import secret "$fixture" --fs xfs | jq -er .id)
p image list | jq -e 'any(.[]; .name == "base" and .fs == "ext4") and
                      any(.[]; .name == "secret" and .fs == "xfs")' >/dev/null
p image export base "$tmp/export"
cmp "$fixture" "$tmp/export"
deny p image import broken "$fixture" --digest sha256:0000
deny p image import invalid "$fixture" --fs unknown
deny p image import invalid "$raw" --raw --fs xfs

section "Scope permissions, sharing and key revocation"
deny env PASIV_TOKEN=invalid "$bin" list
p scope create team
key=$(p --scope team key create)
deny env PASIV_TOKEN="$key" "$bin" key create
deny env PASIV_TOKEN="$key" "$bin" scope network offline
deny env PASIV_TOKEN="$key" "$bin" image import bad "$fixture" --public
deny env PASIV_TOKEN="$key" "$bin" image export "$private" "$tmp/denied"
deny env PASIV_TOKEN="$key" "$bin" image export secret "$tmp/denied"
p image share secret team
deny p --scope team image delete secret
deny p --scope team image delete base
p --scope team image import temporary "$fixture"
deny env PASIV_TOKEN="$key" "$bin" image delete temporary
p --scope team image delete temporary
PASIV_TOKEN="$key" p image export "$private" "$tmp/shared"
cmp "$fixture" "$tmp/shared"
p --scope team key revoke "$(p --scope team key list | jq -r '.[0]')"
deny env PASIV_TOKEN="$key" "$bin" list

section "Raw disk integrity and systemd boot"
size=$(stat -c %s "$raw")
hash=$(sha256sum "$raw")
digest=sha256:${hash%% *}
deny p image import invalid docker://example.org/base --raw
deny p image import invalid "$raw" --raw --client-pull
truncate -s 512 "$tmp/sector.raw"
deny p image import invalid "$tmp/sector.raw" --raw --digest sha256:0000

section "Image deletion and defaults"
old=$(p image import disposable "$tmp/sector.raw" --raw --public | jq -er .id)
p image default "$old"
p --scope team scope default "$old"
sector_digest=$(p image import disposable "$tmp/sector.raw" --raw --public | jq -er .digest)
deny p image delete "$sector_digest"
p image delete "$old"
test ! -e "$PASIV_ROOT/$old"
deny p image delete "$old"
p scope list | jq -e 'any(.[]; .scope == "team" and .default == null)' >/dev/null
jq -e '.public == null' "$PASIV_ROOT/catalog" >/dev/null
p image delete "$sector_digest"
deny p image export disposable "$tmp/deleted"
p image default base
p --scope team scope default base
p image import system "$raw" --raw --digest "$digest" | jq -e --arg d "$digest" '.digest == $d' >/dev/null
p image list | jq -e 'any(.[]; .name == "system" and .raw and .fs == null)' >/dev/null
for backend in firecracker cloud-hypervisor; do
  p run manager --image system --systemd --backend "$backend"
  p inspect manager | jq -e --argjson n "$size" '.disk_capacity_bytes == $n' >/dev/null
  p exec manager /bin/busybox cat /proc/1/comm | grep -qx systemd
  eventually p exec manager /bin/busybox test -e /run/started
  p stop manager
  p delete manager
done
p image export system "$tmp/export.raw"
cmp "$raw" "$tmp/export.raw"

section "Agentless UEFI boot, DHCPv4 and SLAAC"
deny p run invalid --uefi --image base
p image import efi "$efi" --raw
deny p run invalid --uefi --image efi --backend firecracker
deny p run invalid --uefi --image efi --systemd
deny p run invalid --uefi --image efi -- /bin/sh
id=$(p run firmware --uefi --image efi --offline)
ns=pv${id:0:12}
info=$(p inspect firmware)
jq -e '.uefi and .running and .detached and (.effective_online | not) and .backend == "CloudHypervisor"' <<<"$info" >/dev/null
addr=$(jq -r '.addresses[0]' <<<"$info")
prefix=$(jq -r .ipv6_prefix <<<"$info")
# Probe from the VM router while the external link is offline.
eventually ip netns exec "$ns" curl --noproxy '*' -fs --max-time 1 "http://$addr/" -o "$tmp/routes"
grep -F "$addr/30" "$tmp/routes"
grep -F "${prefix%::/64}:" "$tmp/routes" | grep '/64 scope global'
grep -F 'default via fe80:' "$tmp/routes"
addr6=$(awk '/inet6 .*scope global/ {split($2,a,"/"); print a[1]; exit}' "$tmp/routes")
ip netns exec "$ns" ping -6 -c 1 -W 3 "$addr6"

section "UEFI recovery and unsupported operations"
restart_broker
p inspect firmware | jq -e '.running and (.effective_online | not)' >/dev/null
systemctl is-active --quiet "pasiv-dhcp-$id.service"
p network firmware online
p metrics firmware >/dev/null
deny p exec firmware echo
deny p trim firmware
deny p snapshot create firmware unsupported
deny p fork firmware unsupported --disk
p stop firmware
p start firmware
p inspect firmware | jq -e --arg prefix "$prefix" '.uefi and .ipv6_prefix == $prefix' >/dev/null
p stop firmware
p delete firmware
deny systemctl is-active --quiet "pasiv-dhcp-$id.service"

section "Failed launch cleanup"
deny p run missing -d --memory 256 -- /nothing-here
deny p inspect missing

test_backend() {
  local backend=$1 image=$2 fs=$3 sibling=$4
  local id pid addr6 status before after

  section "$backend on $fs – confinement and lifecycle conflicts"
  id=$(p run original -d --image "$image" --memory 256 --max-memory 384 --backend "$backend")
  p exec original cat /proc/mounts | grep -F "/dev/vda / $fs "
  pid=$(systemctl show -p MainPID --value "pasiv-$id.service")
  grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status"
  grep -Eq '^Seccomp:[[:space:]]+2$' "/proc/$pid/status"
  grep -Eq '^CapBnd:[[:space:]]+0+$' "/proc/$pid/status"
  test "$(stat -c %u "/proc/$pid")" -ne 0
  test ! -e "/proc/$pid/root/etc/shadow"
  deny p --scope team inspect "$id"
  deny p attach original original
  addr6=$(p inspect original | jq -r '.addresses[2]')
  p exec original busybox ip -6 addr show dev eth0 | grep -F "$addr6/64"
  deny p start original
  deny p delete original
  deny p resize original 8 --balloon
  p resize original 320
  p resize original 256

  section "$backend – network policy, exec and broker recovery"
  p scope network offline
  p network original online
  p inspect original | jq -e '.effective_online==false' >/dev/null
  printf 'stream' | p exec original cat | grep -qx stream
  status=0
  p exec original sh -c 'exit 37' || status=$?
  test "$status" -eq 37
  p exec original sh -c 'echo disk >/state; echo ram >/run/volatile'
  restart_broker
  test "$(systemctl show -p MainPID --value "pasiv-$id.service")" = "$pid"
  p inspect original | jq -e '.running and (.effective_online == false)' >/dev/null
  p exec original cat /run/volatile | grep -qx ram

  section "$backend – trim, metrics and snapshot isolation"
  p exec original sh -c 'busybox dd if=/dev/urandom of=/junk bs=1M count=8 2>/dev/null; sync; busybox rm /junk; sync'
  before=$(p inspect original | jq .disk_bytes)
  after=$(p trim original | jq .disk_bytes)
  test "$after" -lt "$before"
  p metrics original | jq -e '.smaps_kib and .timestamp' >/dev/null
  p snapshot create original save
  p stop original
  p delete original
  p restore save restored
  p inspect restored | jq -e '.effective_online==false' >/dev/null
  p exec restored cat /run/volatile | grep -qx ram
  p exec restored cat /state | grep -qx disk
  p exec restored sh -c 'echo changed >/state'
  p restore save "$sibling"
  p exec "$sibling" cat /state | grep -qx disk
  test "$(p exec "$sibling" hostname)" != "$(p exec restored hostname)"
  test "$(p inspect "$sibling" | jq -r .ipv6_prefix)" != "$(p inspect restored | jq -r .ipv6_prefix)"
  p stop "$sibling"
  p scope network online
  p inspect restored | jq -e '.effective_online==true' >/dev/null
  p snapshot delete save
  p stop restored
  p start restored
  p exec restored cat /state | grep -qx changed
  deny p exec restored cat /run/volatile
  p stop restored
  p delete restored
}

# Keep one stopped sibling from each backend for the attachment test.
test_backend firecracker base ext4 donor
test_backend cloud-hypervisor secret xfs receiver

section "Disk attachment and recovery after VMM exit"
deny p attach donor donor
p attach receiver donor
deny p start donor
deny p delete donor
p start receiver
p exec receiver sh -ec 'mount /dev/vdb /tmp; echo across >/tmp/check; umount /tmp'
p stop receiver
p detach receiver
p delete receiver
p start donor
p exec donor cat /check | grep -qx across
p exec donor sh -c 'echo persisted >/written; sync'
unit="pasiv-$(p inspect donor | jq -r .id).service"
systemctl stop "$unit"
restart_broker
p inspect donor | jq -e '.running==false' >/dev/null
p start donor
p exec donor cat /written | grep -qx persisted
p stop donor
p delete donor

section "Foreground shutdown on broker exit"
foreground_running() {
  p inspect foreground 2>/dev/null | jq -e '.running' >/dev/null
}
p run foreground --image secret --memory 256 -- /bin/sleep 3600 </dev/null 2>"$tmp/client.log" &
client=$!
eventually foreground_running
p exec foreground cat /proc/mounts | grep -F '/dev/vda / xfs '
restart_broker
wait "$client" || :
p inspect foreground | jq -e '.running == false' >/dev/null
p delete foreground
test "$(p list)" = '[]'
echo "functional suite passed"

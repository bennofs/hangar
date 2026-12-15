#!/usr/bin/env bash
# Run as root on a dedicated systemd host. $3 is a reflink-capable directory.
set -euo pipefail
bin=$1 fixture=$2
test -c /dev/kvm
test "$(id -u)" = 0
export PASIV_ROOT=$(mktemp -d "$3/pasiv.XXXXXXXX")
export PASIV_RUN=$(mktemp -d /run/pasiv.XXXXXXXX)
export PASIV_LOCAL_UID=${SUDO_UID:-65534}
unset PASIV_TOKEN PASIV_SCOPE
chmod 755 "$PASIV_RUN"
tmp=$(mktemp -d)
chown "$PASIV_LOCAL_UID" "$tmp"
p() { setpriv --reuid "$PASIV_LOCAL_UID" --regid "$PASIV_LOCAL_UID" --clear-groups "$bin" "$@"; }
deny() { if "$@" >/dev/null 2>&1; then echo "unexpected success: $*" >&2; exit 1; fi; }
boot() {
  "$bin" serve >"$PASIV_RUN/log" 2>&1 & broker=$!
  for _ in {1..200}; do
    if p list >/dev/null 2>&1; then return; fi
    kill -0 "$broker" || break
    sleep .02
  done
  cat "$PASIV_RUN/log" >&2
  exit 1
}
cleanup() {
  set +e
  if [[ -f $PASIV_ROOT/catalog ]]; then
    for vm in $(p list | jq -r '.[].id'); do p stop "$vm"; done
  fi
  kill "$broker"; wait "$broker"
  rm -rf "$PASIV_ROOT" "$PASIV_RUN" "$tmp"
}
trap cleanup EXIT
boot
deny env PASIV_TOKEN=invalid "$bin" list
p image import base "$fixture" --public
p image export base "$tmp/export"
cmp "$fixture" "$tmp/export"
deny p image import broken "$fixture" --digest sha256:0000
# Optional unpartitioned systemd root from tests/systemd.nix.
if [[ -n ${4:-} ]]; then
  raw=$4
  size=$(stat -c %s "$raw")
  hash=$(sha256sum "$raw")
  digest=sha256:${hash%% *}
  deny p image import invalid docker://example.org/base --raw
  deny p image import invalid "$raw" --raw --client-pull
  deny p image import invalid "$raw" --raw --digest sha256:0000
  p image import system "$raw" --raw --digest "$digest" | jq -e --arg d "$digest" '.digest == $d' >/dev/null
  p image list | jq -e 'any(.[]; .name == "system" and .raw)' >/dev/null
  for backend in firecracker cloud-hypervisor; do
    p run manager --image system --systemd --backend "$backend"
    p inspect manager | jq -e --argjson n "$size" '.disk_capacity_bytes == $n' >/dev/null
    p exec manager /bin/busybox cat /proc/1/comm | grep -qx systemd
    for _ in {1..100}; do
      if p exec manager /bin/busybox test -e /run/started; then break; fi
      sleep .05
    done
    p exec manager /bin/busybox test -e /run/started
    p stop manager
    p delete manager
  done
  p image export system "$tmp/export.raw"
  cmp "$raw" "$tmp/export.raw"
fi
# Optional agentless EFI disk. Probe from the VM router, even while offline.
if [[ -n ${5:-} ]]; then
  deny p run invalid --uefi --image base
  p image import efi "$5" --raw
  deny p run invalid --uefi --image efi --backend firecracker
  deny p run invalid --uefi --image efi --systemd
  deny p run invalid --uefi --image efi -- /bin/sh
  id=$(p run firmware --uefi --image efi --offline)
  ns=pv${id:0:12}
  p inspect firmware | jq -e '.uefi and .running and .detached and (.effective_online | not) and .backend == "CloudHypervisor"' >/dev/null
  addr=$(p inspect firmware | jq -r '.addresses[0]')
  prefix=$(p inspect firmware | jq -r .ipv6_prefix)
  for _ in {1..100}; do
    if ip netns exec "$ns" curl --noproxy '*' -fs --max-time 1 "http://$addr/" >"$tmp/routes"; then break; fi
    sleep .1
  done
  grep -F "$addr/30" "$tmp/routes"
  grep -F "${prefix%::/64}:" "$tmp/routes" | grep '/64 scope global'
  grep -F 'default via fe80:' "$tmp/routes"
  addr6=$(awk '/inet6 .*scope global/ {split($2,a,"/"); print a[1]; exit}' "$tmp/routes")
  ip netns exec "$ns" ping -6 -c 1 -W 3 "$addr6"
  kill -KILL "$broker"; wait "$broker" || :
  boot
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
fi
p scope create team
key=$(p --scope team key create)
deny env PASIV_TOKEN="$key" "$bin" key create
deny env PASIV_TOKEN="$key" "$bin" scope network offline
deny env PASIV_TOKEN="$key" "$bin" image import bad "$fixture" --public
private=$(p image import secret "$fixture" | jq -r .id)
deny env PASIV_TOKEN="$key" "$bin" image export "$private" "$tmp/denied"
deny env PASIV_TOKEN="$key" "$bin" image export secret "$tmp/denied"
p image share secret team
PASIV_TOKEN="$key" p image export "$private" "$tmp/shared"
p --scope team key revoke "$(p --scope team key list | jq -r '.[0]')"
deny env PASIV_TOKEN="$key" "$bin" list
deny p run missing -d --memory 256 -- /nothing-here
deny p inspect missing
for backend in firecracker cloud-hypervisor; do
  args=()
  if [[ $backend == cloud-hypervisor ]]; then args=(--max-memory 384); fi
  id=$(p run original -d --memory 256 --backend "$backend" "${args[@]}")
  pid=$(systemctl show -p MainPID --value "pasiv-$id.service")
  grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status"
  grep -Eq '^Seccomp:[[:space:]]+2$' "/proc/$pid/status"
  grep -Eq '^CapBnd:[[:space:]]+0+$' "/proc/$pid/status"
  test "$(stat -c %u /proc/"$pid")" -ne 0
  test ! -e "/proc/$pid/root/etc/shadow"
  deny p --scope team inspect "$id"
  deny p attach original original
  addr6=$(p inspect original | jq -r '.addresses[2]')
  p exec original busybox ip -6 addr show dev eth0 | grep -F "$addr6/64"
  deny p start original
  deny p delete original
  deny p resize original 8 --balloon
  if [[ $backend == cloud-hypervisor ]]; then p resize original 320; p resize original 256; fi
  p scope network offline
  p network original online
  p inspect original | jq -e '.effective_online==false' >/dev/null
  printf 'stream' | p exec original cat | grep -qx stream
  p exec original sh -c 'exit 37' && exit 1 || test "$?" -eq 37
  p exec original sh -c 'echo disk >/state; echo ram >/run/volatile'
  kill -KILL "$broker"; wait "$broker" || :
  boot
  test "$(systemctl show -p MainPID --value "pasiv-$id.service")" = "$pid"
  p inspect original | jq -e '.running and (.effective_online == false)' >/dev/null
  p exec original cat /run/volatile | grep -qx ram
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
  if [[ $backend == firecracker ]]; then sibling=donor; else sibling=receiver; fi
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
done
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
kill -KILL "$broker"; wait "$broker" || :
boot
p inspect donor | jq -e '.running==false' >/dev/null
p start donor
p exec donor cat /written | grep -qx persisted
p stop donor
p delete donor
p run foreground --memory 256 -- /bin/sleep 3600 </dev/null & client=$!
for _ in {1..200}; do
  if p inspect foreground 2>/dev/null | jq -e '.running' >/dev/null; then break; fi
  sleep .05
done
p inspect foreground | jq -e '.running' >/dev/null
kill -KILL "$broker"; wait "$broker" || :
wait "$client" || :
boot
p inspect foreground | jq -e '.running == false' >/dev/null
p delete foreground
test "$(p list)" = '[]'
echo "functional suite passed"

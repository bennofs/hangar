#!/usr/bin/env bash
# Run as root on a dedicated systemd host with KVM and reflink storage.
set -euo pipefail

if (( $# != 5 )); then
  echo "Usage: $0 PASIV OCI_ARCHIVE REFLINK_DIR SYSTEMD_RAW UEFI_RAW" >&2
  exit 2
fi
bin=$1
source "$(dirname "$0")/jq.sh"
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
export PASIV_HOST=unix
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
broker_ready() { p ls >/dev/null 2>&1; }
boot() {
  "$(dirname "$bin")/pasivd" >>"$PASIV_RUN/log" 2>&1 &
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
  join_jobs
  if (( status != 0 )); then tail -30 "$PASIV_RUN/log" >&2; fi
  if [[ -f $PASIV_ROOT/catalog.sqlite ]]; then
    for vm in $(p ls vm --json | jq -r '.[].id'); do p kill "$vm"; done
  fi
  kill "$broker"
  wait "$broker"
  rm -rf "$PASIV_ROOT" "$PASIV_RUN" "$tmp"
}
# Join every worker, including after a sibling fails. Only the parent
# restarts the broker or changes shared network policy between batches.
jobs=()
start_job() {
  "$@" &
  jobs+=("$!")
}
join_jobs() {
  local pid rc=0
  for pid in "${jobs[@]}"; do
    wait "$pid" || rc=$?
  done
  jobs=()
  return "$rc"
}

check_oci() {
  section "OCI import, filesystem selection and export"
  p import base "$fixture"
  p inspect image/base | jq -e '.restore | (.online | not) and (.initrd | not) and .memory == 512 and
      .cpus == 1 and .backend == "Firecracker" and .command == ["/bin/sleep","3600"]' >/dev/null
  deny p scope global
  deny p scope missing --join
  p scope team
  deny p scope team
  p ls | grep '^scope/team '
  p ls scope --json | jq -e 'any(.[]; .name == "global") and all(.kind == "scope")' >/dev/null
  p network scope/team relai
  p ls scope --json | jq -e 'any(.[]; .name == "team" and .relai)' >/dev/null
  p --scope team network scope online
  p export base "$tmp/export"
  test "$(stat -c %s "$tmp/export")" = 1099511627776
  test "$(stat -c %b "$tmp/export")" -lt 2097152
  test "$(od -An -tx2 -j1080 -N2 "$tmp/export" | tr -d ' ')" = ef53
  deny p export base "$tmp/export"
  deny p import broken "$fixture" --digest sha256:0000
  deny p import invalid "$fixture" --fs unknown
  deny p import invalid "$raw" --raw --fs xfs
}

check_policy() {
  local private key old sector_digest
  private=$(p ls image --json | jq -er '.[] | select(.name == "secret") | .id')
  p ls image --json | jq -e 'any(.[]; .name == "base" and .fs == "ext4") and
                        any(.[]; .name == "secret" and .fs == "xfs")' >/dev/null
  section "Scope permissions, copies and key revocation"
  deny env PASIV_TOKEN=invalid "$bin" ls
  key=$(p --scope team key create)
  deny env PASIV_TOKEN="$key" "$bin" key create
  deny env PASIV_TOKEN="$key" "$bin" network scope relai
  deny env PASIV_TOKEN="$key" "$bin" import bad "$fixture" --public
  deny env PASIV_TOKEN="$key" "$bin" export "$private" "$tmp/denied"
  deny env PASIV_TOKEN="$key" "$bin" export secret "$tmp/denied"
  deny env PASIV_TOKEN="$key" "$bin" cp stolen --from "$home/secret"
  deny env PASIV_TOKEN="$key" "$bin" run stolen --from "$home/image/secret" -d
  deny env PASIV_TOKEN="$key" "$bin" ls "$home"
  p --scope team cp private-copy --from "$home/image/secret"
  p ls team --json | jq -e 'any(.[]; .name == "private-copy") and all(.kind != "scope")' >/dev/null
  p ls scope/team | grep '^image/private-copy '
  deny p inspect private-copy
  deny env PASIV_TOKEN="$key" "$bin" rm private-copy
  PASIV_TOKEN="$key" p export private-copy "$tmp/copied"
  test "$(head -c4 "$tmp/copied")" = XFSB
  p --scope team rm private-copy
  deny p --scope team run no-default -d
  p cp default --from base --public
  PASIV_TOKEN="$key" p cp local --from global/default
  p --scope team rm local
  PASIV_TOKEN="$key" p run fallback -- sh -ec 'test -f /.pasiv.json'
  p --scope team rm fallback
  p --scope team key revoke "$(p --scope team key ls | jq -r '.[0]')"
  deny env PASIV_TOKEN="$key" "$bin" ls

  section "Image deletion and defaults"
  old=$(p import disposable "$tmp/sector.raw" --raw --public | jq -er .id)
  p --scope global inspect "$old" | jq -e '.public' >/dev/null
  sector_digest=$(p --scope global import disposable "$tmp/sector.raw" --raw | jq -er .digest)
  deny p --scope global rm "$sector_digest"
  p --scope global rm "$old"
  test ! -e "$PASIV_ROOT/$old"
  deny p --scope global rm "$old"
  p --scope global rm "$sector_digest"
  deny p --scope global export disposable "$tmp/deleted"
}

check_raw() {
  local hash digest
  section "Raw disk integrity and systemd boot"
  hash=$(sha256sum "$raw")
  digest=sha256:${hash%% *}
  deny p import invalid docker://example.org/base --raw
  deny p import invalid "$raw" --raw --client-pull
  deny p import invalid "$tmp/sector.raw" --raw --digest sha256:0000

  p import system "$raw" --raw --digest "$digest" | jq -e --arg d "$digest" '.digest == $d' >/dev/null
  p ls image --json | jq -e 'any(.[]; .name == "system" and .raw and .fs == null)' >/dev/null
}

check_manager() {
  local manager=manager-$1
  p run "$manager" -f system --backend "$1" -d --initrd --memory 512
  p stop "$manager"
  p run "$manager" -t --systemd
  p inspect "$manager" | jq -e --argjson n "$size" '.disk_capacity_bytes == $n and .job.init and (.job.tty | not)' >/dev/null
  p exec "$manager" /bin/busybox cat /proc/1/comm | grep -qx systemd
  eventually p exec "$manager" /bin/busybox test -e /run/started
  # Container shutdown can lose dirty pages on a real VM disk.
  p exec "$manager" /bin/busybox test ! -e /run/systemd/container
  p exec "$manager" /bin/sh -c 'echo persisted >/last-write'
  p stop "$manager" --timeout 10
  vm_stopped "$manager"
  p run -d --no-create "$manager"
  p exec "$manager" /bin/busybox test -e /poweroff-requested
  p exec "$manager" /bin/busybox cat /last-write | grep -qx persisted
  check_guest_reboot "$manager" -f
  eventually p exec "$manager" /bin/busybox test -e /run/started
  # Give this raw disk the same default shell as an imported container.
  p exec "$manager" /bin/sh -c 'echo "{\"args\":[\"/bin/sh\"]}" >/.pasiv.json'
  check_guest_exit "$manager" /bin/busybox poweroff -f
  printf '%s\n' 'test -t 0 && echo direct-$((1+2))' exit | p run "$manager" -t | grep direct-3
  eventually vm_stopped "$manager"
  p run "$manager" --linux -d
  p inspect "$manager" | jq -e '(.job.init or .initrd or .uefi) | not' >/dev/null
  p stop "$manager"
  p rm "$manager"
}

check_export() {
  p export system "$tmp/export.raw"
  cmp "$raw" "$tmp/export.raw"
}

check_firmware_devices() {
  local id=$1
  grep -Fx 'SecureBoot 0' "$tmp/routes"
  grep -Fx 'SetupMode 1' "$tmp/routes"
  if [[ $(uname -m) != x86_64 ]]; then
    deny grep '^TPM ' "$tmp/routes"
    return
  fi
  check_windows_devices "$id"
}

check_windows_devices() {
  local id=$1 pid vmm ns
  pid=$(systemctl show -p MainPID --value "pasiv-tpm-$id.service")
  vmm=$(systemctl show -p MainPID --value "pasiv-$id.service")
  test "$(stat -c %u "/proc/$pid")" -ne 0
  test "$(stat -c %u "/proc/$pid")" != "$(stat -c %u "/proc/$vmm")"
  grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status"
  grep -Eq '^Seccomp:[[:space:]]+2$' "/proc/$pid/status"
  grep -Eq '^CapBnd:[[:space:]]+0+$' "/proc/$pid/status"
  for ns in net mnt ipc pid; do
    test ! "/proc/$pid/ns/$ns" -ef "/proc/$vmm/ns/$ns"
    test ! "/proc/$pid/ns/$ns" -ef "/proc/self/ns/$ns"
  done
  test ! -e "/proc/$pid/root/dev/kvm"
  test ! -e "/proc/$pid/root/disk0"
  test -S "/proc/$vmm/root/tpm/control"
  test ! -e "/proc/$vmm/root/state"
  test "$PASIV_ROOT/$id/tpm-state" -ef "/proc/$pid/root/state"
  test -s "$PASIV_ROOT/$id/tpm-state"
  test "$(stat -c %a "$PASIV_ROOT/$id/tpm-state")" = 600
  curl -fs --unix-socket "$PASIV_ROOT/$id/jail/io/api" http://localhost/api/v1/vm.info |
    jq -e '.config.cpus.kvm_hyperv and .config.tpm.socket == "/tpm/control"' >/dev/null
  grep -Fx 'TPM 2' "$tmp/routes"
  grep -E '^PCR0 [[:xdigit:]]{64}$' "$tmp/routes" | grep -vE ' 0+$'
  grep -E '^resets [[:xdigit:]]{8}$' "$tmp/routes"
}

start_firmware() {
  local id ns info addr prefix addr6
  section "Agentless UEFI boot, DHCPv4 and SLAAC"
  p import efi "$efi" --raw
  deny p run invalid --uefi --from efi --backend firecracker
  deny p run invalid --uefi --from efi --systemd
  deny p run invalid --uefi --from efi -- /bin/sh
  deny p run invalid --windows --from efi --backend firecracker
  deny p run invalid --windows --from efi --initrd
  id=$(p run plain --uefi --from efi --relai)
  p inspect plain | jq -e '.running and (.windows | not)' >/dev/null
  test ! -e "$PASIV_ROOT/$id/tpm-state"
  deny systemctl is-active --quiet "pasiv-tpm-$id.service"
  p kill plain
  p rm plain
  if [[ $(uname -m) == x86_64 ]]; then
    id=$(p run firmware --windows --from efi --relai --cpus 1 --memory 512MiB)
    p inspect firmware | jq -e '.windows and .cpus == 1 and .memory == 512' >/dev/null
  else
    deny p run invalid --windows --from efi
    id=$(p run firmware --uefi --from efi --relai)
  fi
  ns=pv${id:0:12}
  info=$(p inspect firmware)
  jq -e '.uefi and .running and .detached and (.effective_online | not) and .backend == "CloudHypervisor"' <<<"$info" >/dev/null
  addr=$(jq -r '.addresses[0]' <<<"$info")
  prefix=$(jq -r .ipv6_prefix <<<"$info")
  # Bind to the injection socket because the uplink also owns the guest IP.
  eventually ip netns exec "$ns" curl --interface inject0 --noproxy '*' -fs --max-time 1 "http://$addr/" -o "$tmp/routes"
  grep -F "$addr/10" "$tmp/routes"
  grep -F "${prefix%::/64}:" "$tmp/routes" | grep '/64 scope global'
  grep -F 'default via 10.192.0.1 ' "$tmp/routes"
  grep -F 'default via fe80::1 ' "$tmp/routes"
  deny grep -Fx prior-boot "$tmp/routes"
  check_firmware_devices "$id"
  if [[ $(uname -m) == x86_64 ]]; then
    grep '^resets ' "$tmp/routes" >"$PASIV_RUN/tpm-resets"
    systemctl show -p MainPID --value "pasiv-tpm-$id.service" >"$PASIV_RUN/tpm-pid"
  fi
  printf '%s\n' "$id" >"$PASIV_RUN/firmware-id"
  printf '%s\n' "$prefix" >"$PASIV_RUN/firmware-prefix"
}

recover_firmware() {
  local id copy copy_id addr info
  id=$(<"$PASIV_RUN/firmware-id")
  section "UEFI recovery and unsupported operations"
  p inspect firmware | jq -e '.running and (.effective_online | not)' >/dev/null
  systemctl is-active --quiet "pasiv-relai-pv${id:0:12}.service"
  if [[ $(uname -m) == x86_64 ]]; then
    test "$(systemctl show -p MainPID --value "pasiv-tpm-$id.service")" = "$(<"$PASIV_RUN/tpm-pid")"
  fi
  p network firmware online
  p metrics firmware >/dev/null
  deny p exec firmware echo
  deny p disk trim firmware
  deny p cp unsupported --from firmware --memory

  section "Live UEFI disk copy and fork"
  p cp live-efi --from firmware
  p run restored-efi -d --from live-efi
  p run forked-efi -d --from firmware --fresh
  for copy in restored-efi forked-efi; do
    info=$(p inspect "$copy")
    jq -e '.uefi and .running' <<<"$info" >/dev/null
    copy_id=$(jq -er .id <<<"$info")
    addr=$(jq -er '.addresses[0]' <<<"$info")
    eventually ip netns exec "pv${copy_id:0:12}" curl --interface inject0 --noproxy '*' -fs --max-time 1 "http://$addr/" -o "$tmp/routes"
    check_firmware_devices "$copy_id"
    if [[ $(uname -m) == x86_64 ]]; then
      test ! "$PASIV_ROOT/$id/tpm-state" -ef "$PASIV_ROOT/$copy_id/tpm-state"
    fi
    grep -Fx prior-boot "$tmp/routes"
    p kill "$copy"
    p rm "$copy"
  done
  p rm live-efi
  printf 'GET / HTTP/1.0\r\n\r\n' | p tunnel firmware 80 --stdio | grep '/10 scope global'
  p stop firmware --timeout 10
  vm_stopped firmware
  local tpm="$PASIV_ROOT/$id/tpm-state"
  if [[ -e $tpm ]]; then cp "$tpm" "$PASIV_RUN/tpm-before"; fi
  p disk trim firmware | jq -e '.uefi and (.running | not)' >/dev/null
  if [[ -e $PASIV_RUN/tpm-before ]]; then
    cmp "$PASIV_RUN/tpm-before" "$tpm"
  else
    test ! -e "$tpm"
  fi
  deny systemctl is-active --quiet "pasiv-tpm-$id.service"
  deny systemctl is-active --quiet "pasiv-dhcp-$id.service"
}

restart_firmware() {
  local id prefix addr
  id=$(<"$PASIV_RUN/firmware-id")
  prefix=$(<"$PASIV_RUN/firmware-prefix")
  section "UEFI online DHCP and router advertisements"
  p run -d --no-create firmware
  p inspect firmware | jq -e --arg prefix "$prefix" '.uefi and .effective_online and .ipv6_prefix == $prefix' >/dev/null
  addr=$(p inspect firmware | jq -r '.addresses[0]')
  eventually ip netns exec "pv${id:0:12}" curl --noproxy '*' -fs --max-time 1 "http://$addr/" -o "$tmp/routes"
  grep -F "$addr/10" "$tmp/routes"
  grep -F 'default via 10.192.0.1 ' "$tmp/routes"
  grep -F 'default via fe80::1 ' "$tmp/routes"
  check_firmware_devices "$id"
  if [[ $(uname -m) == x86_64 ]]; then
    deny grep -Fx -f "$PASIV_RUN/tpm-resets" "$tmp/routes"
  fi
  p kill firmware
  vm_stopped firmware
  deny systemctl is-active --quiet "pasiv-tpm-$id.service"

  p rm firmware
  test ! -e "$PASIV_ROOT/$id"
  deny systemctl is-active --quiet "pasiv-dhcp-$id.service"
}

check_initrd() {
  section "Initrd shell and unmounted disks"
  deny p run debug --blank 512
  deny p run debug --initrd --blank 1GiB --from base
  deny p run debug --initrd --blank 513
  cat >"$tmp/fetch.toml" <<'EOF'
[dns]
"packages.test" = ["192.0.2.10"]
[[fetch]]
mode = "pass"
rule = "GET https://packages.test/allowed"
EOF
  p run debug --initrd --blank 1GiB --relai-config "$tmp/fetch.toml" -- sh -ec '
    skopeo --version
    # The denied path never needs an upstream. Only a verified TLS handshake
    # sets time_appconnect, even when Relai closes the request afterwards.
    echo "$2" >/tmp/ca.crt
    elapsed=$(curl --cacert /tmp/ca.crt --max-time 5 -so /dev/null -w "%{time_appconnect}" https://packages.test/denied || :)
    test -n "$elapsed"
    test "$elapsed" != 0.000000
    umoci --version
    features=$(nix config show experimental-features)
    echo "$features" | grep -w flakes
    echo "$features" | grep -w nix-command
    path=$(nix build --offline --no-link --print-out-paths --impure --expr "$1")
    test "$(cat "$path")" = ready
    test -x /bin/pasiv-import
    test -s /etc/ssl/certs/ca-certificates.crt
  ' sh 'derivation { name="check"; system=builtins.currentSystem; builder="/bin/sh"; args=["-c" "echo ready > $out"]; }' "$(cat "$tmp/ca.crt")"
  # A failed trim must leave the blank disk and the VM available.
  deny p disk trim debug
  vm_stopped debug
  deny systemctl is-active --quiet "pasiv-$(p inspect debug | jq -r .id).service"
  deny p cp stopped --from debug --memory
  p cp image/blank --from vm/debug
  p ls | grep -E '^image/blank +frozen'
  p ls vm | grep -E '^vm/debug +stopped'
  p ls --json | jq -e 'any(.[]; .name == "debug" and .kind == "vm") and
                       any(.[]; .name == "blank" and .state == "frozen")' >/dev/null
  deny p run blank
  deny p run image/blank
  deny p cp debug --from debug
  p inspect image/blank | jq -e '.restore.initrd and (.memory_snapshot | not) and .disk_capacity_bytes == 1073741824' >/dev/null
  p rm debug
  deny p run debug --from blank --initrd --uefi
  deny p run debug --from blank --initrd --systemd
  printf '%s\n' 'test -b /dev/vda && test -x /init && echo ready' |
    p run debug --from blank --initrd | grep -qx ready
  p rm debug
  p rm image/blank

  p run debug --backend cloud-hypervisor --from base --initrd -- sleep 60 </dev/null 2>"$tmp/debug.log" &
  local foreground=$!
  eventually p exec debug test -x /init 2>/dev/null
  p exec debug sh -ec '
    if grep -q /dev/vda /proc/mounts; then exit 1; fi
    mount -t ext4 /dev/vda /mnt
    test -x /mnt/bin/sh
    umount /mnt
  '
  section "Graceful shutdown timeout and immediate poweroff"
  # The foreground sleep exits on SIGTERM, but this application needs longer.
  # The foreground session ending must not force the rest of the VM off.
  p exec debug sh -c 'trap "touch /run/requested" TERM; touch /run/ready; while :; do sleep .1; done' >/dev/null 2>&1 &
  local blocker=$!
  eventually p exec debug test -e /run/ready
  deny p stop debug --timeout 1
  wait "$foreground" || :
  p exec debug test -e /run/requested
  p exec debug rm /run/requested
  p stop debug &
  local pending=$!
  eventually p exec debug test -e /run/requested
  p kill debug
  wait "$pending"
  wait "$blocker" || :
  vm_stopped debug
  p run -d --no-create debug
  p exec debug test -x /init
  p stop debug
  p disk trim debug | jq -e '.initrd and (.running | not)' >/dev/null
  p cp from-debug --from debug --fresh
  p rm debug
  p run restored-debug -d --from from-debug
  p inspect restored-debug | jq -e '.initrd and .backend == "CloudHypervisor"' >/dev/null
  p stop restored-debug
  p rm restored-debug
  p --scope team run from-disk --from "$home/from-debug" -- sh -ec 'test -x /init'
  p --scope team inspect from-disk | jq -e '.initrd and .backend == "CloudHypervisor"' >/dev/null
  p --scope team rm from-disk
  p rm from-debug
  deny p export from-debug "$tmp/missing"
}

failed_launch() {
  section "Failed launch cleanup"
  deny p run missing -d --from base --memory 256 -- /nothing-here
  deny p inspect missing

  p run retry -d --from base -- sh -c 'touch /saved; exec sleep 3600'
  eventually p exec retry busybox test -e /saved
  p stop retry
  if p run retry -t --systemd 2>"$tmp/missing-systemd"; then exit 1; fi
  grep -q 'systemd is missing from the guest disk' "$tmp/missing-systemd"
  p inspect retry | jq -e '(.running or .job.init or .job.tty) | not' >/dev/null
  p run retry -t -- sh -ec 'test -t 0 && test -e /saved'
  eventually vm_stopped retry
  p rm retry
}

start_backend() {
  local backend=$1 image=$2 fs=$3 original=original-$1 id pid addr6
  section "$backend on $fs – confinement and lifecycle conflicts"
  id=$(p run "$original" -d --from "$image" --memory 256 --max-memory 384 --backend "$backend")
  p exec "$original" cat /proc/mounts | grep -F "/dev/vda / $fs "
  pid=$(systemctl show -p MainPID --value "pasiv-$id.service")
  grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status"
  grep -Eq '^Seccomp:[[:space:]]+2$' "/proc/$pid/status"
  grep -Eq '^CapBnd:[[:space:]]+0+$' "/proc/$pid/status"
  test "$(stat -c %u "/proc/$pid")" -ne 0
  test ! -e "/proc/$pid/root/etc/shadow"
  deny p --scope team inspect "$id"
  deny p --scope team stop "$id"
  deny p --scope team kill "$id"
  deny p disk attach "$original" "$original"
  addr6=$(p inspect "$original" | jq -r '.addresses[2]')
  p exec "$original" busybox ip -6 addr show dev eth0 | grep -F "$addr6/64"
  deny p run -d --no-create "$original"
  deny p rm "$original"
  deny p resize "$original" 8 --balloon
  p resize "$original" 320
  p resize "$original" 256
  printf '%s\n' "$pid" >"$PASIV_RUN/$backend-pid"
}

# A routed HTTP fixture and a host listener with matching Relai grants.
check_relai_settings() (
  set -e
  section "Relai settings, usage and live exports"
  local vm=relai-settings id service pid child field logs capture bad
  printf '# saved settings\n[limits]\nflows=128' >"$tmp/settings"
  id=$(p run "$vm" --initrd --blank 512MiB -d --relai-settings "$tmp/settings" -- sleep 3600)
  service="pasiv-relai-pv${id:0:12}.service"
  pid=$(systemctl show -p MainPID --value "$service")
  # Network administration ends before the worker starts Relai.
  child=$(pgrep -P "$pid" -x relai)
  for field in CapInh CapPrm CapEff CapAmb; do
    grep -Eq "^$field:[[:space:]]+0+$" "/proc/$pid/status"
    grep -Eq "^$field:[[:space:]]+0+$" "/proc/$child/status"
  done
  p relai get "$vm" | jq -e '.effective | .limits.flows == 128 and .log.budget == 8388608 and (.pcap.enabled | not)' >/dev/null
  p relai get "$vm" --raw | cmp - "$tmp/settings"
  for bad in 'ipv4="10.0.2.3"' 'log.directory="other"' 'pcap.directory="/tmp"' 'limits.flows=0' 'pcap.unknown=true'; do
    echo "$bad" >"$tmp/bad-settings"
    deny p relai set "$vm" "$tmp/bad-settings"
  done
  p relai usage "$vm" | jq -e '.settings.limits.flows == 128 and .log.used_bytes >= 0' >/dev/null
  p relai logs "$vm" --follow > "$tmp/live.log" &
  logs=$!
  p relai pcap "$vm" --follow > "$tmp/live.pcap" &
  capture=$!
  printf '[limits]\nflows=64\n[log]\nbudget=4194304\n[pcap]\nenabled=true\n' >"$tmp/settings"
  p relai set "$vm" - <"$tmp/settings" >/dev/null
  p relai get "$vm" --raw | cmp - "$tmp/settings"
  applied() { p relai usage "$vm" | jq -e '.settings.limits.flows == 64 and .log.budget == 4194304 and .pcap.enabled' >/dev/null; }
  eventually applied
  deny p exec "$vm" curl --max-time 1 http://192.0.2.123/
  eventually grep -q 192.0.2.123 "$tmp/live.log"
  eventually test -s "$tmp/live.pcap"
  deny p exec "$vm" curl --max-time 1 http://192.0.2.124/
  eventually grep -q 192.0.2.124 "$tmp/live.log"
  p relai logs "$vm" | grep 192.0.2.123 >/dev/null
  p relai usage "$vm" | jq -e '.log.used_bytes > 0 and .pcap.used_bytes > 0 and .log.disk_bytes > 0 and .pcap.disk_bytes > 0' >/dev/null
  p relai pcap "$vm" > "$tmp/retained.pcap"
  test "$(od -An -tx1 -N4 "$tmp/retained.pcap" | tr -d ' ')" = 0a0d0d0a
  p relai set "$vm" /dev/null >/dev/null
  reset_settings() { p relai usage "$vm" | jq -e '(.pcap.enabled | not) and .pcap.used_bytes > 0 and .log.budget == 8388608' >/dev/null; }
  eventually reset_settings
  test "$pid" = "$(systemctl show -p MainPID --value "$service")"
  p kill "$vm"
  wait "$logs" "$capture"
  p relai get "$vm" | jq -e '.settings == ""' >/dev/null
  p relai get "$vm" --raw | cmp - /dev/null
  deny p relai usage "$vm"
  p relai set "$vm" "$tmp/settings" >/dev/null
  p relai get "$vm" | jq -e '.effective.pcap.enabled' >/dev/null
  p rm "$vm"
)

# Only the routed fixture may be reached, and only through both policies.
check_relai_policy() (
  set -e
  section "VM and scope Relai policy composition"
  local vm=original-firecracker ns=relai-$$ link=rp$$ endpoint host key
  ip netns add "$ns"
  trap 'kill ${endpoint:-} ${host:-} 2>/dev/null || :; wait || :; ip netns del "$ns"' EXIT
  ip link add "$link" type veth peer name eth0 netns "$ns"
  ip addr add 192.0.2.9/30 dev "$link"
  ip link set "$link" up
  ip -n "$ns" addr add 192.0.2.10/30 dev eth0
  ip -n "$ns" link set eth0 up
  mkdir "$tmp/www"
  echo allowed >"$tmp/www/index.html"
  ip netns exec "$ns" python3 -m http.server 8091 --bind 192.0.2.10 --directory "$tmp/www" &
  endpoint=$!
  python3 -m http.server 8091 --bind 192.0.2.9 --directory "$tmp/www" &
  host=$!
  for address in 192.0.2.9 192.0.2.10; do
    eventually curl --noproxy '*' -fs "http://$address:8091/" -o /dev/null
    printf '[[rules]]\nmode="pass"\nprotocol="tcp"\nhost="%s"\nport=8091\n' "$address" >>"$tmp/allow"
  done
  # Relai resolves rule names before reporting readiness.
  printf '[[rules]]\nmode="pass"\nprotocol="tls"\nhost="example.org"\nport=443\n' >>"$tmp/allow"
  fetch() { p exec "$vm" busybox wget -T 2 -O - "http://$1:8091/"; }
  p inspect "$vm" | jq -e '(.online | not) and .relai_config == ""' >/dev/null
  deny fetch 192.0.2.10
  local iface guest
  iface=pv$(p inspect "$vm" | jq -r '.id[:12]')
  guest=$(p inspect "$vm" | jq -r '.addresses[0]')
  ip -4 route get "$guest" | grep -F "dev $iface "
  ip -n "$iface" -4 route get 192.0.2.10 | grep -F "dev uplink src $guest "
  p network "$vm" online
  test -z "$(ip -n "$iface" -4 addr show dev uplink)"
  eventually fetch 192.0.2.10 | grep -qx allowed
  key=$(p key create)
  deny env PASIV_TOKEN="$key" "$bin" network scope relai --config "$tmp/allow"
  PASIV_TOKEN="$key" p network "$vm" relai --config "$tmp/allow"
  eventually fetch 192.0.2.10 | grep -qx allowed
  deny fetch 192.0.2.9
  echo 'ca_key = "/tmp/key"' >"$tmp/bad"
  deny p network "$vm" relai --config "$tmp/bad"
  echo 'inbound = [42]' >"$tmp/bad"
  deny p network "$vm" relai --config "$tmp/bad"
  echo '[[rules]]' >"$tmp/bad"
  deny p network scope relai --config "$tmp/bad"
  sed '/mode=/d' "$tmp/allow" >"$tmp/bad"
  deny p network "$vm" relai --config "$tmp/bad"
  p network scope relai
  sleep .3
  deny fetch 192.0.2.10
  sed 's/mode="pass"/mode="hook"\nhook_token="test-provider"/' "$tmp/allow" >"$tmp/hook"
  p network "$vm" relai --config "$tmp/hook"
  sleep .3
  test ! -e "/run/netns/ps${iface:2}"
  eventually ip netns exec "$iface" python3 -c '
import socket, sys
with socket.create_connection((sys.argv[1], 1094), timeout=2) as s:
    s.sendall(bytes.fromhex("08675265c1708253869839ee6754d92f") + b"CLAIM test-provider\n")
    assert s.recv(3, socket.MSG_WAITALL) == b"OK\n"
' "$(p inspect "$vm" | jq -r '.addresses[1]')"
  deny fetch 192.0.2.10
  p network "$vm" relai --config "$tmp/allow"
  p network "$vm" online
  sleep .3
  deny fetch 192.0.2.10
  # Both running services must see one file, including after atomic replacement.
  scope_file() {
    local id pid
    id=$(p inspect "$1" | jq -er .id)
    pid=$(systemctl show -p MainPID --value "pasiv-relai-pv${id:0:12}.service")
    echo "/proc/$pid/cwd/scope/policy.toml"
  }
  local first second
  first=$(scope_file "$vm")
  second=$(scope_file original-cloud-hypervisor)
  test "$first" -ef "$second"
  cmp /dev/null "$first"
  p network scope relai --config "$tmp/allow"
  test "$first" -ef "$second"
  cmp "$tmp/allow" "$second"
  sleep .3
  eventually fetch 192.0.2.10 | grep -qx allowed
  p network "$vm" relai
  eventually fetch 192.0.2.10 | grep -qx allowed
  p network "$vm" relai --config /dev/null
  sleep .3
  deny fetch 192.0.2.10
  p network scope relai --config /dev/null
  p network scope online
  p key revoke "$(p key ls | jq -r '.[0]')"
)

check_relai() {
  local backend=$1 original=original-$1 status
  section "$backend – network policy, exec and broker recovery"
  p network "$original" online
  p inspect "$original" | jq -e '.effective_online==false' >/dev/null
  p exec "$original" busybox ip -4 route show | grep -F 'default via 10.192.0.1 '
  p exec "$original" busybox ip -6 route show | grep -F 'default via fe80::1 '
  if [[ $backend == firecracker ]]; then
    printf 'GET / HTTP/1.0\r\n\r\n' | p tunnel "$original" 8080 --stdio | grep tunnel-ok
  fi
  # Relai answers neighbor discovery, but an empty scope denies ICMP echo.
  local gw6
  gw6=$(p inspect "$original" | jq -r '.addresses[3]')
  deny p exec "$original" busybox ping -6 -I eth0 -c 1 -W 1 "$gw6"
  p exec "$original" busybox ip -6 neigh show | grep -F "$gw6 " | grep 'lladdr'
  printf 'stream' | p exec "$original" cat | grep -qx stream
  status=0
  p exec "$original" sh -c 'exit 37' || status=$?
  test "$status" -eq 37
  p exec "$original" sh -c 'echo disk >/state; echo ram >/run/volatile'
}

vm_stopped() {
  p inspect "$1" | jq -e '.running == false and .uid == 0 and .effective_online == false' >/dev/null
}

guest_transition() {
  local vm=$1 id
  shift
  id=$(p inspect "$vm" | jq -er .id)
  # The guest can disappear before exec returns an exit status.
  if ! p exec "$vm" "$@" 2>"$tmp/$id.err"; then
    grep -q 'guest session ended before reporting an exit status' "$tmp/$id.err" || {
      cat "$tmp/$id.err" >&2
      return 1
    }
  fi
}

boot_changed() {
  local current
  current=$(p exec "$1" /bin/busybox cat /proc/sys/kernel/random/boot_id 2>/dev/null) &&
    [[ -n $current && $current != "$2" ]]
}

check_guest_reboot() {
  local vm=$1 before
  shift
  before=$(p exec "$vm" /bin/busybox cat /proc/sys/kernel/random/boot_id)
  guest_transition "$vm" /bin/busybox reboot "$@"
  eventually boot_changed "$vm" "$before"
  p inspect "$vm" | jq -e '.running' >/dev/null
}

check_guest_exit() {
  local vm=$1 id
  id=$(p inspect "$vm" | jq -er .id)
  guest_transition "$@"
  eventually vm_stopped "$vm"
  test ! -e "/run/netns/pv${id:0:12}"
  deny systemctl is-active --quiet "pasiv-$id.service"
}

recover_backend() {
  local backend=$1 original=original-$1 save=save-$1 restored=$2 sibling=sibling-$1
  local id pid before after
  id=$(p inspect "$original" | jq -er .id)
  deny p --scope team inspect "$original"
  pid=$(<"$PASIV_RUN/$backend-pid")
  test "$(systemctl show -p MainPID --value "pasiv-$id.service")" = "$pid"
  p inspect "$original" | jq -e '.running and (.effective_online == false)' >/dev/null
  p exec "$original" cat /run/volatile | grep -qx ram

  section "$backend – trim, metrics and snapshot isolation"
  p exec "$original" sh -c 'busybox dd if=/dev/urandom of=/junk bs=1M count=8 2>/dev/null; sync; busybox rm /junk; sync'
  before=$(p inspect "$original" | jq .disk_bytes)
  after=$(p disk trim "$original" | jq .disk_bytes)
  test "$after" -lt "$before"
  p metrics "$original" | jq -e '.smaps_kib and .timestamp' >/dev/null
  p cp "$save" --from "$original"
  p exec "$original" cat /run/volatile | grep -qx ram
  p inspect "$save" | jq -e --arg b "${backend/-/}" '.memory_snapshot and (.restore.backend | ascii_downcase) == $b' >/dev/null
  p ls image --json | jq -e --arg n "$save" 'any(.[]; .name == $n and .memory_snapshot)' >/dev/null
  deny p --scope team inspect "$save"
  local copied out="$tmp/export-$backend"
  copied=$(p --scope team cp "$save" --from "$home/image/$save")
  p --scope team inspect "$save" | jq -e '.memory_snapshot and .scope == "team"' >/dev/null
  p --scope team export "$save" "$out"
  jq -e --arg id "$copied" '.resume and .id == $id' "$out/settings.json" >/dev/null
  test "$(stat -c %s "$out/disk")" = "$(stat -c %s "$PASIV_ROOT/$copied/disk")"
  diff -r "$PASIV_ROOT/$copied/state" "$out/state"
  deny p --scope team export "$save" "$out"
  p --scope team run "$sibling" -d --from "$save" --relai
  p --scope team exec "$sibling" cat /run/volatile | grep -qx ram
  deny p inspect "$sibling"
  p --scope team stop "$sibling"
  p --scope team rm "$sibling"
  p --scope team rm "$save"
  if [[ $backend == firecracker ]]; then
    p --scope team cp default --from "$home/vm/$original"
    p --scope team run fresh --fresh --relai -- sh -ec 'test ! -e /run/volatile && cat /state' | grep -qx disk
    p --scope team rm fresh
    p --scope team rm default
  fi
  section "$backend – guest reboot and poweroff after broker recovery"
  check_guest_reboot "$original"
  p exec "$original" cat /state | grep -qx disk
  deny p exec "$original" cat /run/volatile
  p inspect "$original" | jq -e --arg id "$id" '.id == $id and .effective_online == false' >/dev/null
  check_guest_exit "$original" busybox poweroff
  p --scope team run "copy-$backend" --from "$home/$original" --relai -- cat /state | grep -qx disk
  p --scope team rm "copy-$backend"
  p rm "$original"
  deny p run "$restored" -d --from "$save" --cpus 2
  p run "$restored" -d --from "image/$save"
  p inspect "$restored" | jq -e '.effective_online==false' >/dev/null
  p exec "$restored" cat /run/volatile | grep -qx ram
  p exec "$restored" cat /state | grep -qx disk
  p exec "$restored" sh -c 'echo changed >/state'
  p run "$sibling" -d --from "$save"
  p exec "$sibling" cat /state | grep -qx disk
  test "$(p exec "$sibling" hostname)" != "$(p exec "$restored" hostname)"
  test "$(p inspect "$sibling" | jq -r .ipv6_prefix)" != "$(p inspect "$restored" | jq -r .ipv6_prefix)"
  section "$backend – kernel panic and cold restart"
  check_guest_exit "$sibling" sh -c 'echo c >/proc/sysrq-trigger'
  p run -d --no-create "$sibling"
  p exec "$sibling" cat /state | grep -qx disk
  p stop "$sibling"
  p rm "$sibling"
}

prepare_attachment() {
  local restored=$2 save=save-$1
  p inspect "$restored" | jq -e '.effective_online==true' >/dev/null
  p rm "$save"
  p exec "$restored" sh -ec 'busybox dd if=/dev/urandom of=/junk bs=1M count=16 2>/dev/null; sync; busybox rm /junk; sync'
  # A forced power cut would skip the application's final write.
  p exec "$restored" sh -c 'trap "echo saved >/shutdown; exit 0" TERM; touch /run/ready; sleep 60' >/dev/null 2>&1 &
  local writer=$!
  eventually p exec "$restored" busybox test -e /run/ready
  p stop "$restored"
  wait "$writer" || :
  vm_stopped "$restored"
  section "$1 – trim while stopped"
  local before after
  before=$(p inspect "$restored")
  after=$(p disk trim "$restored")
  test "$(jq .disk_bytes <<<"$after")" -lt "$(jq .disk_bytes <<<"$before")"
  test "$(jq -Sc 'del(.disk_bytes)' <<<"$after")" = "$(jq -Sc 'del(.disk_bytes)' <<<"$before")"
  vm_stopped "$restored"
}

# The attachment boots also exercise persistent restarts after snapshot deletion.
check_reboot() {
  p exec "$1" cat /shutdown | grep -qx saved
  p exec "$1" cat /state | grep -qx changed
  deny p exec "$1" cat /run/volatile
}

check_attachment() {
  local unit
  section "Disk attachment and recovery after VMM exit"
  deny p disk attach donor donor
  p disk attach receiver donor
  deny p disk trim donor
  deny p run -d --no-create donor
  deny p rm donor
  p run -d --no-create receiver
  check_reboot receiver
  p exec receiver sh -ec 'mount /dev/vdb /tmp; echo across >/tmp/check; umount /tmp'
  p stop receiver
  p disk detach receiver
  p rm receiver
  p run -d --no-create donor
  check_reboot donor
  p exec donor cat /check | grep -qx across
  p exec donor sh -c 'echo persisted >/written; sync'
  unit="pasiv-$(p inspect donor | jq -r .id).service"
  systemctl kill --signal=KILL "$unit"
  eventually vm_stopped donor
}

finish_donor() {
  p inspect donor | jq -e '.running==false' >/dev/null
  p run -d --no-create donor
  p exec donor cat /written | grep -qx persisted
  p stop donor
  p rm donor
}

foreground_running() {
  p inspect foreground 2>/dev/null | jq -e '.running' >/dev/null
}

systemd_checks() {
  local jobs=()
  check_raw
  start_job check_manager firecracker
  start_job check_manager cloud-hypervisor
  start_job check_export
  join_jobs
}

oci_checks() {
  local jobs=()
  start_job check_oci
  start_job p import secret "$fixture" --fs xfs
  join_jobs
  start_job check_policy
  start_job start_backend firecracker base ext4
  start_job start_backend cloud-hypervisor secret xfs
  start_job deny p run invalid-oci --uefi --from base
  start_job failed_launch
  join_jobs
  check_initrd
}

trap cleanup EXIT
boot
get_ca() { curl -fsS --unix-socket "$PASIV_RUN/api" http://localhost/v1/ca.crt; }
get_ca >"$tmp/ca.crt"
cmp "$tmp/ca.crt" "$PASIV_ROOT/ca/ca.crt"
test "$(stat -c %a "$PASIV_ROOT/ca/ca.key")" = 600
deny curl -fs --unix-socket "$PASIV_RUN/api" http://localhost/v1/ca.key
home=$(p ls scope --json | jq -er '.[] | select(.selected) | .name')
truncate -s 512 "$tmp/sector.raw"
size=$(stat -c %s "$raw")
start_job start_firmware
start_job systemd_checks
start_job oci_checks
join_jobs

check_relai_settings
check_relai_policy
section "TCP and UDP tunnels"
deny p --scope team tunnel original-firecracker 5353 --udp --stdio </dev/null
printf 'GET / HTTP/1.0\r\n\r\n' | p tunnel firmware 80 --stdio | grep '/10 scope global'
p inspect firmware | jq -e '.effective_online == false' >/dev/null
setpriv --reuid "$PASIV_LOCAL_UID" --regid "$PASIV_LOCAL_UID" --clear-groups \
  timeout 30 python3 - "$bin" original-firecracker <"$(dirname "$0")/tunnel.py"

p network scope relai
printf 'GET / HTTP/1.0\r\n\r\n' | p tunnel original-firecracker 8080 --stdio | grep tunnel-ok
start_job check_relai firecracker
start_job check_relai cloud-hypervisor
join_jobs
restart_broker
get_ca | cmp - "$tmp/ca.crt"

# Keep the modified restore from each backend for the attachment test.
start_job recover_firmware
start_job recover_backend firecracker donor
start_job recover_backend cloud-hypervisor receiver
join_jobs

p network scope online
start_job restart_firmware
start_job prepare_attachment firecracker donor
start_job prepare_attachment cloud-hypervisor receiver
join_jobs
start_job check_attachment
section "Foreground shutdown on broker exit"
p run foreground --from secret --memory 256 -- /bin/sleep 3600 </dev/null 2>"$tmp/client.log" &
client=$!
eventually foreground_running
p exec foreground cat /proc/mounts | grep -F '/dev/vda / xfs '
join_jobs
restart_broker
start_job finish_donor
wait "$client" || :
p inspect foreground | jq -e '.running == false' >/dev/null
p rm foreground
join_jobs
test "$(p ls vm --json)" = '[]'
echo "functional suite passed"

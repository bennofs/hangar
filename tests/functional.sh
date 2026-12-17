#!/usr/bin/env bash
# Run as root on a dedicated systemd host with KVM and reflink storage.
set -euo pipefail

# Read the scenarios in order. Each expectation is followed by the commands
# that check it. Host setup, probes and parallel scheduling are at the end.

# Basic VM lifecycle --------------------------------------------------------

basic_lifecycle() {
  expect "An OCI image keeps its command and defaults to an offline Firecracker VM"
  pasiv import base "$fixture"
  pasiv inspect image/base | jq -e '.restore | (.online | not) and (.initrd | not) and .memory == 512 and
      .cpus == 1 and .backend == "Firecracker" and .command == ["/bin/sleep","3600"]' >/dev/null

  expect "A new VM appears in the list and runs commands"
  pasiv run example -d --from base
  pasiv ls vm | grep -E '^vm/example +running'
  pasiv exec example sh -c 'echo hello >/message'
  pasiv exec example cat /message | grep -qx hello

  expect "Stopping and restarting the VM preserves its files"
  pasiv stop example
  vm_stopped example
  pasiv run example -d --no-create
  pasiv exec example cat /message | grep -qx hello

  expect "Removing the stopped VM leaves its source image available"
  pasiv stop example
  pasiv rm example
  deny pasiv inspect example
  pasiv inspect image/base >/dev/null
}

# Image formats and exports -------------------------------------------------

export_default_image() {
  expect "The default export is a sparse 1 TiB ext4 disk and cannot overwrite a file"
  pasiv export base "$tmp/export"
  test "$(stat -c %s "$tmp/export")" = 1099511627776
  test "$(stat -c %b "$tmp/export")" -lt 2097152
  test "$(od -An -tx2 -j1080 -N2 "$tmp/export" | tr -d ' ')" = ef53
  deny pasiv export base "$tmp/export"
}

import_xfs() {
  expect "The same OCI archive can also be imported as XFS"
  pasiv import secret "$fixture" --fs xfs
}

import_raw_disk() {
  local hash digest
  expect "A raw import reports the supplied SHA-256 digest"
  hash=$(sha256sum "$raw")
  digest=sha256:${hash%% *}
  pasiv import system "$raw" --raw --digest "$digest" | jq -e --arg d "$digest" '.digest == $d' >/dev/null
  pasiv ls image --json | jq -e 'any(.[]; .name == "system" and .raw and .fs == null)' >/dev/null
}

export_raw_disk() {
  expect "Exporting the raw image reproduces every byte"
  pasiv export system "$tmp/export.raw"
  cmp "$raw" "$tmp/export.raw"
}

# Scopes, sharing and defaults ----------------------------------------------

create_team() {
  expect "A new team can change its network policy independently"
  deny pasiv scope global
  deny pasiv scope missing --join
  pasiv scope team
  deny pasiv scope team
  pasiv ls | grep '^scope/team '
  pasiv ls scope --json | jq -e 'any(.[]; .name == "global") and all(.kind == "scope")' >/dev/null
  pasiv network scope/team relai
  pasiv ls scope --json | jq -e 'any(.[]; .name == "team" and .relai)' >/dev/null
  pasiv --scope team network scope online
}

check_image_sharing() {
  local private key
  private=$(pasiv ls image --json | jq -er '.[] | select(.name == "secret") | .id')
  pasiv ls image --json | jq -e 'any(.[]; .name == "base" and .fs == "ext4") and
                        any(.[]; .name == "secret" and .fs == "xfs")' >/dev/null
  expect "A team key cannot administer the scope or read private images by name or ID"
  deny as_key invalid ls
  key=$(pasiv --scope team key create)
  deny as_key "$key" key create
  deny as_key "$key" network scope relai
  deny as_key "$key" import bad "$fixture" --public
  deny as_key "$key" export "$private" "$tmp/denied"
  deny as_key "$key" export secret "$tmp/denied"
  deny as_key "$key" cp stolen --from "$home/secret"
  deny as_key "$key" run stolen --from "$home/image/secret" -d
  deny as_key "$key" ls "$home"

  expect "An owner can share a copy that the team key can export but cannot delete"
  pasiv --scope team cp private-copy --from "$home/image/secret"
  pasiv ls team --json | jq -e 'any(.[]; .name == "private-copy") and all(.kind != "scope")' >/dev/null
  pasiv ls scope/team | grep '^image/private-copy '
  deny pasiv inspect private-copy
  deny as_key "$key" rm private-copy
  PASIV_TOKEN="$key" pasiv export private-copy "$tmp/copied"
  test "$(head -c4 "$tmp/copied")" = XFSB
  pasiv --scope team rm private-copy

  expect "A team without a local default falls back to the public default"
  deny pasiv --scope team run no-default -d
  pasiv cp default --from base --public
  PASIV_TOKEN="$key" pasiv cp local --from global/default
  pasiv --scope team rm local
  PASIV_TOKEN="$key" pasiv run fallback -- sh -ec 'test -f /.pasiv.json'
  pasiv --scope team rm fallback

  expect "Revoking a key prevents further access"
  pasiv --scope team key revoke "$(pasiv --scope team key ls | jq -r '.[0]')"
  deny as_key "$key" ls
}

# Running guests on both backends -------------------------------------------

boot_managed_guest() {
  local backend=$1 image=$2 fs=$3 original=original-$1 id pid addr6
  expect "$backend boots the $fs image"
  id=$(pasiv run "$original" -d --from "$image" --memory 256 --max-memory 384 --backend "$backend")
  pasiv exec "$original" cat /proc/mounts | grep -F "/dev/vda / $fs "

  local status=0
  expect "$backend forwards stdin and the guest exit status to the client"
  printf 'stream' | pasiv exec "$original" cat | grep -qx stream
  pasiv exec "$original" sh -c 'exit 37' || status=$?
  test "$status" -eq 37

  expect "Other scopes cannot inspect, stop or kill the $backend VM"
  pid=$(systemctl show -p MainPID --value "pasiv-$id.service")
  check_vmm_isolation "$pid"
  deny pasiv --scope team inspect "$id"
  deny pasiv --scope team stop "$id"
  deny pasiv --scope team kill "$id"
  deny pasiv disk attach "$original" "$original"
  addr6=$(pasiv inspect "$original" | jq -r '.addresses[2]')
  pasiv exec "$original" busybox ip -6 addr show dev eth0 | grep -F "$addr6/64"

  expect "$backend allows live memory changes but rejects a second start or deletion"
  deny pasiv run -d --no-create "$original"
  deny pasiv rm "$original"
  deny pasiv resize "$original" 8 --balloon
  pasiv resize "$original" 320
  eventually memory_is "$original" 320
  pasiv resize "$original" 256
  eventually memory_is "$original" 256
  printf '%s\n' "$pid" >"$PASIV_RUN/$backend-pid"
}

# Booting raw disks with systemd and UEFI -----------------------------------

check_systemd_shutdown_and_reboot() {
  local manager=manager-$1

  expect "$1 boots the raw disk with systemd as PID 1 and starts its service"
  pasiv run "$manager" -f system --backend "$1" -d --initrd --memory 512
  pasiv stop "$manager"
  pasiv run "$manager" -t --systemd
  pasiv inspect "$manager" | jq -e --argjson n "$size" '.disk_capacity_bytes == $n and .job.init and (.job.tty | not)' >/dev/null
  pasiv exec "$manager" /bin/busybox cat /proc/1/comm | grep -qx systemd
  eventually pasiv exec "$manager" /bin/busybox test -e /run/started
  # Container shutdown can lose dirty pages on a real VM disk.
  pasiv exec "$manager" /bin/busybox test ! -e /run/systemd/container

  expect "$1 reaches the poweroff target and keeps the last write across restart"
  pasiv exec "$manager" /bin/sh -c 'echo persisted >/last-write'
  pasiv stop "$manager" --timeout 10
  vm_stopped "$manager"
  pasiv run -d --no-create "$manager"
  pasiv exec "$manager" /bin/busybox test -e /poweroff-requested
  pasiv exec "$manager" /bin/busybox cat /last-write | grep -qx persisted

  expect "$1 starts the service again after a guest reboot"
  check_guest_reboot "$manager" -f
  eventually pasiv exec "$manager" /bin/busybox test -e /run/started

  expect "$1 can switch from systemd to an interactive shell and direct Linux boot"
  # Give this raw disk the same default shell as an imported container.
  pasiv exec "$manager" /bin/sh -c 'echo "{\"args\":[\"/bin/sh\"]}" >/.pasiv.json'
  check_guest_exit "$manager" /bin/busybox poweroff -f
  printf '%s\n' 'test -t 0 && echo direct-$((1+2))' exit | pasiv run "$manager" -t | grep direct-3
  eventually vm_stopped "$manager"
  pasiv run "$manager" --linux -d
  pasiv inspect "$manager" | jq -e '(.job.init or .initrd or .uefi) | not' >/dev/null
  pasiv stop "$manager"
  pasiv rm "$manager"
}

boot_agentless_guest() {
  local id ns info addr prefix
  expect "UEFI requires compatible boot options and plain UEFI runs without a TPM"
  pasiv import efi "$efi" --raw
  deny pasiv run invalid --uefi --from efi --backend firecracker
  deny pasiv run invalid --uefi --from efi --systemd
  deny pasiv run invalid --uefi --from efi -- /bin/sh
  deny pasiv run invalid --windows --from efi --backend firecracker
  deny pasiv run invalid --windows --from efi --initrd
  id=$(pasiv run plain --uefi --from efi --relai)
  pasiv inspect plain | jq -e '.running and (.windows | not)' >/dev/null
  test ! -e "$PASIV_ROOT/$id/tpm-state"
  deny systemctl is-active --quiet "pasiv-tpm-$id.service"
  pasiv kill plain
  pasiv rm plain
  if [[ $(uname -m) == x86_64 ]]; then
    id=$(pasiv run firmware --windows --from efi --relai --cpus 1 --memory 512MiB)
    pasiv inspect firmware | jq -e '.windows and .cpus == 1 and .memory == 512' >/dev/null
  else
    deny pasiv run invalid --windows --from efi
    id=$(pasiv run firmware --uefi --from efi --relai)
  fi

  expect "The agentless guest receives IPv4 and IPv6 addresses and default routes"
  ns=pv${id:0:12}
  info=$(pasiv inspect firmware)
  jq -e '.uefi and .running and .detached and (.effective_online | not) and .backend == "CloudHypervisor"' <<<"$info" >/dev/null
  addr=$(jq -r '.addresses[0]' <<<"$info")
  prefix=$(jq -r .ipv6_prefix <<<"$info")
  # The host reaches the guest even though Relai owns its uplink address.
  eventually curl --noproxy '*' -fs --max-time 1 "http://$addr/" -o "$tmp/routes"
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

# Initrd tools, blank disks and shutdown timeouts ---------------------------

check_certificate() {
  expect "Clients can download the broker certificate but cannot read its private key"
  get_ca >"$tmp/ca.crt"
  cmp "$tmp/ca.crt" "$PASIV_ROOT/ca/ca.crt"
  test "$(stat -c %a "$PASIV_ROOT/ca/ca.key")" = 600
  deny curl -fs --unix-socket "$PASIV_RUN/api" http://localhost/v1/ca.key
}

check_initrd() {
  expect "An initrd guest can use the broker CA and build with Nix on a blank disk"
  deny pasiv run debug --blank 512
  deny pasiv run debug --initrd --blank 1GiB --from base
  deny pasiv run debug --initrd --blank 513
  cat >"$tmp/fetch.toml" <<'EOF'
[dns]
"packages.test" = ["192.0.2.10"]
[[fetch]]
mode = "pass"
rule = "GET https://packages.test/allowed"
EOF
  pasiv run debug --initrd --blank 1GiB --relai-config "$tmp/fetch.toml" -- sh -ec '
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

  expect "A failed trim leaves a stopped VM whose blank disk can still be copied and booted"
  # A failed trim must leave the blank disk and the VM available.
  deny pasiv disk trim debug
  vm_stopped debug
  deny systemctl is-active --quiet "pasiv-$(pasiv inspect debug | jq -r .id).service"
  deny pasiv cp stopped --from debug --memory
  pasiv cp image/blank --from vm/debug
  pasiv ls | grep -E '^image/blank +frozen'
  test "$(pasiv ls | awk -F/ 'NR > 1 {print $1}' | uniq)" = $'scope\nimage\nvm'
  pasiv ls vm | grep -E '^vm/debug +stopped'
  pasiv ls --json | jq -e 'any(.[]; .name == "debug" and .kind == "vm") and
                       any(.[]; .name == "blank" and .state == "frozen")' >/dev/null
  deny pasiv run blank
  deny pasiv run image/blank
  deny pasiv cp debug --from debug
  pasiv inspect image/blank | jq -e '.restore.initrd and (.memory_snapshot | not) and .disk_capacity_bytes == 1073741824' >/dev/null
  pasiv rm debug
  deny pasiv run debug --from blank --initrd --uefi
  deny pasiv run debug --from blank --initrd --systemd
  printf '%s\n' 'test -b /dev/vda && test -x /init && echo ready' |
    pasiv run debug --from blank --initrd | grep -qx ready
  pasiv rm debug
  pasiv rm image/blank

  expect "An initrd shell can mount the guest disk manually"
  pasiv run debug --backend cloud-hypervisor --from base --initrd -- sleep 60 </dev/null 2>"$tmp/debug.log" &
  local foreground=$!
  eventually pasiv exec debug test -x /init 2>/dev/null
  pasiv exec debug sh -ec '
    if grep -q /dev/vda /proc/mounts; then exit 1; fi
    mount -t ext4 /dev/vda /mnt
    test -x /mnt/bin/sh
    umount /mnt
  '
  expect "A timed-out stop leaves the guest accessible and kill can finish a pending stop"
  # The foreground sleep exits on SIGTERM, but this application needs longer.
  # The foreground session ending must not force the rest of the VM off.
  pasiv exec debug sh -c 'trap "touch /run/requested" TERM; touch /run/ready; while :; do sleep .1; done' >/dev/null 2>&1 &
  local blocker=$!
  eventually pasiv exec debug test -e /run/ready
  deny pasiv stop debug --timeout 1
  wait "$foreground" || :
  pasiv exec debug test -e /run/requested
  pasiv exec debug rm /run/requested
  pasiv stop debug &
  local pending=$!
  eventually pasiv exec debug test -e /run/requested
  pasiv kill debug
  wait "$pending"
  wait "$blocker" || :
  vm_stopped debug
  pasiv run -d --no-create debug
  pasiv exec debug test -x /init
  pasiv stop debug
  pasiv disk trim debug | jq -e '.initrd and (.running | not)' >/dev/null

  expect "A disk copy retains the initrd boot mode and backend across scopes"
  pasiv cp from-debug --from debug --fresh
  pasiv rm debug
  pasiv run restored-debug -d --from from-debug
  pasiv inspect restored-debug | jq -e '.initrd and .backend == "CloudHypervisor"' >/dev/null
  pasiv stop restored-debug
  pasiv rm restored-debug
  pasiv --scope team run from-disk --from "$home/from-debug" -- sh -ec 'test -x /init'
  pasiv --scope team inspect from-disk | jq -e '.initrd and .backend == "CloudHypervisor"' >/dev/null
  pasiv --scope team rm from-disk
  pasiv rm from-debug
  deny pasiv export from-debug "$tmp/missing"
}

# Tunnels and live network policies -----------------------------------------

check_relai_settings() (
  set -e
  expect "Relai preserves custom settings and rejects invalid changes"
  local vm=relai-settings id service pid logs capture bad
  printf '# saved settings\n[limits]\nflows=128' >"$tmp/settings"
  id=$(pasiv run "$vm" --initrd --blank 512MiB -d --relai-settings "$tmp/settings" -- sleep 3600)
  service="pasiv-relai-pv${id:0:12}.service"
  pid=$(systemctl show -p MainPID --value "$service")
  check_relai_privileges "$pid"
  pasiv relai get "$vm" | jq -e '.effective | .limits.flows == 128 and .log.budget == 8388608 and (.pcap.enabled | not)' >/dev/null
  pasiv relai get "$vm" --raw | cmp - "$tmp/settings"
  for bad in 'ipv4="10.0.2.3"' 'log.directory="other"' 'pcap.directory="/tmp"' 'limits.flows=0' 'pcap.unknown=true'; do
    echo "$bad" >"$tmp/bad-settings"
    deny pasiv relai set "$vm" "$tmp/bad-settings"
  done
  pasiv relai usage "$vm" | jq -e '.settings.limits.flows == 128 and .log.used_bytes >= 0' >/dev/null

  expect "Live logs and packet captures record blocked requests after a settings change"
  pasiv relai logs "$vm" --follow > "$tmp/live.log" &
  logs=$!
  pasiv relai pcap "$vm" --follow > "$tmp/live.pcap" &
  capture=$!
  printf '[limits]\nflows=64\n[log]\nbudget=4194304\n[pcap]\nenabled=true\n' >"$tmp/settings"
  pasiv relai set "$vm" - <"$tmp/settings" >/dev/null
  pasiv relai get "$vm" --raw | cmp - "$tmp/settings"
  applied() { pasiv relai usage "$vm" | jq -e '.settings.limits.flows == 64 and .log.budget == 4194304 and .pcap.enabled' >/dev/null; }
  eventually applied
  deny pasiv exec "$vm" curl --max-time 1 http://192.0.2.123/
  eventually grep -q 192.0.2.123 "$tmp/live.log"
  eventually test -s "$tmp/live.pcap"
  deny pasiv exec "$vm" curl --max-time 1 http://192.0.2.124/
  eventually grep -q 192.0.2.124 "$tmp/live.log"
  pasiv relai logs "$vm" | grep 192.0.2.123 >/dev/null
  pasiv relai usage "$vm" | jq -e '.log.used_bytes > 0 and .pcap.used_bytes > 0 and .log.disk_bytes > 0 and .pcap.disk_bytes > 0' >/dev/null
  pasiv relai pcap "$vm" > "$tmp/retained.pcap"
  test "$(od -An -tx1 -N4 "$tmp/retained.pcap" | tr -d ' ')" = 0a0d0d0a

  expect "Resetting settings stops capture and keeps the recorded packets"
  pasiv relai set "$vm" /dev/null >/dev/null
  reset_settings() { pasiv relai usage "$vm" | jq -e '(.pcap.enabled | not) and .pcap.used_bytes > 0 and .log.budget == 8388608' >/dev/null; }
  eventually reset_settings
  pasiv relai pcap "$vm" > "$tmp/sealed.pcap"
  test -s "$tmp/sealed.pcap"
  test "$pid" = "$(systemctl show -p MainPID --value "$service")"
  pasiv kill "$vm"
  wait "$logs" "$capture"
  pasiv relai get "$vm" | jq -e '.settings == ""' >/dev/null
  pasiv relai get "$vm" --raw | cmp - /dev/null
  deny pasiv relai usage "$vm"

  expect "Relai retains logs and packets across a restart with capture disabled"
  # Exercise a change of dynamic service UID even if systemd reuses it.
  chown -R root:root "$PASIV_ROOT/$id"/relai-{logs,pcap}
  pasiv run "$vm" -d --no-create
  pasiv relai logs "$vm" | grep 192.0.2.123 >/dev/null
  pasiv relai pcap "$vm" | cmp - "$tmp/sealed.pcap"
  reset_settings
  pasiv kill "$vm"
  pasiv relai set "$vm" "$tmp/settings" >/dev/null
  pasiv relai get "$vm" | jq -e '.effective.pcap.enabled' >/dev/null
  pasiv rm "$vm"
)

check_relai_policy() (
  set -e
  expect "Switching an offline VM online lets it reach a routed web server"
  local vm=original-firecracker ns=relai-$$ link=rp$$ endpoint host key
  start_http_servers
  fetch() { pasiv exec "$vm" busybox wget -T 2 -O - "http://$1:8091/"; }
  pasiv inspect "$vm" | jq -e '(.online | not) and .relai_config == ""' >/dev/null
  deny fetch 192.0.2.10
  local iface guest
  iface=pv$(pasiv inspect "$vm" | jq -r '.id[:12]')
  guest=$(pasiv inspect "$vm" | jq -r '.addresses[0]')
  ip -4 route get "$guest" | grep -F "dev $iface "
  ip -n "$iface" -4 route get 192.0.2.10 | grep -F "dev uplink src $guest "
  pasiv network "$vm" online
  test -z "$(ip -n "$iface" -4 addr show dev uplink)"
  eventually fetch 192.0.2.10 | grep -qx allowed

  expect "A key can grant VM access to the routed server but cannot expose a host service"
  key=$(pasiv key create)
  deny as_key "$key" network scope relai --config "$tmp/allow"
  PASIV_TOKEN="$key" pasiv network "$vm" relai --config "$tmp/allow"
  eventually fetch 192.0.2.10 | grep -qx allowed
  deny fetch 192.0.2.9
  echo 'ca_key = "/tmp/key"' >"$tmp/bad"
  deny pasiv network "$vm" relai --config "$tmp/bad"
  echo 'inbound = [42]' >"$tmp/bad"
  deny pasiv network "$vm" relai --config "$tmp/bad"
  echo '[[rules]]' >"$tmp/bad"
  deny pasiv network scope relai --config "$tmp/bad"
  sed '/mode=/d' "$tmp/allow" >"$tmp/bad"
  deny pasiv network "$vm" relai --config "$tmp/bad"

  expect "A restrictive scope blocks traffic even when the VM allows it"
  pasiv network scope relai
  sleep .3
  deny fetch 192.0.2.10
  sed 's/mode="pass"/mode="hook"\nhook_token="test-provider"/' "$tmp/allow" >"$tmp/hook"
  pasiv network "$vm" relai --config "$tmp/hook"
  sleep .3
  test ! -e "/run/netns/ps${iface:2}"
  eventually ip netns exec "$iface" python3 -c '
import socket, sys
with socket.create_connection((sys.argv[1], 1094), timeout=2) as s:
    s.sendall(bytes.fromhex("08675265c1708253869839ee6754d92f") + b"CLAIM test-provider\n")
    assert s.recv(3, socket.MSG_WAITALL) == b"OK\n"
' "$(pasiv inspect "$vm" | jq -r '.addresses[1]')"
  deny fetch 192.0.2.10
  pasiv network "$vm" relai --config "$tmp/allow"
  pasiv network "$vm" online
  sleep .3
  deny fetch 192.0.2.10

  expect "Both guests see scope changes and traffic requires permission from both policies"
  # Both running services must see one file, including after atomic replacement.
  scope_file() {
    local id pid
    id=$(pasiv inspect "$1" | jq -er .id)
    pid=$(systemctl show -p MainPID --value "pasiv-relai-pv${id:0:12}.service")
    echo "/proc/$pid/cwd/scope/policy.toml"
  }
  local first second
  first=$(scope_file "$vm")
  second=$(scope_file original-cloud-hypervisor)
  test "$first" -ef "$second"
  cmp /dev/null "$first"
  pasiv network scope relai --config "$tmp/allow"
  test "$first" -ef "$second"
  cmp "$tmp/allow" "$second"
  sleep .3
  eventually fetch 192.0.2.10 | grep -qx allowed
  pasiv network "$vm" relai
  eventually fetch 192.0.2.10 | grep -qx allowed
  pasiv network "$vm" relai --config /dev/null
  sleep .3
  deny fetch 192.0.2.10
  pasiv network scope relai --config /dev/null
  pasiv network scope online
  pasiv key revoke "$(pasiv key ls | jq -r '.[0]')"
)

check_tunnels() {
  expect "TCP and UDP tunnels carry traffic within the permitted scope"
  deny pasiv --scope team tunnel original-firecracker 5353 --udp --stdio </dev/null
  printf 'GET / HTTP/1.0\r\n\r\n' | pasiv tunnel firmware 80 --stdio | grep '/10 scope global'
  pasiv inspect firmware | jq -e '.effective_online == false' >/dev/null
  setpriv --reuid "$PASIV_LOCAL_UID" --regid "$PASIV_LOCAL_UID" --clear-groups \
    timeout 30 python3 - "$bin" original-firecracker <"$(dirname "$0")/tunnel.py"
}

restrict_scope() {
  expect "Restricting the scope leaves the HTTP tunnel available"
  pasiv network scope relai
  printf 'GET / HTTP/1.0\r\n\r\n' | pasiv tunnel original-firecracker 8080 --stdio | grep tunnel-ok
}

check_restricted_guest_access() {
  local backend=$1 original=original-$1
  expect "$backend respects the scope restriction even when the VM requests online access"
  pasiv network "$original" online
  pasiv inspect "$original" | jq -e '.effective_online==false' >/dev/null
  pasiv exec "$original" busybox ip -4 route show | grep -F 'default via 10.192.0.1 '
  pasiv exec "$original" busybox ip -6 route show | grep -F 'default via fe80::1 '
  if [[ $backend == firecracker ]]; then
    printf 'GET / HTTP/1.0\r\n\r\n' | pasiv tunnel "$original" 8080 --stdio | grep tunnel-ok
  fi
  # Relai answers neighbor discovery, but an empty scope denies ICMP echo.
  local gw6
  gw6=$(pasiv inspect "$original" | jq -r '.addresses[3]')
  deny pasiv exec "$original" busybox ping -6 -I eth0 -c 1 -W 1 "$gw6"
  pasiv exec "$original" busybox ip -6 neigh show | grep -F "$gw6 " | grep 'lladdr'
}

# Invalid inputs and failed launches ----------------------------------------

reject_invalid_images() {
  expect "Invalid digests, filesystems and boot modes are rejected"
  deny pasiv import broken "$fixture" --digest sha256:0000
  deny pasiv import invalid "$fixture" --fs unknown
  deny pasiv import invalid "$raw" --raw --fs xfs
  deny pasiv run invalid-oci --uefi --from base
  deny pasiv import invalid docker://example.org/base --raw
  deny pasiv import invalid "$raw" --raw --client-pull
  deny pasiv import invalid "$tmp/sector.raw" --raw --digest sha256:0000
}

delete_identical_images() {
  local old sector_digest
  expect "Identical imports require deletion by ID until the digest is unique"
  old=$(pasiv import disposable "$tmp/sector.raw" --raw --public | jq -er .id)
  pasiv --scope global inspect "$old" | jq -e '.public' >/dev/null
  sector_digest=$(pasiv --scope global import disposable "$tmp/sector.raw" --raw | jq -er .digest)
  deny pasiv --scope global rm "$sector_digest"
  pasiv --scope global rm "$old"
  test ! -e "$PASIV_ROOT/$old"
  deny pasiv --scope global rm "$old"
  pasiv --scope global rm "$sector_digest"
  deny pasiv --scope global export disposable "$tmp/deleted"
}

retry_failed_launch() {
  expect "A missing command leaves no VM behind"
  deny pasiv run missing -d --from base --memory 256 -- /nothing-here
  deny pasiv inspect missing

  expect "A failed restart preserves the previous settings and files for a retry"
  pasiv run retry -d --from base -- sh -c 'touch /saved; exec sleep 3600'
  eventually pasiv exec retry busybox test -e /saved
  pasiv stop retry
  if pasiv run retry -t --systemd 2>"$tmp/missing-systemd"; then exit 1; fi
  grep -q 'systemd is missing from the guest disk' "$tmp/missing-systemd"
  pasiv inspect retry | jq -e '(.running or .job.init or .job.tty) | not' >/dev/null
  pasiv run retry -t -- sh -ec 'test -t 0 && test -e /saved'
  eventually vm_stopped retry
  pasiv rm retry
}

# Broker recovery, snapshots and independent restores -----------------------

recover_broker() {
  # Compare these markers after recovery, a reboot and a snapshot restore.
  local vm
  for vm in original-firecracker original-cloud-hypervisor; do
    pasiv exec "$vm" sh -c 'echo disk >/state; echo ram >/run/volatile'
  done
  restart_broker
  expect "Clients can still trust the same certificate"
  get_ca | cmp - "$tmp/ca.crt"
}

recover_and_restore_guest() {
  local backend=$1 original=original-$1 save=save-$1 restored=$2 sibling=sibling-$1
  local id pid before after

  expect "$backend is still running with its in-memory data after broker recovery"
  id=$(pasiv inspect "$original" | jq -er .id)
  deny pasiv --scope team inspect "$original"
  pid=$(<"$PASIV_RUN/$backend-pid")
  test "$(systemctl show -p MainPID --value "pasiv-$id.service")" = "$pid"
  pasiv inspect "$original" | jq -e '.running and (.effective_online == false)' >/dev/null
  pasiv exec "$original" cat /run/volatile | grep -qx ram

  expect "$backend reclaims space from deleted files while running"
  pasiv exec "$original" sh -c 'busybox dd if=/dev/urandom of=/junk bs=1M count=8 2>/dev/null; sync; busybox rm /junk; sync'
  before=$(pasiv inspect "$original" | jq .disk_bytes)
  after=$(pasiv disk trim "$original" | jq .disk_bytes)
  test "$after" -lt "$before"
  pasiv metrics "$original" | jq -e '.smaps_kib and .timestamp' >/dev/null

  expect "A $backend snapshot can be copied, exported and resumed in another scope"
  pasiv cp "$save" --from "$original"
  pasiv exec "$original" cat /run/volatile | grep -qx ram
  pasiv inspect "$save" | jq -e --arg b "${backend/-/}" '.memory_snapshot and (.restore.backend | ascii_downcase) == $b' >/dev/null
  pasiv ls image --json | jq -e --arg n "$save" 'any(.[]; .name == $n and .memory_snapshot)' >/dev/null
  deny pasiv --scope team inspect "$save"
  local copied out="$tmp/export-$backend"
  copied=$(pasiv --scope team cp "$save" --from "$home/image/$save")
  pasiv --scope team inspect "$save" | jq -e '.memory_snapshot and .scope == "team"' >/dev/null
  pasiv --scope team export "$save" "$out"
  jq -e --arg id "$copied" '.resume and .id == $id' "$out/settings.json" >/dev/null
  test "$(stat -c %s "$out/disk")" = "$(stat -c %s "$PASIV_ROOT/$copied/disk")"
  diff -r "$PASIV_ROOT/$copied/state" "$out/state"
  deny pasiv --scope team export "$save" "$out"
  pasiv --scope team run "$sibling" -d --from "$save" --relai
  pasiv --scope team exec "$sibling" cat /run/volatile | grep -qx ram
  deny pasiv inspect "$sibling"
  pasiv --scope team stop "$sibling"
  pasiv --scope team rm "$sibling"
  pasiv --scope team rm "$save"

  if [[ $backend == firecracker ]]; then
    expect "A fresh boot from the team default keeps disk contents and discards memory"
    pasiv --scope team cp default --from "$home/vm/$original"
    pasiv --scope team run fresh --fresh --relai -- sh -ec 'test ! -e /run/volatile && cat /state' | grep -qx disk
    pasiv --scope team rm fresh
    pasiv --scope team rm default
  fi

  expect "$backend keeps files but loses volatile data on guest reboot"
  check_guest_reboot "$original"
  pasiv exec "$original" cat /state | grep -qx disk
  deny pasiv exec "$original" cat /run/volatile
  pasiv inspect "$original" | jq -e --arg id "$id" '.id == $id and .effective_online == false' >/dev/null
  check_guest_exit "$original" busybox poweroff
  pasiv --scope team run "copy-$backend" --from "$home/$original" --relai -- cat /state | grep -qx disk
  pasiv --scope team rm "copy-$backend"
  pasiv rm "$original"

  expect "Two $backend restores recover memory and have independent disks and network identities"
  deny pasiv run "$restored" -d --from "$save" --cpus 2
  pasiv run "$restored" -d --from "image/$save"
  pasiv inspect "$restored" | jq -e '.effective_online==false' >/dev/null
  pasiv exec "$restored" cat /run/volatile | grep -qx ram
  pasiv exec "$restored" cat /state | grep -qx disk
  pasiv exec "$restored" sh -c 'echo changed >/state'
  pasiv run "$sibling" -d --from "$save"
  pasiv exec "$sibling" cat /run/volatile | grep -qx ram
  pasiv exec "$sibling" cat /state | grep -qx disk
  test "$(pasiv exec "$sibling" hostname)" != "$(pasiv exec "$restored" hostname)"
  test "$(pasiv inspect "$sibling" | jq -r .ipv6_prefix)" != "$(pasiv inspect "$restored" | jq -r .ipv6_prefix)"

  expect "$backend can restart from disk after a kernel panic"
  check_guest_exit "$sibling" sh -c 'echo c >/proc/sysrq-trigger'
  pasiv run -d --no-create "$sibling"
  pasiv exec "$sibling" cat /state | grep -qx disk
  pasiv stop "$sibling"
  pasiv rm "$sibling"
}

recover_and_copy_uefi_disk() {
  local id copy copy_id addr info
  id=$(<"$PASIV_RUN/firmware-id")
  expect "An agentless guest survives broker recovery but rejects exec, live trim and memory snapshots"
  pasiv inspect firmware | jq -e '.running and (.effective_online | not)' >/dev/null
  systemctl is-active --quiet "pasiv-relai-pv${id:0:12}.service"
  if [[ $(uname -m) == x86_64 ]]; then
    test "$(systemctl show -p MainPID --value "pasiv-tpm-$id.service")" = "$(<"$PASIV_RUN/tpm-pid")"
  fi
  pasiv network firmware online
  pasiv metrics firmware >/dev/null
  deny pasiv exec firmware echo
  deny pasiv disk trim firmware
  deny pasiv cp unsupported --from firmware --memory

  expect "A live disk copy and a fresh fork both boot with the original guest’s marker"
  pasiv cp live-efi --from firmware
  pasiv run restored-efi -d --from live-efi
  pasiv run forked-efi -d --from firmware --fresh
  for copy in restored-efi forked-efi; do
    info=$(pasiv inspect "$copy")
    jq -e '.uefi and .running' <<<"$info" >/dev/null
    copy_id=$(jq -er .id <<<"$info")
    addr=$(jq -er '.addresses[0]' <<<"$info")
    eventually ip netns exec "pv${copy_id:0:12}" curl --interface inject0 --noproxy '*' -fs --max-time 1 "http://$addr/" -o "$tmp/routes"
    check_firmware_devices "$copy_id"
    if [[ $(uname -m) == x86_64 ]]; then
      test ! "$PASIV_ROOT/$id/tpm-state" -ef "$PASIV_ROOT/$copy_id/tpm-state"
    fi
    grep -Fx prior-boot "$tmp/routes"
    pasiv kill "$copy"
    pasiv rm "$copy"
  done
  pasiv rm live-efi
  printf 'GET / HTTP/1.0\r\n\r\n' | pasiv tunnel firmware 80 --stdio | grep '/10 scope global'

  expect "The guest shuts down gracefully and trimming its disk preserves TPM state"
  pasiv stop firmware --timeout 10
  vm_stopped firmware
  local tpm="$PASIV_ROOT/$id/tpm-state"
  if [[ -e $tpm ]]; then cp "$tpm" "$PASIV_RUN/tpm-before"; fi
  pasiv disk trim firmware | jq -e '.uefi and (.running | not)' >/dev/null
  if [[ -e $PASIV_RUN/tpm-before ]]; then
    cmp "$PASIV_RUN/tpm-before" "$tpm"
  else
    test ! -e "$tpm"
  fi
  deny systemctl is-active --quiet "pasiv-tpm-$id.service"
  deny systemctl is-active --quiet "pasiv-dhcp-$id.service"
}

# Persistent writes and disk attachment across backends ---------------------

restart_uefi_guest_online() {
  local id prefix addr
  id=$(<"$PASIV_RUN/firmware-id")
  prefix=$(<"$PASIV_RUN/firmware-prefix")
  expect "Restarting online preserves the IPv6 prefix and restores both default routes"
  pasiv run -d --no-create firmware
  pasiv inspect firmware | jq -e --arg prefix "$prefix" '.uefi and .effective_online and .ipv6_prefix == $prefix' >/dev/null
  addr=$(pasiv inspect firmware | jq -r '.addresses[0]')
  eventually ip netns exec "pv${id:0:12}" curl --noproxy '*' -fs --max-time 1 "http://$addr/" -o "$tmp/routes"
  grep -F "$addr/10" "$tmp/routes"
  grep -F 'default via 10.192.0.1 ' "$tmp/routes"
  grep -F 'default via fe80::1 ' "$tmp/routes"
  check_firmware_devices "$id"
  if [[ $(uname -m) == x86_64 ]]; then
    deny grep -Fx -f "$PASIV_RUN/tpm-resets" "$tmp/routes"
  fi
  pasiv kill firmware
  vm_stopped firmware
  deny systemctl is-active --quiet "pasiv-tpm-$id.service"

  pasiv rm firmware
  test ! -e "$PASIV_ROOT/$id"
  deny systemctl is-active --quiet "pasiv-dhcp-$id.service"
}

stop_and_trim_restore() {
  local restored=$2 save=save-$1

  expect "The $1 restore follows the new network policy and outlives its snapshot"
  pasiv inspect "$restored" | jq -e '.effective_online==true' >/dev/null
  pasiv rm "$save"
  pasiv exec "$restored" sh -ec 'busybox dd if=/dev/urandom of=/junk bs=1M count=16 2>/dev/null; sync; busybox rm /junk; sync'
  # A forced power cut would skip the application's final write.
  pasiv exec "$restored" sh -c 'trap "echo saved >/shutdown; exit 0" TERM; touch /run/ready; sleep 60' >/dev/null 2>&1 &
  local writer=$!
  eventually pasiv exec "$restored" busybox test -e /run/ready
  pasiv stop "$restored"
  wait "$writer" || :
  vm_stopped "$restored"
  expect "Trimming the stopped $1 VM reduces only its allocated disk space"
  local before after
  before=$(pasiv inspect "$restored")
  after=$(pasiv disk trim "$restored")
  test "$(jq .disk_bytes <<<"$after")" -lt "$(jq .disk_bytes <<<"$before")"
  test "$(jq -Sc 'del(.disk_bytes)' <<<"$after")" = "$(jq -Sc 'del(.disk_bytes)' <<<"$before")"
  vm_stopped "$restored"
}

# The attachment boots also exercise persistent restarts after snapshot deletion.
check_persisted_writes() {
  pasiv exec "$1" cat /shutdown | grep -qx saved
  pasiv exec "$1" cat /state | grep -qx changed
  deny pasiv exec "$1" cat /run/volatile
}

share_disk() {
  expect "An attached disk cannot be trimmed, booted or deleted by its donor"
  deny pasiv disk attach donor donor
  pasiv disk attach receiver donor
  deny pasiv disk trim donor
  deny pasiv run -d --no-create donor
  deny pasiv rm donor

  expect "Both VMs retain their shutdown writes and the donor sees the receiver’s changes"
  pasiv run -d --no-create receiver
  check_persisted_writes receiver
  pasiv exec receiver sh -ec 'mount /dev/vdb /tmp; echo across >/tmp/check; umount /tmp'
  pasiv stop receiver
  pasiv disk detach receiver
  pasiv rm receiver
  pasiv run -d --no-create donor
  check_persisted_writes donor
  pasiv exec donor cat /check | grep -qx across
}

# VM process failure and foreground shutdown --------------------------------

crash_donor() {
  local unit
  expect "The donor stops when its VM process dies"
  pasiv exec donor sh -c 'echo persisted >/written; sync'
  unit="pasiv-$(pasiv inspect donor | jq -r .id).service"
  systemctl kill --signal=KILL "$unit"
  eventually vm_stopped donor
}

run_foreground() {
  expect "A foreground session runs from the XFS image"
  pasiv run foreground --from secret --memory 256 -- /bin/sleep 3600 </dev/null 2>"$tmp/client.log" &
  client=$!
  eventually foreground_running
  pasiv exec foreground cat /proc/mounts | grep -F '/dev/vda / xfs '
}

foreground_running() {
  pasiv inspect foreground 2>/dev/null | jq -e '.running' >/dev/null
}

restart_donor() {
  expect "Restarting the donor recovers its last synced write"
  pasiv inspect donor | jq -e '.running==false' >/dev/null
  pasiv run -d --no-create donor
  pasiv exec donor cat /written | grep -qx persisted
  pasiv stop donor
  pasiv rm donor
}

check_foreground_exit() {
  expect "The foreground client exits and its VM stops when the broker dies"
  wait "$client" || :
  pasiv inspect foreground | jq -e '.running == false' >/dev/null
  pasiv rm foreground
}

check_cleanup() {
  expect "No VMs remain"
  test "$(pasiv ls vm --json)" = '[]'
}

# Guest and host probes -----------------------------------------------------

memory_is() {
  pasiv metrics "$1" | jq -e --argjson mib "$2" '
    .target_mib == $mib and .actual_bytes == ($mib * 1024 * 1024)
  ' >/dev/null
}

check_vmm_isolation() {
  local pid=$1
  grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status"
  grep -Eq '^Seccomp:[[:space:]]+2$' "/proc/$pid/status"
  grep -Eq '^CapBnd:[[:space:]]+0+$' "/proc/$pid/status"
  test "$(stat -c %u "/proc/$pid")" -ne 0
  test ! -e "/proc/$pid/root/etc/shadow"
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

check_relai_privileges() {
  local pid=$1 child field
  # Network administration ends before the worker starts Relai.
  child=$(pgrep -P "$pid" -x relai)
  for field in CapInh CapPrm CapEff CapAmb; do
    grep -Eq "^$field:[[:space:]]+0+$" "/proc/$pid/status"
    grep -Eq "^$field:[[:space:]]+0+$" "/proc/$child/status"
  done
}

# The caller owns the namespace and both servers until its EXIT trap runs.
start_http_servers() {
  local address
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
  # Include a hostname to exercise background DNS refresh.
  printf '[[rules]]\nmode="pass"\nprotocol="tls"\nhost="example.org"\nport=443\n' >>"$tmp/allow"
}

vm_stopped() {
  pasiv inspect "$1" | jq -e '.running == false and .uid == 0 and .effective_online == false' >/dev/null
}

guest_transition() {
  local vm=$1 id
  shift
  id=$(pasiv inspect "$vm" | jq -er .id)
  # The guest can disappear before exec returns an exit status.
  if ! pasiv exec "$vm" "$@" 2>"$tmp/$id.err"; then
    grep -q 'guest session ended before reporting an exit status' "$tmp/$id.err" || {
      cat "$tmp/$id.err" >&2
      return 1
    }
  fi
}

boot_changed() {
  local current
  current=$(pasiv exec "$1" /bin/busybox cat /proc/sys/kernel/random/boot_id 2>/dev/null) &&
    [[ -n $current && $current != "$2" ]]
}

check_guest_reboot() {
  local vm=$1 before
  shift
  before=$(pasiv exec "$vm" /bin/busybox cat /proc/sys/kernel/random/boot_id)
  guest_transition "$vm" /bin/busybox reboot "$@"
  eventually boot_changed "$vm" "$before"
  pasiv inspect "$vm" | jq -e '.running' >/dev/null
}

check_guest_exit() {
  local vm=$1 id
  id=$(pasiv inspect "$vm" | jq -er .id)
  guest_transition "$@"
  eventually vm_stopped "$vm"
  test ! -e "/run/netns/pv${id:0:12}"
  deny systemctl is-active --quiet "pasiv-$id.service"
}

get_ca() { curl -fsS --unix-socket "$PASIV_RUN/api" http://localhost/v1/ca.crt; }

# Test harness --------------------------------------------------------------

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

# Keep CLI output for diagnostics. Report parallel scenarios in source order.
exec 3>&1 4>&2
section() { printf '\n== %s ==\n' "$1" >&3; }
expect() { printf '  %s\n' "$1" >&3; }
pasiv() { setpriv --reuid "$PASIV_LOCAL_UID" --regid "$PASIV_LOCAL_UID" --clear-groups "$bin" "$@"; }
as_key() {
  local token=$1
  shift
  env PASIV_TOKEN="$token" "$bin" "$@"
}
deny() {
  if "$@" >/dev/null 2>&1; then
    echo "Unexpected success at ${BASH_SOURCE[1]}:${BASH_LINENO[0]}" >&4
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

broker_ready() { pasiv ls >/dev/null 2>&1; }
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
  trap - ERR
  set +e
  join_jobs
  if (( status != 0 )); then
    tail -n 30 "$PASIV_RUN/commands" "$PASIV_RUN/log" >&4
  fi
  if [[ -f $PASIV_ROOT/catalog.sqlite ]]; then
    for vm in $(pasiv ls vm --json | jq -r '.[].id'); do pasiv kill "$vm"; done
  fi
  kill "$broker"
  wait "$broker"
  rm -rf "$PASIV_ROOT" "$PASIV_RUN" "$tmp"
}
# Join every worker, including after a sibling fails. Only the parent
# restarts the broker or changes shared network policy between batches.
jobs=()
start_job() {
  local report="$PASIV_RUN/$BASHPID-${#jobs[@]}.report"
  "$@" 3>"$report" &
  jobs+=("$!")
}
join_jobs() {
  local index pid rc=0
  for index in "${!jobs[@]}"; do
    pid=${jobs[index]}
    wait "$pid" || rc=$?
    cat "$PASIV_RUN/$BASHPID-$index.report" >&3
  done
  jobs=()
  return "$rc"
}

trap cleanup EXIT
exec >>"$PASIV_RUN/commands" 2>&1
# Background clients can exit nonzero during a successful shutdown. Only show
# their exit locations if the suite itself fails.
set -E
trap 'echo "Nonzero exit at ${BASH_SOURCE[0]}:$LINENO" >>"$PASIV_RUN/commands"' ERR
boot
home=$(pasiv ls scope --json | jq -er '.[] | select(.selected) | .name')
truncate -s 512 "$tmp/sector.raw"
size=$(stat -c %s "$raw")

# Run independent checks together and report them in reading order ----------

section "Basic VM lifecycle"
start_job import_xfs
start_job import_raw_disk
basic_lifecycle

section "Image formats and exports"
export_default_image
join_jobs
export_raw_disk

section "Scopes, sharing and defaults"
create_team
start_job boot_managed_guest firecracker base ext4
start_job boot_managed_guest cloud-hypervisor secret xfs
check_image_sharing

section "Running guests on both backends"
join_jobs

section "Boot raw disks with systemd and UEFI"
start_job check_systemd_shutdown_and_reboot firecracker
start_job check_systemd_shutdown_and_reboot cloud-hypervisor
start_job boot_agentless_guest
join_jobs

section "Initrd tools, blank disks and shutdown timeouts"
check_certificate
check_initrd

section "Tunnels and live network policies"
check_relai_settings
check_relai_policy
# The tunnel checks leave the guest online. Test its offline default first.
check_tunnels
restrict_scope
start_job check_restricted_guest_access firecracker
start_job check_restricted_guest_access cloud-hypervisor
join_jobs

section "Invalid inputs and failed launches"
start_job reject_invalid_images
start_job delete_identical_images
start_job retry_failed_launch
join_jobs

section "Broker recovery, snapshots and independent restores"
recover_broker
# Each managed guest leaves a modified restore for the disk attachment test.
start_job recover_and_restore_guest firecracker donor
start_job recover_and_restore_guest cloud-hypervisor receiver
start_job recover_and_copy_uefi_disk
join_jobs

section "Persistent writes and disk attachment across backends"
pasiv network scope online
start_job restart_uefi_guest_online
start_job stop_and_trim_restore firecracker donor
start_job stop_and_trim_restore cloud-hypervisor receiver
join_jobs
share_disk

section "VM process failure and foreground shutdown"
crash_donor
run_foreground
restart_broker
restart_donor
check_foreground_exit
check_cleanup

echo "functional suite passed" >&3

#!/usr/bin/env bash
# Explicit deployment/release checks only. Run on a dedicated host.
# Requires a disposable empty local scope, an imported default fixture from
# tests/default.nix, configured dual-stack routing and two public test URLs.
set -euo pipefail
test -c /dev/kvm
: "${PASIV_IPV4_URL:?set an IPv4 HTTP probe URL}"
: "${PASIV_IPV6_URL:?set an IPv6 HTTP probe URL}"
test "$(pasiv ls vm --json)" = '[]'
cleanup() {
  set +e
  pasiv network scope online
  for vm in release-base child-1 child-2 child-3 disk; do
    pasiv inspect "vm/$vm" >/dev/null 2>&1 || continue
    pasiv stop "$vm"
    pasiv rm "vm/$vm"
  done
}
trap cleanup EXIT
for backend in firecracker cloud-hypervisor; do
  pasiv run release-base --online --backend "$backend" -d --balloon
  pasiv resize release-base 16 --balloon
  pasiv resize release-base 0 --balloon
  for target in "$PASIV_IPV4_URL" "$PASIV_IPV6_URL"; do
    pasiv exec release-base busybox wget -T 5 -O /dev/null "$target"
    pasiv network scope relai
    if pasiv exec release-base busybox wget -T 2 -O /dev/null "$target"; then exit 1; fi
    pasiv network scope online
    pasiv exec release-base busybox wget -T 5 -O /dev/null "$target"
  done
  parent=release-base
  for generation in 1 2 3; do
    next=child-$generation
    pasiv exec "$parent" sh -ec "echo $generation >/run/sequence"
    time pasiv run "$next" -d --from "$parent"
    test "$(pasiv exec "$next" cat /run/sequence)" = "$generation"
    pasiv stop "$parent"
    pasiv rm "$parent"
    parent=$next
  done
  export parent
  time seq 1 100 | xargs -P 8 -n 1 sh -ec 'pasiv exec "$parent" sh -ec "echo $1 >/item-$1"' _
  pasiv exec "$parent" sh -ec 'for f in /item-*; do test "$(cat "$f")" = "${f#/item-}"; done'
  pasiv run disk -d --from "$parent" --fresh
  if pasiv exec disk cat /run/sequence; then exit 1; fi
  pasiv exec disk cat /item-100 | grep -qx 100
  cleanup
  set -e
done

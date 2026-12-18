#!/usr/bin/env bash
# Run only on a dedicated test deployment.
set -euo pipefail
tmp=$(mktemp -d)
vm=cli-${tmp##*.}
image=$vm-image
copy=$vm-copy
cleanup() {
  for name in "$vm" "$image" "$copy"; do
    pasiv kill "$name" 2>/dev/null || true
    pasiv rm "$name" 2>/dev/null || true
  done
  rm -rf "$tmp"
}
trap cleanup EXIT
echo 'Parallel CLI name registration'
pasiv run "$vm" --initrd --blank -d >"$tmp/a" &
a=$!
pasiv run "$copy" --initrd --blank -d >"$tmp/b" &
b=$!
wait "$a"
wait "$b"
test "$(pasiv inspect "$vm" | jq -r .id)" = "$(cat "$tmp/a")"
test "$(pasiv inspect "$copy" | jq -r .id)" = "$(cat "$tmp/b")"
main=$(pasiv inspect "$vm" | jq -er '.vms[0].vm')
test "$(pasiv inspect "$vm/main" | jq -r .vm)" = "$main"
boot=$(pasiv exec "$vm/main" cat /proc/sys/kernel/random/boot_id)
pasiv kill "$vm/main"
rebooted=$(pasiv exec "$vm/main" cat /proc/sys/kernel/random/boot_id)
test -n "$rebooted"
test "$rebooted" != "$boot"
pasiv run "$vm" --sidecar helper -d
test "$(pasiv exec "$vm/helper" cat /proc/sys/kernel/random/boot_id)" != "$rebooted"
test "$(pasiv exec "$vm" cat /proc/sys/kernel/random/boot_id)" = "$rebooted"
for name in "$vm" "$copy"; do
  pasiv kill "$name"
  pasiv rm "$name"
done
echo 'CLI names, process streams, copy, lifecycle and raw image round trip'
id=$(pasiv run "$vm" --initrd --blank -dt -- sh -c 'printf first; read line; printf second; exit 23')
if [[ ${PASIV_SNAPSHOTS:-} == 1 ]]; then
  pasiv checkpoint "$vm"
  pasiv inspect "$vm" | jq -e '.running and .checkpoint' >/dev/null
  restored=$(pasiv cp "$vm" "$copy")
  pasiv inspect "$copy" | jq -e --arg id "$restored" '.id == $id and .state == "stopped" and .checkpoint' >/dev/null
  pasiv discard "$vm"
  pasiv restore "$copy"
  if pasiv restore "$copy" 2>/dev/null; then exit 1; fi
  printf 'go\n' | timeout 60 pasiv attach "$copy" >"$tmp/restored" && exit 1 || test "$?" = 23
  grep -q second "$tmp/restored"
  pasiv kill "$copy"
  pasiv start "$copy"
  pasiv inspect "$copy" | jq -e '.running and .checkpoint' >/dev/null
  pasiv kill "$copy"
  pasiv restore "$copy"
  pasiv inspect "$copy" | jq -e '.running and .checkpoint' >/dev/null
  pasiv kill "$copy"
  pasiv discard "$copy"
  if pasiv restore "$copy" 2>/dev/null; then exit 1; fi
  pasiv rm "$copy"
fi
test "$(printf '\020\021' | pasiv attach "$vm")" = first
printf 'go\n' | pasiv attach "$vm" >"$tmp/reattach" && exit 1 || test "$?" = 23
grep -q second "$tmp/reattach"
if grep -q first "$tmp/reattach"; then exit 1; fi
pasiv ls --json | jq -e --arg id "$id" --arg name "$vm" 'any(.[]; .id == $id and .name == $name)' >/dev/null
test "$(printf hello | pasiv exec "$vm" cat)" = hello
pasiv exec "$id" sh -c 'echo err >&2; exit 42' 2>"$tmp/err" && exit 1 || test "$?" = 42
grep -qx err "$tmp/err"
pasiv metrics "$vm" | jq -e '.capacity_bytes > 0' >/dev/null
pasiv cp "$vm" "$image"
pasiv freeze "$image"
pasiv inspect "$image" | jq -e '.frozen and (.checkpoint == false)' >/dev/null
pasiv exec "$vm" cat /bin/busybox >"$tmp/busybox"
pasiv stop "$vm"
pasiv inspect "$vm" | jq -e '.state == "stopped" and .mode == "initrd"' >/dev/null
pasiv rm "$vm"
test "$(pasiv run "$copy" -f "$image" --tty=false -- sh -c 'echo short')" = short
pasiv rm "$copy"
pasiv run "$copy" -d -f "$image" --tty=false -- sh -c 'printf out; printf err >&2; exit 17'
for i in {1..100}; do
  if pasiv inspect "$copy" | jq -e '.exit[0] == 17' >/dev/null; then break; fi
  sleep .1
done
pasiv inspect "$copy" | jq -e '.exit[0] == 17' >/dev/null
pasiv attach "$copy" </dev/null >"$tmp/out" 2>"$tmp/err" && exit 1 || test "$?" = 17
test "$(cat "$tmp/out")" = out
test "$(cat "$tmp/err")" = err
if pasiv attach "$copy" </dev/null 2>/dev/null; then exit 1; fi
pasiv kill "$copy"
pasiv rm "$copy"
pasiv rm "$image"
dd if=/dev/urandom of="$tmp/raw" bs=512 count=32 status=none
pasiv import "$image" "$tmp/raw" --raw --digest "sha256:$(sha256sum "$tmp/raw" | cut -d' ' -f1)"
old=$(pasiv inspect "$image" | jq -r .id)
pasiv import "$image" "$tmp/raw" --raw
pasiv inspect "$old" | jq -e '.name == null and .size == 16384' >/dev/null
pasiv rm "$old"
pasiv export "$image" "$tmp/export"
cmp "$tmp/raw" "$tmp/export"
if pasiv export "$image" "$tmp/export" 2>/dev/null; then exit 1; fi
pasiv rm "$image"
# Assemble a tiny offline OCI archive with a default command.
(
  cd "$tmp"
  mkdir -p root/bin root/run oci/blobs/sha256
  install -m755 busybox root/bin/
  tar -C root -cf layer bin run
  blob() {
    local digest
    digest=$(sha256sum "$1" | cut -d' ' -f1)
    cp "$1" "oci/blobs/sha256/$digest"
    printf '{"mediaType":"application/vnd.oci.image.%s","digest":"sha256:%s","size":%s}' "$2" "$digest" "$(stat -c%s "$1")"
  }
  arch=amd64
  if [[ $(uname -m) == aarch64 ]]; then arch=arm64; fi
  layer=$(blob layer layer.v1.tar)
  cat >config <<EOF
{"architecture":"$arch","os":"linux","config":{"Cmd":["/bin/busybox","echo","from-oci"]},"rootfs":{"type":"layers","diff_ids":[$(jq .digest <<<"$layer")]}}
EOF
  echo '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":'"$(blob config config.v1+json)"',"layers":['"$layer"']}' >manifest
  echo '{"imageLayoutVersion":"1.0.0"}' >oci/oci-layout
  echo '{"schemaVersion":2,"manifests":['"$(blob manifest manifest.v1+json)"']}' >oci/index.json
  tar -C oci -cf archive.tar blobs index.json oci-layout
)
pasiv import "$image" "$tmp/archive.tar"
test "$(pasiv run "$vm" -f "$image")" = from-oci
original=$(pasiv inspect "$vm" | jq -er .id)
test "$(pasiv run "$vm" -f "$image")" = from-oci
test "$(pasiv inspect "$vm" | jq -er .id)" = "$original"
pasiv rm "$vm"
pasiv rm "$image"
echo 'CLI passed'

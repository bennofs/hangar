# Shared setup for tests/cli.sh. Give each run its own names and files.
tmp=$(mktemp -d)
vm=cli-${tmp##*.}
image=$vm-image
copy=$vm-copy
old_image=

cleanup() {
  local name
  for name in "$vm" "$image" "$copy"; do
    pasiv kill "$name" 2>/dev/null || true
    pasiv rm "$name" 2>/dev/null || true
  done
  if [[ -n ${old_image:-} ]]; then
    pasiv rm "$old_image" 2>/dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

example() {
  printf '\n%s\n' "$1"
}

expect_exit() {
  local expected=$1 actual=0
  shift
  "$@" || actual=$?
  if [[ $actual != "$expected" ]]; then
    printf 'Expected exit %s, got %s from %s\n' "$expected" "$actual" "$*" >&2
    return 1
  fi
}

expect_failure() {
  if "$@" 2>"$tmp/failure"; then
    printf 'Unexpected success running %s\n' "$*" >&2
    return 1
  fi
  test -s "$tmp/failure"
}

# The supervisor records the exit before completing shutdown.
wait_for_exit() {
  local attempt
  for attempt in {1..100}; do
    if pasiv inspect "$1" | jq -e --argjson code "$2" \
      '.state == "stopped" and .exit[0] == $code' >/dev/null; then
      return 0
    fi
    sleep .1
  done
  printf 'Timed out waiting for %s to stop with exit %s\n' "$1" "$2" >&2
  return 1
}

# Install BusyBox on a blank guest disk so it can boot without --initrd.
prepare_guest_disk() {
  pasiv exec "$1" sh -ec '
    mkfs.ext4 -q -F /dev/vda 128M
    mount /dev/vda /mnt
    mkdir /mnt/bin /mnt/run
    cp /bin/busybox /mnt/bin/
    for app in $(busybox --list); do ln -sf busybox /mnt/bin/$app; done
    umount /mnt'
}

# Assemble a tiny offline OCI archive with a default command.
make_oci_archive() (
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

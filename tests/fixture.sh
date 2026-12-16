#!/usr/bin/env bash
# Build the local test fixture before timing the functional suite.
set -euo pipefail
out=$1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
umoci init --layout "$tmp/oci"
umoci new --image "$tmp/oci:root"
mkdir -p "$tmp/fs/bin"
cp -L "$BUSYBOX" "$tmp/fs/bin/busybox"
for app in sh echo sleep cat ls true false mount umount touch id hostname ip sync; do
  ln -s busybox "$tmp/fs/bin/$app"
done
tar -C "$tmp/fs" --mtime=@1 --owner=0 --group=0 --sort=name -cf "$tmp/layer" bin
umoci raw add-layer --image "$tmp/oci:root" "$tmp/layer"
umoci config --image "$tmp/oci:root" --config.env PATH=/bin --config.entrypoint /bin/sleep --config.cmd 3600
tar -C "$tmp/oci" -cf "$out" index.json oci-layout blobs

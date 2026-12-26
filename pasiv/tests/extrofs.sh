#!/usr/bin/env bash
# Run extrofs.nim in a disposable VM. Needs access to /dev/kvm.
# usage: extrofs.sh GUEST INITRD [CLOUD_HYPERVISOR]
# GUEST and INITRD are the outputs of `./build .#guest .#extrofs`.
set -euo pipefail
guest=${1:?pass the guest package}
initrd=${2:?pass the extrofs test initrd}
vmm=${3:-cloud-hypervisor}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
truncate -s 64M "$tmp/volume"
timeout "${EXTROFS_TIMEOUT:-120}" "$vmm" --kernel "$guest/kernel" --initramfs "$initrd" \
  --cmdline "console=ttyS0 panic=1 loglevel=4 EXTROFS_ROUNDS=${EXTROFS_ROUNDS:-20}" \
  --cpus "boot=${EXTROFS_CPUS:-2}" --memory size=2G --pmem "file=$tmp/volume,size=64M" \
  --serial tty --console off </dev/null | tee "$tmp/log"
grep -q '^extrofs: PASS' "$tmp/log"
if grep -qE 'WARNING:|BUG:|INFO: |Call Trace:|Oops|possible (recursive|circular)|EXT4-fs (error|warning)' "$tmp/log"; then
  exit 1
fi

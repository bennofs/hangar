#!/usr/bin/env bash
set -euo pipefail
: "${WEIRWALL:?Set WEIRWALL to the Linux x86-64 weirwall executable}"
WEIRWALL=$(realpath "$WEIRWALL")
test -x "$WEIRWALL"
if [[ -n ${WEIR_PROXY:-} ]]; then WEIR_PROXY=$(realpath "$WEIR_PROXY"); fi
cd "$(dirname "$0")/../.."
test "$(id -u)" != 0
test -c /dev/kvm
grep -qw memory /sys/fs/cgroup/cgroup.controllers
package=${PASIV_PACKAGE:-$(./build)}
export package
host=$(./build --impure --expr '
  import ./tests/pressure/system.nix {
    flake = builtins.getFlake (toString ./.);
    package = builtins.storePath (builtins.getEnv "package");
  }')
if (( $(df -Pk /var/tmp | awk 'END {print $4}') < 7 * 1024 * 1024 )); then
    echo 'Need 7 GiB free under /var/tmp for the pressure lab' >&2
    exit 1
fi
work=$(mktemp -d /var/tmp/pasiv-pressure.XXXXXXXX)
trap 'chmod -R u+w "$work"; rm -rf "$work"' EXIT
root=$work/root
mkdir -p "$root/nix/store"
nix-store -qR "$host" | xargs cp -a -t "$root/nix/store"
strip -o "$root/weirwall" "$WEIRWALL"
if [[ -n ${WEIR_PROXY:-} ]]; then cp "$WEIR_PROXY" "$root/proxy.wasm"; fi
cp tests/pressure/probe.py "$root/"
(umask 077; openssl rand 32 > "$root/lab.key")
cat > "$root/lab.json" <<JSON
{
  "listen":"127.0.0.1:8080", "database":"/run/lab.sqlite", "key_file":"/lab.key",
  "max_instances":4, "access_ttl_seconds":240,
  "weirs":{"backend":{"wasm":"builtin:unixsocket","configuration":"/run/pasiv.sock"}},
  "static_tokens":{"lab":{"token_sha256":"$(printf static_lab | openssl dgst -sha256 -binary | openssl base64 -A)","weirs":["backend"]}}
}
JSON
truncate -s 2G "$work/data"
truncate -s 3G "$work/disk"
PATH="$PATH:/usr/sbin:/sbin" mkfs.ext4 -L labroot -q -d "$root" "$work/disk"
awk '/MemAvailable/ {exit ($2 < 2800000)}' /proc/meminfo || {
    echo 'Insufficient free memory for the pressure lab' >&2
    exit 1
}
sudo systemd-run --wait --collect --pipe --uid="$(id -u)" -p SupplementaryGroups=kvm \
    -p MemoryMax=2304M -p MemorySwapMax=0 -p CPUQuota=150% -p RuntimeMaxSec=360 -p TasksMax=128 \
    "$(command -v qemu-system-x86_64)" -enable-kvm -cpu host -smp 2 -m 1792 \
    -no-reboot -nodefaults -display none -serial stdio -nic none \
    -kernel "$host/kernel" -initrd "$host/initrd" \
    -append "init=$host/init $(cat "$host/kernel-params") console=ttyS0 panic=1 quiet pasiv-pressure" \
    -drive "file=$work/disk,format=raw,if=virtio" \
    -drive "file=$work/data,format=raw,if=none,id=data" \
    -device virtio-blk-pci,drive=data,serial=labdata | tee "$work/serial"
grep -q 'PRESSURE-PASS' "$work/serial"

#!/usr/bin/env bash
# Run as a user with KVM access. Only the VMM needs /dev/kvm.
set -euo pipefail
cd "$(dirname "$0")"
guest=${1:?pass the path to the extended Pasiv guest}
nix=${2:?pass a Nix 2.35 store path}
vmm=${3:-cloud-hypervisor}
package=${PN_PACKAGE:-$(nix build --no-link --print-out-paths .)}
tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
mkdir "$tmp/tree"
CGO_ENABLED=0 go test -c -o "$tmp/tree/test"
(
  cd "$tmp/tree"
  zstdcat "$guest/initrd" | cpio --quiet -id
  mkdir -p dev sys proc tmp root var etc state nix/store
  nix-store -qR "$nix" "$package" | xargs cp -a --parents -t .
  # The test initramfs uses Debian's dmsetup, GNU find and their dynamic dependencies.
  cp /usr/sbin/dmsetup bin/
  cp /usr/bin/find bin/gnu-find
  { ldd /usr/sbin/dmsetup; ldd /usr/bin/find; } | grep -o '/[^ ]*' | sort -u | xargs cp -L --parents -t .
  echo 'root:x:0:0:root:/root:/bin/sh' >etc/passwd
  echo 'root:x:0:' >etc/group
  cat >etc/nix.conf <<'NIX'
experimental-features = nix-command flakes
sandbox = false
build-users-group =
substituters =
NIX
  if [[ -n ${PN_LOOP:-} ]]; then xz -dc "$PN_LOOP" >loop.ko; fi
  truncate -s 128M state.img
  /usr/sbin/mkfs.ext4 -q -F state.img
  rm init
  cat >init <<'INIT'
#!/bin/sh
export PATH=/bin:/sbin:@nix@/bin:@package@/bin HOME=/root NIX_CONF_DIR=/etc
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /tmp
for m in virtio_pci virtio_pmem nd_pmem dm-mod erofs overlay ext4 storefs; do modprobe "$m" || poweroff -f; done
if test -f /loop.ko; then insmod /loop.ko; else modprobe loop; fi
losetup /dev/loop0 /state.img || poweroff -f
mount -t ext4 /dev/loop0 /state || poweroff -f
ip link set lo up
sleep 0.3
case "$(cat /proc/cmdline)" in
  *pn.vfs*) testname=TestGuestVFS ;;
  *pn.bench*) testname=TestGuestPaths ;;
  *pn.compat*) testname=TestGuestCompatibility ;;
  *) testname=TestGuest ;;
esac
PN_UNPATCHED_GUEST=@unpatched@ PN_SEED=@seed@ PN_CASES=@cases@ PN_DISPOSABLE_GUEST=1 /test -test.run "^$testname\$" -test.v
poweroff -f
INIT
  [[ ${PN_SEED:-1} =~ ^[0-9]+$ && ${PN_CASES:-6} =~ ^[1-9][0-9]*$ ]]
  [[ ${PN_UNPATCHED_GUEST:-0} =~ ^[01]$ ]]
  sed -i "s/@unpatched@/${PN_UNPATCHED_GUEST:-0}/;s/@seed@/${PN_SEED:-1}/;s/@cases@/${PN_CASES:-6}/;s|@nix@|$nix|;s|@package@|$package|" init
  chmod +x init
  find . | cpio --quiet -o -H newc | zstd -1 -T2 >"$tmp/initrd"
)
truncate -s 256M "$tmp/store"
boot() {
  timeout "${PN_TIMEOUT:-240}s" "$vmm" --kernel "$guest/kernel" --initramfs "$tmp/initrd" \
    --cmdline "console=ttyS0 quiet panic=1 pn.$1" --cpus boot=2 --memory size=1G \
    --pmem "file=$tmp/store,size=256M,discard_writes=$2" --serial tty --console off \
    </dev/null >"$tmp/$1.log" 2>&1 || { cat "$tmp/$1.log"; return 1; }
  cat "$tmp/$1.log"
  grep -q '^PASS' "$tmp/$1.log" && grep -q 'PASS: TestGuest' "$tmp/$1.log"
}
if [[ ${PN_GUEST_ONLY:-} == compat || ${PN_GUEST_ONLY:-} == bench || ${PN_GUEST_ONLY:-} == vfs ]]; then
  boot "$PN_GUEST_ONLY" off
  exit
fi
boot reader on &
reader=$!
sleep 1
status=0
boot writer off || status=1
wait "$reader" || status=1
for testname in compat vfs; do
  truncate -s 0 "$tmp/store"
  truncate -s 256M "$tmp/store"
  boot "$testname" off || status=1
done
exit "$status"

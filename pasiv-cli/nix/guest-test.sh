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
${CC:-cc} -Os -static -s -o "$tmp/preboot" native/preboot.c
(
  cd "$tmp/tree"
  zstdcat "$guest/initrd" | cpio --quiet -id
  mkdir -p dev sys proc tmp root run var etc state nix/store
  mv "$tmp/preboot" .
  # Store the closure once. The guests also run Nix from this image before
  # they have a store.
  mkdir "$tmp/boot" "$tmp/fixtures"
  nix-store -qR "$nix" "$package" | xargs cp -a --parents -t "$tmp/boot"
  boot="$tmp/boot/nix/store"
  extra=00000000000000000000000000000000-extra
  printf bootstrap >"$boot/$extra-boot"
  mkfs.erofs --quiet --all-root etc/pasiv-nix-bootstrap.erofs "$boot"

  # The guest publishes this image as a store path and mounts it.
  printf data >"$tmp/fixtures/file"
  mkfs.erofs --quiet --all-root etc/fixtures.erofs "$tmp/fixtures"
  # Include the filesystem tools and dynamic dependencies from Debian.
  rm -f bin/{mkfs.ext4,losetup}
  cp -L /usr/sbin/{mkfs.ext4,losetup} bin/
  cp /etc/mke2fs.conf etc/
  { ldd /usr/sbin/mkfs.ext4; ldd /usr/sbin/losetup; } | grep -o '/[^ ]*' | sort -u | xargs cp -L --parents -t .
  for tool in ip nsenter unshare; do
    rm -f "bin/$tool"
    cp -L "$(command -v "$tool")" "bin/$tool"
    ldd "bin/$tool" | grep -o '/[^ ]*' | sort -u | xargs cp -L --parents -t .
  done
  echo 'root:x:0:0:root:/root:/bin/sh' >etc/passwd
  echo 'root:x:0:' >etc/group
  cat >etc/nix.conf <<'NIX'
experimental-features = nix-command flakes
sandbox = false
build-users-group =
substituters =
NIX
  if [[ -n ${PN_LOOP:-} ]]; then xz -dc "$PN_LOOP" >loop.ko; fi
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
for m in virtio_pci virtio_pmem nd_pmem erofs overlay ext4 extrofs virtio_blk; do modprobe "$m" || poweroff -f; done
if test -f /loop.ko; then insmod /loop.ko; else modprobe loop; fi
losetup -f || poweroff -f
sleep 0.3
mount -t ext4 /dev/vda /state || poweroff -f
ip link set lo up
case "$(cat /proc/cmdline)" in
  *pn.vfs*) testname=TestGuestStore ;;
  *pn.clone*)
    PN_DISPOSABLE_GUEST=1 /test -test.run '^$' -test.bench '^BenchmarkClone$' -test.count 3 -test.v
    poweroff -f
    ;;
  *pn.bench*) testname=TestGuestPaths ;;
  *pn.compat*) testname=TestGuestCompatibility ;;
  *) testname=TestGuest ;;
esac
case "$testname" in
  TestGuest|TestGuestCompatibility)
    export PN_WRITER=fd42::2 PN_READER=fd42::3
    ip -6 addr add fd42::1/128 dev lo || poweroff -f
    ip -6 addr add "$PN_WRITER/128" dev lo || poweroff -f
    ip -6 addr add "$PN_READER/128" dev lo || poweroff -f
    device=$(losetup -r -f --show /etc/pasiv-nix-bootstrap.erofs) || poweroff -f
    mount -t erofs -o ro "$device" /nix/store || poweroff -f
    losetup -d "$device" || poweroff -f
    ;;
esac
PN_SEED=@seed@ PN_CASES=@cases@ PN_DISPOSABLE_GUEST=1 /test -test.run "^$testname\$" -test.v
poweroff -f
INIT
  [[ ${PN_SEED:-1} =~ ^[0-9]+$ && ${PN_CASES:-6} =~ ^[1-9][0-9]*$ ]]
  sed -i "s/@seed@/${PN_SEED:-1}/;s/@cases@/${PN_CASES:-6}/;s|@nix@|$nix|;s|@package@|$package|" init
  chmod +x init
  find . | cpio --quiet -o -H newc | zstd -1 -T2 >"$tmp/initrd"
)
# Release the boot closure and unpacked initrd before both VMs allocate RAM.
chmod -R u+w "$tmp/boot" "$tmp/tree"
rm -rf "$tmp/boot" "$tmp/tree" "$tmp/fixtures"
truncate -s 1G "$tmp/store"
boot() {
  truncate -s 4G "$tmp/state-$1"
  /usr/sbin/mkfs.ext4 -q -F "$tmp/state-$1"
  timeout "${PN_TIMEOUT:-240}s" "$vmm" --kernel "$guest/kernel" --initramfs "$tmp/initrd" \
    --cmdline "console=ttyS0 quiet panic=1 pn.$1" --cpus boot=2 --memory size=1G \
    --pmem "file=$tmp/store,size=1G,discard_writes=$2" --disk "path=$tmp/state-$1,image_type=raw" --serial tty --console off \
    </dev/null >"$tmp/$1.log" 2>&1 || { cat "$tmp/$1.log"; return 1; }
  cat "$tmp/$1.log"
  if [[ $1 == clone ]]; then
    grep -q '^PASS' "$tmp/$1.log" && grep -q '^BenchmarkClone/large/dax-' "$tmp/$1.log"
    return
  fi
  grep -q '^PASS' "$tmp/$1.log" && grep -q 'PASS: TestGuest' "$tmp/$1.log"
}
if [[ ${PN_GUEST_ONLY:-} == clone || ${PN_GUEST_ONLY:-} == compat || ${PN_GUEST_ONLY:-} == bench || ${PN_GUEST_ONLY:-} == vfs ]]; then
  boot "$PN_GUEST_ONLY" off
  exit
fi
boot reader on &
reader=$!
# The reader has to see each generation, so let it create its store first.
until grep -q 'reader is ready' "$tmp/reader.log" 2>/dev/null || ! kill -0 "$reader" 2>/dev/null; do sleep 0.2; done
status=0
boot writer off || status=1
wait "$reader" || status=1
[[ ${PN_GUEST_ONLY:-} != shared ]] || exit "$status"
for testname in compat vfs; do
  truncate -s 0 "$tmp/store"
  truncate -s 1G "$tmp/store"
  boot "$testname" off || status=1
done
exit "$status"

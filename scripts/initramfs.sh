#!/bin/bash
# Build an initramfs for the running kernel or a supplied module tree and BusyBox.
set -euo pipefail
if (( $# < 2 )); then export PATH=/usr/sbin:/usr/bin:/bin; fi
release=${1:-$(uname -r)}
modules=${2:-/}
busybox=${3:-/usr/bin/busybox}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
mkdir dev proc sys new bin
cp "$busybox" bin/busybox
ln -s busybox bin/sh
cat > init <<'INIT'
#!/bin/sh
set -e
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
INIT
for m in ext4 ipv6 virtio_mmio virtio_pci virtio_blk virtio_balloon virtio_net vmw_vsock_virtio_transport; do
 modprobe -d "$modules" -S "$release" --show-depends "$m"
done | awk '$1=="insmod" && !seen[$2]++ {print $2}' | while read -r src; do
 name=$(basename "${src%%.ko*}").ko
 case "$src" in
 *.xz) xz -dc "$src" > "$name" ;;
 *.zst) zstd -dc "$src" > "$name" ;;
 *.ko) cp "$src" . ;;
 *) exit 1 ;;
 esac
 if [[ $name == virtio_mmio.ko ]]; then
  # insmod does not forward module parameters from the kernel command line.
  cat >>init <<'INIT'
set --
read -r cmdline < /proc/cmdline
for arg in $cmdline; do
 case "$arg" in virtio_mmio.device=*) set -- "$@" "${arg#virtio_mmio.}" ;; esac
done
/bin/busybox insmod /virtio_mmio.ko "$@"
INIT
 else
  echo "/bin/busybox insmod /$name" >>init
 fi
done
cat >>init <<'INIT'
while [ ! -b /dev/vda ]; do /bin/busybox sleep 0.02; done
/bin/busybox mount -t ext4 -o discard /dev/vda /new
/bin/busybox umount /sys
/bin/busybox umount /proc
/bin/busybox umount /dev
exec /bin/busybox switch_root /new /.pasiv/agent
INIT
chmod +x init
find . -exec touch -h -d @1 {} +
find . -print0 | LC_ALL=C sort -z | cpio --null --quiet --reproducible --owner=0:0 -o -H newc

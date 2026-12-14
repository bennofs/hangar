#!/bin/bash
# Build an initramfs for a Debian cloud kernel with modular VirtIO drivers.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/bin
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
mkdir dev proc sys new bin
cp /usr/bin/busybox bin/
ln -s busybox bin/sh
cat > init <<'INIT'
#!/bin/sh
set -e
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
INIT
for m in virtio_mmio virtio_pci virtio_blk virtio_balloon virtio_net vmw_vsock_virtio_transport; do
 modprobe -S "${1:-$(uname -r)}" --show-depends "$m"
done | awk '$1=="insmod" && !seen[$2]++ {print $2}' | while read -r src; do
 name=$(basename "$src" .xz)
 case "$src" in
 *.xz) xz -dc "$src" > "$name" ;;
 *.ko) cp "$src" . ;;
 *) exit 1 ;;
 esac
 echo "/bin/busybox insmod /$name" >>init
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
find . -print0 | cpio --null --quiet -o -H newc

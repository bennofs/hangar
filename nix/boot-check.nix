{
  runCommand,
  pkgsStatic,
  qemu_test,
  e2fsprogs,
  pasiv-kernel,
  pasiv-initrd,
}:

# Exercise the real initrd's switch_root without requiring KVM or a vsock peer.
runCommand "pasiv-guest-boot"
  {
    nativeBuildInputs = [
      qemu_test
      e2fsprogs
    ];
  }
  ''
    mkdir -p root/{.pasiv,bin,proc,sys}
    cp ${pkgsStatic.busybox}/bin/busybox root/bin/
    ln -s busybox root/bin/sh
    cat >root/.pasiv/agent <<'EOF'
    #!/bin/sh
    set -e
    /bin/busybox mount -t proc proc /proc
    /bin/busybox mount -t sysfs sys /sys
    test -r /proc/pressure/memory
    test -d /sys/class/net/eth0
    test -d /sys/module/virtio_balloon
    test -d /sys/module/vmw_vsock_virtio_transport
    echo PASIV_BOOT_OK
    /bin/busybox reboot -f
    EOF
    chmod +x root/.pasiv/agent
    mkfs.ext4 -q -d root -F disk 64M

    boot() {
      local machine=$1 bus=$2 args=$3
      timeout 120 qemu-system-x86_64 -machine "$machine" -accel tcg -cpu max -m 256 \
        -nodefaults -display none -serial stdio -no-reboot \
        -kernel ${pasiv-kernel}/kernel -initrd ${pasiv-initrd}/initrd \
        -append "console=ttyS0 reboot=k panic=1 root=/dev/vda rw init=/.pasiv/agent net.ifnames=0 $args" \
        -drive file=disk,format=raw,if=none,id=root,snapshot=on \
        -device virtio-blk-$bus,drive=root -device virtio-net-$bus -device virtio-balloon-$bus \
        > boot.log 2>&1 || { cat boot.log; exit 1; }
      grep -q PASIV_BOOT_OK boot.log || { cat boot.log; exit 1; }
    }

    boot q35 pci ""
    # QEMU's emulated microvm lacks a reliable clock for early TSC calibration.
    boot microvm,pit=on,rtc=on,pic=on device "pci=off tsc_early_khz=2300000 lapic_timer_period=1000000"
    touch "$out"
  ''

# Initrd that runs extrofs.nim in a disposable VM. See extrofs.sh.
{ pkgs, guest }:
let
  program = pkgs.runCommand "extrofs-test" {
    nativeBuildInputs = [ pkgs.nim pkgs.stdenv.cc ];
    buildInputs = [ pkgs.glibc.static ];
  } ''
    cp ${./extrofs.nim} extrofs.nim
    nim c --threads:off --passL:-static --filenames:canonical --stackTrace:on \
      --nimcache:$TMPDIR/nimcache -o:$out extrofs.nim
  '';
  init = pkgs.writeScript "init" ''
    #!/bin/sh
    export PATH=/bin:/sbin
    mount -t proc proc /proc
    mount -t sysfs sys /sys
    mount -t devtmpfs dev /dev
    mount -t tmpfs tmpfs /tmp
    if test -d /dbg; then
      # An extra initrd has the modules for a debug kernel with the rest built in.
      insmod /dbg/erofs.ko && insmod /dbg/extrofs.ko
    else
      for m in virtio_pci virtio_pmem nd_pmem loop ext4 erofs; do modprobe $m; done
    fi
    for i in $(seq 100); do test -b /dev/pmem0 && break; sleep 0.05; done
    losetup /dev/loop0 /state.img
    export $(tr ' ' '\n' < /proc/cmdline | grep '^EXTROFS_')
    # Lockdep turns itself off after its first report.
    lockdep() { ! test -e /proc/lockdep_stats || grep -q 'debug_locks: *1' /proc/lockdep_stats; }
    lockdep && /test && rmmod extrofs && lockdep && echo extrofs: PASS
    dmesg | grep -E 'WARNING|BUG|INFO: |Call Trace|Oops|possible|EXT4-fs (error|warning)|erofs.*(error|bogus)'
    poweroff -f
  '';
in pkgs.runCommand "extrofs-initrd" {
  nativeBuildInputs = with pkgs; [ cpio zstd e2fsprogs ];
} ''
  mkdir tree
  cd tree
  zstd -dc ${guest}/initrd | cpio --quiet -id
  mkdir -p dev proc sys tmp mnt
  rm init
  cp ${init} init
  cp ${program} test
  truncate -s 64M state.img
  mkfs.ext4 -q -F -b 4096 state.img
  find . | cpio --quiet -o -H newc | zstd -q -1 > $out
''

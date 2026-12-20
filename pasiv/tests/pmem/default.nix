{ pkgs, guest }:
let
  inherit (guest) kernel;
  load = pkgs.pkgsStatic.runCommandCC "pmem-load" { } ''
    $CC -O2 -Wall -pthread ${./load.c} -o "$out"
  '';
  path = pkgs.lib.makeBinPath (with pkgs; [
    coreutils gnugrep curl util-linux firecracker cloud-hypervisor
  ]);
in pkgs.runCommandCC "pasiv-pmem-probe" {
  nativeBuildInputs = with pkgs; [ pkg-config kmod cpio xz makeWrapper ];
  buildInputs = [ pkgs.fuse3 ];
} ''
  set -o pipefail
  mkdir -p "$out/bin" root/{dev,proc,sys,bin,modules}
  $CC -Wall -pthread ${./gate.c} -o "$out/bin/gate" $(pkg-config --cflags --libs fuse3)
  cp ${pkgs.pkgsStatic.busybox}/bin/busybox root/bin/busybox
  install -m755 ${./init} root/init
  cp ${load} root/load
  i=0
  for mod in virtio_mmio virtio_pci cbc virtio_pmem; do
    modprobe -d ${kernel.modules} -S ${kernel.modDirVersion} --show-depends "$mod"
  done | awk '$1=="insmod" && !seen[$2]++ {print $2}' | while read -r file; do
    i=$((i + 1))
    xz -dc "$file" > "$(printf 'root/modules/%02d.ko' "$i")"
  done
  (cd root && find . | cpio -o -H newc --quiet) > "$out/bin/initrd"
  install -m755 ${./probe.sh} "$out/bin/probe"
  patchShebangs "$out/bin/probe"
  wrapProgram "$out/bin/probe" --set PATH ${path} --set KERNEL ${guest}/kernel
''

{ pkgs, init }:
let
  tools = import ./tools.nix { inherit pkgs; };
  kernel = pkgs.linux_6_18;
  arm = pkgs.stdenv.hostPlatform.isAarch64;
  lifecycle = pkgs.runCommandCC "pasiv-lifecycle.ko" {
    nativeBuildInputs = kernel.moduleBuildDependencies;
  } ''
    cp ${./lifecycle.c} lifecycle.c
    echo 'obj-m := lifecycle.o' > Makefile
    make -C ${kernel.dev}/lib/modules/${kernel.modDirVersion}/build M="$PWD" modules
    cp lifecycle.ko "$out"
  '';
in pkgs.runCommand "pasiv-guest" {
  nativeBuildInputs = with pkgs; [ kmod xz cpio zstd gzip ];
  passthru = { inherit kernel; };
} ''
  mkdir -p $out tree/mods
  cp ${init}/bin/pasiv-init tree/init
  cp ${lifecycle} tree/mods/lifecycle
  ${if arm then "cp ${kernel}/Image $out/kernel" else ''
    # Linux boot protocol, setup_sects, payload_offset and payload_length.
    image=${kernel}/bzImage
    setup=$(od -An -tu1 -j 497 -N1 "$image" | tr -d ' ')
    test "$setup" -eq 0 && setup=4
    read -r offset length < <(od -An -tu4 -j 584 -N8 "$image")
    dd if="$image" iflag=skip_bytes,count_bytes bs=1M status=none \
      skip=$(((setup+1)*512+offset)) count=$((length-4)) | zstd -dc > $out/kernel
    test "$(head -c4 $out/kernel)" = $'\x7fELF'
  ''}
  cd tree
  mkdir bin run mnt
  cp ${pkgs.pkgsStatic.busybox}/bin/busybox bin/busybox
  ln -s ../bin/busybox run/busybox
  for app in $(bin/busybox --list); do
    ln -s busybox "bin/$app"
  done
  pack_modules() {
    local dir=$1 i=0
    shift
    mkdir -p "$dir"
    for mod in "$@"; do
      modprobe -d ${kernel.modules} -S ${kernel.modDirVersion} --show-depends "$mod"
    done | awk '$1=="insmod" && !seen[$2]++ {print $2}' > ../list
    while read -r path; do
      # Share common dependencies between the two KVM drivers.
      file=../$(basename "$path" .xz)
      if ! test -f "$file"; then xz -dc "$path" > "$file"; fi
      ln "$file" "$dir/$(printf '%04d' "$i")"
      i=$((i+1))
    done < ../list
    test "$i" -gt 0
  }
  pack_modules mods af_packet virtio_pci virtio_mmio virtio_blk virtio_net virtio_balloon virtio_mem vmw_vsock_virtio_transport ext4 xfs crc32c btrfs
  ${pkgs.lib.optionalString (!arm) ''
    pack_modules kvm-intel kvm-intel
    pack_modules kvm-amd kvm-amd
  ''}
  archive() {
    find . -exec touch -h -d @1 {} +
    find . | sort | cpio --quiet --reproducible --owner 0:0 -o -H newc | zstd -q -1 -T1
  }
  archive > $out/initrd
  gzip -dc ${tools} | cpio -idu --quiet
  archive > $out/tools-initrd
''

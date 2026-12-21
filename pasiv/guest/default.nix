{ pkgs, init }:
let
  tools = import ./tools.nix { inherit pkgs; };
  arm = pkgs.stdenv.hostPlatform.isAarch64;
  # Lazy FS-DAX metadata changes core MM and the DAX fault path.
  kernel = pkgs.linux_6_18.override (prev: {
    structuredExtraConfig = (prev.structuredExtraConfig or {}) // import ./drivers.nix {
      inherit (pkgs) lib;
      inherit arm;
      commonConfig = pkgs.linux_6_18.commonStructuredConfig;
    };
    kernelPatches = (prev.kernelPatches or []) ++ [{
      name = "pmem-lazy-vmemmap";
      patch = ./pmem-lazy-vmemmap.patch;
    }] ++ pkgs.lib.optional arm {
      name = "pmem-lazy-vmemmap-arm64";
      patch = ./pmem-lazy-vmemmap-arm64.patch;
    };
  });
  # Keep OverlayFS separate so changing it only rebuilds the module.
  overlay = pkgs.runCommandCC "pasiv-overlay.ko.xz" {
    nativeBuildInputs = kernel.moduleBuildDependencies ++ [ pkgs.xz ];
  } ''
    build=${kernel.dev}/lib/modules/${kernel.modDirVersion}/build
    grep -qx CONFIG_OVERLAY_FS=m "$build/.config"
    tar -xf ${kernel.src} --strip-components=1 \
      linux-${kernel.version}/fs/overlayfs \
      linux-${kernel.version}/Documentation/filesystems/overlayfs.rst
    patch -p1 --fuzz=0 < ${./overlay-root-cache.patch}
    make -C "$build" M="$PWD/fs/overlayfs" -j"$NIX_BUILD_CORES" modules
    "$STRIP" -g fs/overlayfs/overlay.ko
    xz --check=crc32 -c fs/overlayfs/overlay.ko > "$out"
  '';
  storefsSrc = pkgs.linkFarm "storefs-src" (map (name: {
    inherit name;
    path = ./. + "/${name}";
  }) [ "storefs.c" "storefs.h" "storefs.patch" "erofs-shared-dax.patch" ]);
  storefs = pkgs.runCommandCC "pasiv-storefs.ko.xz" {
    nativeBuildInputs = kernel.moduleBuildDependencies ++ [ pkgs.xz ];
  } ''
    build=${kernel.dev}/lib/modules/${kernel.modDirVersion}/build
    grep -Eq '^CONFIG_EXT4_FS=(m|y)$' "$build/.config"
    tar -xf ${kernel.src} --strip-components=1 \
      linux-${kernel.version}/fs/{ext4,erofs}
    bash ${./storefs-prepare.sh} ${storefsSrc}
    make -C "$build" M="$PWD/fs/ext4" -j"$NIX_BUILD_CORES" modules
    "$STRIP" -g fs/ext4/storefs.ko
    xz --check=crc32 -c fs/ext4/storefs.ko > "$out"
  '';
  # Keep EROFS separate so changing it only rebuilds the module.
  erofs = pkgs.runCommandCC "pasiv-erofs.ko.xz" {
    nativeBuildInputs = kernel.moduleBuildDependencies ++ [ pkgs.xz ];
  } ''
    build=${kernel.dev}/lib/modules/${kernel.modDirVersion}/build
    grep -qx CONFIG_EROFS_FS=m "$build/.config"
    tar -xf ${kernel.src} --strip-components=1 \
      linux-${kernel.version}/fs/erofs
    patch -p1 --fuzz=0 < ${./erofs-shared-dax.patch}
    cp ${./pasiv-dax.c} fs/erofs/pasiv-dax.c
    echo "erofs-objs += pasiv-dax.o" >> fs/erofs/Makefile
    make -C "$build" M="$PWD/fs/erofs" -j"$NIX_BUILD_CORES" modules
    "$STRIP" -g fs/erofs/erofs.ko
    xz --check=crc32 -c fs/erofs/erofs.ko > "$out"
  '';
  lifecycle = pkgs.runCommandCC "pasiv-lifecycle.ko" {
    nativeBuildInputs = kernel.moduleBuildDependencies;
  } ''
    cp ${./lifecycle.c} lifecycle.c
    echo 'obj-m := lifecycle.o' > Makefile
    make -C ${kernel.dev}/lib/modules/${kernel.modDirVersion}/build M="$PWD" modules
    cp lifecycle.ko "$out"
  '';
in pkgs.runCommand "pasiv-guest" {
  nativeBuildInputs = with pkgs; [ kmod cpio zstd gzip ];
  passthru = { inherit kernel; };
} ''
  mkdir -p $out tree/sbin
  cp ${init}/bin/pasiv-init tree/init
  cp ${lifecycle} tree/lifecycle.ko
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
  test -x bin/udhcpc
  # Both early userspace and the kernel's request_module helper use BusyBox.
  # Keep the compressed dependency closure and standard indexes for late loads.
  ln -s /bin/busybox sbin/modprobe
  release=${kernel.modDirVersion}
  modules=lib/modules/$release
  mkdir -p "$modules"
  set -o pipefail
  # Load the block driver separately with automatic probing disabled.
  echo af_packet virtio_pci virtio_mmio virtio_net virtio_balloon \
      virtio_mem cbc virtio_pmem nd_pmem virtio_rng vmw_vsock_virtio_transport xfs crc32c btrfs overlay tun veth \
      bridge 8021q wireguard nf_tables ${pkgs.lib.optionalString (!arm) "vmgenid"} > boot-modules
  if ! grep -Fxq kernel/fs/ext4/ext4.ko ${kernel.modules}/"$modules/modules.builtin"; then
    echo ext4 >> boot-modules
  fi
  for mod in $(cat boot-modules) virtio_blk dummy ${pkgs.lib.optionalString (!arm) "kvm-intel kvm-amd"}; do
    modprobe -d ${kernel.modules} -S "$release" --show-depends "$mod"
  done | awk '$1=="insmod" && !seen[$2]++ {print $2}' | while read -r path; do
    cp "$path" "$modules/"
  done
  test -f "$modules/overlay.ko.xz"
  cp --remove-destination ${overlay} "$modules/overlay.ko.xz"
  # ext4 and StoreFS share the JBD2 and mbcache dependencies. Stage
  # StoreFS separately since the stock module tree has no entry for it.
  cp ${storefs} "$modules/storefs.ko.xz"
  echo storefs >> boot-modules
  if test -f "$modules/erofs.ko.xz"; then
    cp --remove-destination ${erofs} "$modules/erofs.ko.xz"
  fi
  cp ${kernel.modules}/"$modules"/modules.{builtin,builtin.modinfo,order} "$modules/"
  depmod -b "$PWD" "$release"
  rm "$modules"/modules.{builtin.modinfo,order}
  archive() {
    find . -exec touch -h -d @1 {} +
    find . | sort | cpio --quiet --reproducible --owner 0:0 -o -H newc | zstd -q -1 -T1
  }
  archive > $out/initrd
  gzip -dc ${tools} | cpio -idu --quiet
  # BusyBox mount without -t otherwise only tries drivers already registered.
  printf '%s\n' ext4 xfs btrfs '*' > etc/filesystems
  archive > $out/tools-initrd
''

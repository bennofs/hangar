{
  lib,
  stdenv,
  linux,
  runCommand,
  binutils,
  pkgsStatic,
  cpio,
  kmod,
  xz,
  zstd,
}:

let
  inherit (linux) version;
  x86 = stdenv.hostPlatform.isx86_64;
in
{
  pasiv-kernel =
    runCommand "pasiv-kernel-${version}"
      {
        nativeBuildInputs = lib.optional x86 binutils;
      }
      ''
        for option in PAGE_REPORTING PSI BLK_DEV_INITRD DEVTMPFS; do
          grep -qx "CONFIG_$option=y" ${linux.configfile} || {
            echo "Missing CONFIG_$option in guest kernel" >&2
            exit 1
          }
        done
        mkdir "$out"
        ${
          if x86 then
            ''
              # Preserve the ELF load segments and PVH entry note for direct boot.
              strip -o "$out/kernel" ${linux.dev}/vmlinux
            ''
          else
            ''
              cp ${linux}/Image "$out/kernel"
            ''
        }
      '';

  pasiv-initrd =
    runCommand "pasiv-initrd-${version}"
      {
        nativeBuildInputs = [
          cpio
          kmod
          xz
          zstd
        ];
      }
      ''
        mkdir "$out"
        bash ${../scripts/initramfs.sh} ${linux.modDirVersion} ${linux.modules} ${pkgsStatic.busybox}/bin/busybox > "$out/initrd"
      '';
}

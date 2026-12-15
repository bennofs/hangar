# A GPT disk with a removable-media EFI loader and no Pasiv agent.
{ pkgs ? import (import ../pin.nix) {} }:
let
  arm = pkgs.stdenv.hostPlatform.isAarch64;
  loader = if arm then "BOOTAA64.EFI" else "BOOTX64.EFI";
  target = if arm then "arm64-efi" else "x86_64-efi";
  kernel = if arm then "Image" else "bzImage";
  guest = (import ../default.nix { inherit pkgs; }).guest;
in pkgs.runCommand "pasiv-uefi.raw" {
  nativeBuildInputs = with pkgs; [ grub2_efi gptfdisk mtools dosfstools cpio gzip ];
} ''
  mkdir tree
  cd tree
  gzip -dc ${guest}/initrd | cpio -id
  rm init
  ln -s busybox sh
  cat > init <<'SCRIPT'
  #!/sh
  export PATH=/:/bin
  /busybox mkdir -p /bin /proc /sys /dev /www
  /busybox mount -t proc proc /proc
  /busybox --install -s /bin
  mount -t sysfs sys /sys
  mount -t devtmpfs dev /dev
  for mod in /mods/*; do insmod "$mod"; done
  ip link set eth0 up
  udhcpc -i eth0 -s /lease
  while ! ip -6 route show | grep -q '^default'; do sleep 1; done
  while ! ip -6 addr show dev eth0 | grep 'scope global' | grep -qv tentative; do sleep 1; done
  { ip addr show dev eth0; ip route; ip -6 route; } >/www/index.html
  exec httpd -f -h /www
  SCRIPT
  cat > lease <<'SCRIPT'
  #!/sh
  case "$1" in
    bound|renew)
      ip addr add "$ip/$mask" dev eth0
      ip route replace default via "$router"
      ;;
  esac
  SCRIPT
  chmod +x init lease
  find . | cpio -o -H newc | gzip > ../initrd
  cd ..
  cat > grub.cfg <<'GRUB'
  linux /kernel console=${if arm then "ttyAMA0" else "ttyS0"}
  initrd /initrd
  boot
  GRUB
  grub-mkstandalone -O ${target} -o ${loader} boot/grub/grub.cfg=grub.cfg kernel=${pkgs.linux_6_18}/${kernel} initrd=initrd
  truncate -s 96M esp
  mkfs.fat -F32 esp
  mmd -i esp ::EFI ::EFI/BOOT
  mcopy -i esp ${loader} ::EFI/BOOT/
  truncate -s 100M "$out"
  sgdisk -n 1:2048:+96M -t 1:ef00 "$out"
  dd if=esp of="$out" bs=1M seek=1 conv=notrunc
''

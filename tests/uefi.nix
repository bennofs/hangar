# A GPT disk with a removable-media EFI loader and no Pasiv agent.
{ pkgs ? import (import ../pin.nix) {} }:
let
  arm = pkgs.stdenv.hostPlatform.isAarch64;
  loader = if arm then "BOOTAA64.EFI" else "BOOTX64.EFI";
  target = if arm then "arm64-efi" else "x86_64-efi";
  # ARM64 uses the uncompressed kernel Image.
  espMiB = if arm then 96 else 48;
  kernel = if arm then "Image" else "bzImage";
  guest = (import ../default.nix { inherit pkgs; }).guest;
in pkgs.runCommand "pasiv-uefi.raw" {
  nativeBuildInputs = with pkgs; [ grub2_efi gptfdisk mtools dosfstools e2fsprogs cpio gzip xz kmod ];
} ''
  mkdir tree
  cd tree
  gzip -dc ${guest}/initrd | cpio -id
  rm init
  for mod in button evdev efivarfs; do
    modprobe -d ${pkgs.linux_6_18.modules} -S ${pkgs.linux_6_18.modDirVersion} --show-depends "$mod"
  done | awk '$1=="insmod" { print $2 }' | while read -r path; do
    xz -dc "$path" > "mods/$(basename "$path" .xz)"
  done
  cat > init <<'SCRIPT'
  #!/bin/sh
  export PATH=/bin
  mkdir -p /proc /sys /dev /www
  mount -t proc proc /proc
  mount -t sysfs sys /sys
  mount -t devtmpfs dev /dev
  for mod in /mods/*; do insmod "$mod"; done
  # Treat a power button input event as a request to shut down.
  for input in /sys/class/input/event*; do
    if grep -qi 'power button' "$input/device/name"; then
      (dd if="/dev/input/$(basename "$input")" bs=24 count=1 && poweroff -f) >/dev/null &
    fi
  done
  ip link set eth0 up
  udhcpc -i eth0 -s /lease
  while ! ip -6 addr show dev eth0 | grep 'scope global' | grep -qv tentative; do sleep .05; done
  { ip addr show dev eth0; ip route; ip -6 route; } >/www/index.html
  # Sector 1024 is between the GPT and the EFI partition. Report whether
  # this disk already booted, then persist a marker for live disk copies.
  if dd if=/dev/vda bs=512 skip=1024 count=1 2>/dev/null | grep -q booted; then
    echo prior-boot >>/www/index.html
  fi
  echo booted | dd of=/dev/vda bs=512 seek=1024 conv=notrunc,fsync
  mount -t efivarfs efivarfs /sys/firmware/efi/efivars
  {
    for var in SecureBoot SetupMode; do
      value=$(od -An -tu1 /sys/firmware/efi/efivars/"$var"-* | awk '{print $5}')
      echo "$var $value"
    done
    if [ -c /dev/tpm0 ]; then
      echo "TPM $(cat /sys/class/tpm/tpm0/tpm_version_major)"
      echo "PCR0 $(cat /sys/class/tpm/tpm0/pcr-sha256/0)"
      # TPM2_ReadClock returns the persistent reset counter at byte 26.
      exec 3<>/dev/tpm0
      printf '\200\001\000\000\000\012\000\000\001\201' >/command
      cat /command >&3
      dd bs=4096 count=1 <&3 >/clock 2>/dev/null
      exec 3>&-
      echo "resets $(od -An -tx1 -j26 -N4 /clock | tr -d ' ')"
    fi
  } >>/www/index.html
  exec httpd -f -h /www
  SCRIPT
  cat > lease <<'SCRIPT'
  #!/bin/sh
  case "$1" in
    bound|renew)
      ip addr add "$ip/$mask" dev eth0
      ip route del default 2>/dev/null || :
      if [ -n "$router" ]; then ip route replace default via "$router"; fi
      ;;
  esac
  SCRIPT
  chmod +x init lease
  find . | cpio -o -H newc | gzip > ../initrd
  cd ..
  cat > grub.cfg <<'GRUB'
  # Cloud Hypervisor hides the KVM clock in Windows mode and has no PIT.
  # Give this Linux probe a nominal TSC frequency for early timer setup.
  linux /kernel quiet ${if arm then "" else "tsc_early_khz=2300000"} console=${if arm then "ttyAMA0" else "ttyS0"}
  initrd /initrd
  boot
  GRUB
  grub-mkstandalone --locales="" --fonts="" --themes="" --install-modules="normal linux boot" -O ${target} -o ${loader} boot/grub/grub.cfg=grub.cfg kernel=${pkgs.linux_6_18}/${kernel} initrd=initrd
  truncate -s ${toString espMiB}M esp
  mkfs.fat -F32 esp
  mmd -i esp ::EFI ::EFI/BOOT
  mcopy -i esp ${loader} ::EFI/BOOT/
  # A separate Linux data partition exercises offline trim beside the ESP.
  truncate -s 16M data
  mkfs.ext4 -q -F data
  truncate -s ${toString (espMiB + 20)}M "$out"
  sgdisk -n 1:2048:+${toString espMiB}M -t 1:ef00 -n 2:0:+16M -t 2:8300 "$out"
  dd if=esp of="$out" bs=1M seek=1 conv=notrunc
  dd if=data of="$out" bs=1M seek=${toString (espMiB + 1)} conv=notrunc
''

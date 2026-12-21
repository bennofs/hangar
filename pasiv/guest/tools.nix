# Keep the dynamic tools outside the guest's writable Nix store. This avoids
# partial store paths that would be replaced by installs or garbage collection.
{ pkgs }:
pkgs.runCommand "pasiv-initrd-tools" {
  nativeBuildInputs = with pkgs; [ cpio gzip glibc.bin patchelf ];
} ''
  mkdir -p bin lib etc/ssl/certs var/tmp
  cp ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt etc/ssl/certs/ca-certificates.crt
  cp ${pkgs.e2fsprogs.out}/etc/mke2fs.conf etc/
  cp ${pkgs.skopeo}/bin/.skopeo-wrapped bin/skopeo
  cp ${pkgs.curl.bin}/bin/curl ${pkgs.umoci}/bin/umoci \
    ${pkgs.e2fsprogs.bin}/bin/mkfs.ext4 ${pkgs.xfsprogs.bin}/bin/mkfs.xfs \
    ${pkgs.coreutils}/bin/dd bin/
  chmod u+w bin/*
  for exe in bin/*; do
    ldd "$exe" || true
  done | awk '{for(i=1;i<=NF;i++) if ($i ~ /^\/nix\/store\//) print $i}' |
    sort -u | while read -r lib; do install "$lib" lib/; done
  # Only change the existing ELF interpreter. Adding a new RPATH segment
  # corrupts some Go executables (including umoci). Scope the library path
  # to these programs so packages installed with Nix use their own libraries.
  mkdir libexec
  for exe in bin/*; do
    if loader=$(patchelf --print-interpreter "$exe" 2>/dev/null); then
      patchelf --set-interpreter "/lib/$(basename "$loader")" "$exe"
      mv "$exe" libexec/
      printf '%s\n' '#!/bin/sh' 'export LD_LIBRARY_PATH=/lib' \
        "exec /libexec/$(basename "$exe") \"\$@\"" > "$exe"
      chmod +x "$exe"
    fi
  done
  # The static Nix CLI needs no daemon or pre-populated store database.
  mkdir -p etc/nix usr/bin nix/var/nix
  cp -L ${pkgs.pkgsStatic.nix}/bin/nix bin/
  cp -L ${pkgs.pkgsStatic.nix}/libexec/nix-nswrapper libexec/
  for app in nix-build nix-channel nix-collect-garbage nix-env nix-hash nix-instantiate nix-shell nix-store; do
    ln -s nix "bin/$app"
  done
  ln -s /bin/env usr/bin/env
  echo 'root:x:0:0:root:/root:/bin/sh' > etc/passwd
  echo 'root:x:0:' > etc/group
  echo 'nixbld1:x:30001:30000:Nix build user:/var/empty:/bin/false' >> etc/passwd
  echo 'nixbld:x:30000:nixbld1' >> etc/group
  cat > etc/nix/nix.conf <<'EOF'
  experimental-features = nix-command flakes
  build-users-group = nixbld
  max-jobs = 1
  ssl-cert-file = /etc/ssl/certs/ca-certificates.crt
  nix-path = nixpkgs=flake:nixpkgs
  EOF
  install -m755 ${./nix-boot.sh} bin/pasiv-nix-boot
  find . -exec touch -h -d @1 {} +
  find . | sort | cpio --quiet --reproducible --owner 0:0 -o -H newc | gzip -n -1 > "$out"
''

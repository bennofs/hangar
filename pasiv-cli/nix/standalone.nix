{ pkgs, guestNix, client, coordinator, builder }:
let
  tools = map pkgs.lib.getBin (with pkgs; [
    client coordinator builder guestNix gitMinimal mercurial erofs-utils wireguard-tools iproute2 lvm2 e2fsprogs bash coreutils util-linux
  ]) ++ [ pkgs.cacert ];
  closure = pkgs.closureInfo { rootPaths = tools; };
  path = pkgs.lib.makeBinPath tools + ":" + pkgs.lib.makeSearchPath "sbin" tools;
in pkgs.runCommand "pasiv-nix-bootstrap" {
  nativeBuildInputs = [ pkgs.erofs-utils ];
} ''
  mkdir store "$out"
  while read -r p; do
    cp -a "$p" store/
  done < ${closure}/store-paths
  mkfs.erofs --quiet --all-root -b4096 -T 1 -U 00000000-0000-0000-0000-000000000000 \
    "$out/pasiv-nix-bootstrap.erofs" store
  cp ${closure}/registration "$out/pasiv-nix-registration"
  echo '${path}' > "$out/pasiv-nix-path"
''

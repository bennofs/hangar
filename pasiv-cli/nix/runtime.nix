{ pkgs, guestNix, client, builder }:
let
  tools = map pkgs.lib.getBin (with pkgs; [
    client builder guestNix gitMinimal mercurial erofs-utils wireguard-tools iproute2 lvm2 e2fsprogs bash coreutils util-linux
  ]) ++ [ pkgs.cacert ];
  path = pkgs.lib.makeBinPath tools + ":" + pkgs.lib.makeSearchPath "sbin" tools;
in pkgs.runCommand "pasiv-runtime" {} ''
  mkdir "$out"
  echo '${path}' > "$out/path"
  cp ${./nix-boot.sh} "$out/boot"
  chmod +x "$out/boot"
''

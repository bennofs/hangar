{ pkgs, client, coordinator, builder }:
pasiv:
let
  tools = map pkgs.lib.getBin (with pkgs; [
    client coordinator builder nix wireguard-tools iproute2 lvm2 e2fsprogs bash coreutils util-linux
  ]) ++ [ pkgs.cacert ];
  closure = pkgs.closureInfo { rootPaths = tools; };
  path = pkgs.lib.makeBinPath tools + ":" + pkgs.lib.makeSearchPath "sbin" tools;
  bootstrap = pkgs.runCommand "pasiv-nix-bootstrap.erofs" {
    nativeBuildInputs = [ pkgs.erofs-utils ];
  } ''
    mkdir store
    while read -r p; do
      cp -a "$p" store/
    done < ${closure}/store-paths
    mkfs.erofs -T 1 -U 00000000-0000-0000-0000-000000000000 "$out" store
  '';
  guest = pasiv.guest.overrideAttrs (old: {
    buildCommand = assert builtins.match ".*btrfs overlay tun.*" old.buildCommand != null;
      assert builtins.match ".*archive > .out/tools-initrd.*" old.buildCommand != null;
      builtins.replaceStrings [ "btrfs overlay tun" "archive > $out/tools-initrd" ]
        [ "btrfs overlay erofs dm-mod loop tun" ''
          cp ${bootstrap} etc/pasiv-nix-bootstrap.erofs
          cp ${closure}/registration etc/pasiv-nix-registration
          echo '${path}' > etc/pasiv-nix-path
          archive > $out/tools-initrd
        '' ] old.buildCommand;
  });
in pasiv.overrideAttrs (old: {
  passthru = old.passthru // { inherit guest; };
  buildCommand = builtins.replaceStrings [ (toString pasiv.guest) ] [ (toString guest) ] old.buildCommand;
})

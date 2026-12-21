# Pasiv preloads stock ext4 and StoreFS before checkpointing. Add the
# drivers for local loop images and shared PMEM layers to that same boot.
pasiv:
let
  guest = pasiv.guest.overrideAttrs (old: {
    buildCommand = assert builtins.match ".*btrfs overlay tun.*" old.buildCommand != null;
      builtins.replaceStrings [ "btrfs overlay tun" ]
        [ "btrfs overlay erofs dm-mod loop tun" ] old.buildCommand;
  });
in pasiv.overrideAttrs (old: {
  passthru = old.passthru // { inherit guest; };
  buildCommand = builtins.replaceStrings [ (toString pasiv.guest) ] [ (toString guest) ] old.buildCommand;
})

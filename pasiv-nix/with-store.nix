# Enable the extra drivers in the same Pasiv kernel and initrd. Keep
# Pasiv's overlay module, PMEM patches, module indexes and VMM closure intact.
pasiv:
let
  guest = pasiv.guest.overrideAttrs (old: {
    buildCommand = assert builtins.match ".*btrfs overlay tun.*" old.buildCommand != null;
      builtins.replaceStrings [ "btrfs overlay tun" ] [ "btrfs overlay erofs dm-mod loop tun" ] old.buildCommand;
  });
in pasiv.overrideAttrs (old: {
  passthru = old.passthru // { inherit guest; };
  buildCommand = builtins.replaceStrings [ (toString pasiv.guest) ] [ (toString guest) ] old.buildCommand;
})

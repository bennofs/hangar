# Resolve upstream dependencies first. The out-of-tree storefs module
# belongs in the guest index and boot list only.
pasiv:
let
  depmod = ''depmod -b "$PWD" "$release"'';
  guest = pasiv.guest.overrideAttrs (old: {
    buildCommand = assert builtins.match ".*btrfs overlay tun.*depmod -b.*" old.buildCommand != null;
      builtins.replaceStrings [ "btrfs overlay tun" depmod ] [
        "btrfs overlay erofs dm-mod loop tun"
        ''
          cp ${pasiv.guest.storefs} "$modules/storefs.ko"
          echo storefs >> boot-modules
          ${depmod}
        ''
      ] old.buildCommand;
  });
in pasiv.overrideAttrs (old: {
  passthru = old.passthru // { inherit guest; };
  buildCommand = builtins.replaceStrings [ (toString pasiv.guest) ] [ (toString guest) ] old.buildCommand;
})

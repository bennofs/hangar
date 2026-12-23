{ pkgs, modulesPath, coordinator, ... }:
{
  imports = [ "${modulesPath}/profiles/minimal.nix" ];
  system.stateVersion = "26.05";
  boot.loader.grub.enable = false;
  boot.kernel.enable = false;
  boot.initrd.enable = false;
  boot.nixStoreMountOpts = [ "rw" ];
  fileSystems."/" = { device = "/dev/vda"; fsType = "ext4"; };
  networking.useDHCP = false;
  networking.usePredictableInterfaceNames = false;
  # Pasiv supplies the kernel command line and configures eth0 in the initrd.
  networking.resolvconf.enable = false;
  environment.etc."systemd/network/10-pasiv.link".text = ''
    [Match]
    OriginalName=eth*
    [Link]
    NamePolicy=keep
  '';
  networking.firewall.enable = false;
  networking.hostName = "pasiv-store";
  nix.settings.experimental-features = [ "nix-command" "flakes" ];
  nix.settings.max-jobs = 1;
  environment.systemPackages = with pkgs; [
    coordinator nix wireguard-tools iproute2 lvm2 erofs-utils util-linux
  ];
  environment.etc."pasiv-nix.json".source = "/var/lib/pasiv-nix/coordinator.json";
  environment.etc."pasiv-nix-registration".text = "";
  systemd.services.pasiv-store = {
    wantedBy = [ "multi-user.target" ];
    after = [ "network.target" ];
    path = with pkgs; [ nix iproute2 wireguard-tools erofs-utils lvm2 util-linux coreutils gnutar gzip ];
    serviceConfig = {
      ExecStart = "${coordinator}/bin/pasiv-nix-coordinator serve";
      Restart = "on-failure";
      TimeoutStopSec = "infinity";
      KillMode = "mixed";
    };
    preStart = ''
      /run/busybox sh ${./nix-boot.sh} coordinator-network
    '';
  };
}

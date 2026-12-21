packages: { config, lib, pkgs, ... }:
let
  cfg = config.services.pasiv;
  package = packages.${pkgs.stdenv.hostPlatform.system}.default;
  incoming = pkgs.writeText "pasiv-incoming.nft" cfg.incomingRules;
in {
  options.services.pasiv = {
    enable = lib.mkEnableOption "Pasiv VM isolation";
    ipv4Subnet = lib.mkOption {
      type = lib.types.strMatching "[0-9.]+/[0-9]+";
      default = "10.192.0.0/10";
      description = "IPv4 CIDR for guest leases. The first host address is the gateway.";
    };
    ipv6Subnet = lib.mkOption {
      type = lib.types.strMatching "[0-9A-Fa-f:]+/[0-9]+";
      default = "fd84:7061:7370::/44";
      description = "IPv6 CIDR for routed guest /64 prefixes.";
    };
    incomingRules = lib.mkOption {
      type = lib.types.lines;
      default = "";
      description = "Additional nftables rules for new external inbound connections to uplinked VMs.";
    };
  };
  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ package ];
    boot.kernelModules = [ "kvm" "fuse" "tun" "sch_ingress" "cls_flower" "cls_matchall" "act_mirred" "act_vlan" "act_gact" "nf_tables" "nft_masq" ];
    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 1;
      "net.ipv6.conf.all.forwarding" = 1;
      "vm.overcommit_memory" = lib.mkDefault 1;
    };
    environment.etc."pasiv/incoming.nft".source = incoming;
    systemd.services.pasiv = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" "systemd-modules-load.service" ];
      reloadTriggers = [ incoming ];
      environment.PASIV_INCOMING_RULES_FILE = "/etc/pasiv/incoming.nft";
      serviceConfig = {
        ExecStart = "${package}/bin/pasivd --ipv4-subnet ${cfg.ipv4Subnet} --ipv6-subnet ${cfg.ipv6Subnet}";
        ExecReload = "${package}/bin/pasivd reload";
        StateDirectory = "pasiv";
        StateDirectoryMode = "0700";
        Restart = "on-failure";
      };
    };
  };
}

packages: { config, lib, pkgs, ... }:
let
  cfg = config.services.pasiv;
  package = packages.${pkgs.stdenv.hostPlatform.system}.default;
  loopback = if cfg.weirwallAddress == null then null else
    builtins.match "(127[.][0-9]+[.][0-9]+[.][0-9]+):([0-9]+)" cfg.weirwallAddress;
  address = builtins.elemAt loopback 0;
  port = builtins.elemAt loopback 1;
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
    weirwallAddress = lib.mkOption {
      type = lib.types.nullOr (lib.types.strMatching "([0-9.]+|[[][0-9a-fA-F:.]+[]]):[0-9]+");
      default = null;
      example = "127.0.0.1:8080";
      description = "Numeric Weirwall endpoint (IPv4:port or [IPv6]:port) exposed on TCP 1055 at each uplink gateway of the same family. Use IPv4 for host loopback.";
    };
    incomingRules = lib.mkOption {
      type = lib.types.lines;
      default = "";
      description = "Additional nftables rules for new external inbound connections to uplinked VMs.";
    };
  };
  config = lib.mkIf cfg.enable {
    # Pasiv checks the individual lease before the NixOS input chain.
    networking.firewall = lib.mkIf (loopback != null) {
      extraInputRules = lib.mkIf config.networking.nftables.enable ''
        iifname "pz*" ip saddr ${cfg.ipv4Subnet} ip daddr ${address} tcp dport ${port} ct status dnat accept
      '';
      extraCommands = lib.mkIf (!config.networking.nftables.enable) ''
        iptables -w -A nixos-fw -i pz+ -s ${cfg.ipv4Subnet} -d ${address} -p tcp --dport ${port} -m conntrack --ctstate DNAT -j nixos-fw-accept
      '';
    };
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
        ExecStart = "${package}/bin/pasivd --ipv4-subnet ${cfg.ipv4Subnet} --ipv6-subnet ${cfg.ipv6Subnet}"
          + lib.optionalString (cfg.weirwallAddress != null) " --weirwall-address ${cfg.weirwallAddress}";
        ExecReload = "${package}/bin/pasivd reload";
        StateDirectory = "pasiv";
        StateDirectoryMode = "0700";
        Restart = "on-failure";
      };
    };
  };
}

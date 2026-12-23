packages: { config, lib, pkgs, ... }:
let
  cfg = config.services.pasiv;
  protected = weight: {
    CPUWeight = lib.mkDefault weight;
    IOWeight = lib.mkDefault weight;
    MemoryMin = lib.mkDefault "128M";
    MemoryLow = lib.mkDefault "256M";
  };
  package = packages.${pkgs.stdenv.hostPlatform.system}.default;
  loopback = if cfg.weirwallAddress == null then null else
    builtins.match "(127[.][0-9]+[.][0-9]+[.][0-9]+):([0-9]+)" cfg.weirwallAddress;
  address = builtins.elemAt loopback 0;
  port = builtins.elemAt loopback 1;
  incoming = pkgs.writeText "pasiv-incoming.nft" cfg.incomingRules;
in {
  options.services.pasiv = {
    enable = lib.mkEnableOption "Pasiv VM isolation";
    hostHeadroomMiB = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 512;
      description = "Memory kept outside the aggregate Pasiv workload limit, capped at half of host RAM. An explicit pasiv.slice MemoryMax takes precedence.";
    };
    protectSshSessions = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Keep SSH sessions in recovery.slice by skipping logind registration. Disable on multi-user hosts.";
    };
    ipv4Subnet = lib.mkOption {
      type = lib.types.strMatching "[0-9.]+/[0-9]+";
      default = "10.192.0.0/10";
      description = "IPv4 CIDR for guest leases. The first host address is the gateway.";
    };
    ipv6Subnet = lib.mkOption {
      type = lib.types.strMatching "[0-9A-Fa-f:]+/[0-9]+";
      default = "fd84:7061:7370::/44";
      description = "IPv6 CIDR (/26 through /64). Each /64 provides one VM ID, including VMs without an uplink.";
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
    # Drop-ins cover optional services without creating units on machines
    # where those services are absent. NetBird may run several named clients.
    systemd.generators.pasiv = pkgs.writeShellScript "pasiv-generator" ''
      set -eu
      for service in sshd sshd@ dbus dbus-broker systemd-logind systemd-networkd \
        systemd-resolved NetworkManager dhcpcd network-setup networking \
        netbird netbird-; do
        dir="$1/$service.service.d"
        ${pkgs.coreutils}/bin/mkdir -p "$dir"
        printf '[Service]\nSlice=recovery.slice\n' > "$dir/50-pasiv.conf"
      done
      ${pkgs.coreutils}/bin/mkdir -p "$1/weirwall.service.d"
      printf '[Service]\nSlice=control.slice\nMemoryPressureWatch=yes\n' > "$1/weirwall.service.d/50-pasiv.conf"

      ${lib.optionalString (!(config.systemd.slices.pasiv.sliceConfig ? MemoryMax)) ''
        # Keep a fixed emergency margin even on high-memory hosts.
        read -r _ kib _ < /proc/meminfo
        max=$((kib - ${toString cfg.hostHeadroomMiB} * 1024))
        if (( max < kib / 2 )); then max=$((kib / 2)); fi
        ${pkgs.coreutils}/bin/mkdir -p "$1/pasiv.slice.d"
        printf '[Slice]\nMemoryMax=%sK\n' "$max" > "$1/pasiv.slice.d/50-headroom.conf"
      ''}
    '';
    # On a dedicated VM host, keep SSH recovery shells with sshd instead
    # of letting logind move them to unprotected user scopes.
    security.pam.services.sshd.rules.session.systemd.settings.class =
      lib.mkIf (config.services.openssh.enable && cfg.protectSshSessions) "none";

    systemd.slices = {
      recovery.sliceConfig = protected 1000;
      control.sliceConfig = protected 500;
      pasiv.sliceConfig = {
        CPUWeight = lib.mkDefault 100;
        IOWeight = lib.mkDefault 100;
      };
    };
    # Supervisors keep sockets and lock inodes alive across broker restarts.
    systemd.tmpfiles.rules = [ "d /run/pasiv 0700 root root -" ];
    systemd.services.pasiv = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" "systemd-modules-load.service" ];
      unitConfig.RequiresMountsFor = "/var/lib/pasiv/storage";
      reloadTriggers = [ incoming ];
      environment.PASIV_INCOMING_RULES_FILE = "/etc/pasiv/incoming.nft";
      serviceConfig = {
        Slice = "control.slice";
        # Leave descriptors for supervisor reports and storage with 4096 public clients.
        LimitNOFILE = lib.mkDefault 65536;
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

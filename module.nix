packages:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.pasiv;
  package = packages.${pkgs.stdenv.hostPlatform.system}.default;
  incoming = pkgs.writeText "pasiv-incoming.nft" cfg.incomingRules;
  inherit (lib) mkOption types;
in {
  options.services.pasiv = {
    enable = lib.mkEnableOption "pasiv microVM service";
    listen = mkOption {
      type = types.listOf types.str;
      default = [];
      example = [ "127.0.0.1:7400" "[::1]:7400" ];
      description = "HTTP API listeners in systemd ListenStream syntax. Use only on protected networks.";
    };
    incomingRules = mkOption {
      type = types.lines;
      default = "";
      example = ''iifname "wg0" ip saddr 10.20.0.0/16 tcp dport 443 accept'';
      description = ''
        Trusted nftables rules for new traffic forwarded to each VM.
        Unmatched traffic is dropped. Changes apply to running VMs on reload.
      '';
    };
    localUid = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
      description = "Sole owner of the local human socket. Null disables local access.";
    };
    oidc = mkOption {
      default = null;
      description = "OIDC issuer, audience and HTTPS JWKS endpoint or absolute public key set path. Null disables bearer tokens.";
      type = types.nullOr (types.submodule {
        options = {
          issuer = mkOption { type = types.str; };
          audience = mkOption { type = types.str; };
          clientId = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = "Public OAuth device client ID. Defaults to the API audience.";
          };
          jwks = mkOption { type = types.str; };
        };
      });
    };
    swapMiB = mkOption {
      type = types.ints.unsigned;
      default = 8192;
      description = "Swap file size. Set zero for externally provisioned swap.";
    };
  };
  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = builtins.elem pkgs.stdenv.hostPlatform.system [ "x86_64-linux" "aarch64-linux" ];
      message = "pasiv supports x86-64 and AArch64 Linux.";
    }];
    environment.etc."pasiv/incoming.nft".source = incoming;
    environment.systemPackages = [ package ];
    boot.kernelModules = [ "kvm" "tun" "bridge" "nf_tables" "nft_masq" ];
    boot.kernelParams = [ "zswap.enabled=1" ];
    systemd.tmpfiles.rules = [ "w /sys/kernel/mm/lru_gen/enabled - - - - y" ];
    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 1;
      "net.ipv6.conf.all.forwarding" = 1;
      "vm.overcommit_memory" = 1;
      "vm.swappiness" = lib.mkDefault 100;
    };
    swapDevices = lib.optional (cfg.swapMiB > 0) { device = "/var/lib/pasiv-swap"; size = cfg.swapMiB; };
    systemd.sockets.pasiv = lib.mkIf (cfg.listen != []) {
      wantedBy = [ "sockets.target" ];
      listenStreams = cfg.listen;
    };
    systemd.services.pasiv = {
      requires = lib.optional (cfg.listen != []) "pasiv.socket";
      description = "pasiv privileged broker";
      after = [ "network.target" "systemd-modules-load.service" ];
      wantedBy = [ "multi-user.target" ];
      reloadTriggers = [ incoming ];
      environment = {
        PASIV_INCOMING_RULES_FILE = "/etc/pasiv/incoming.nft";
      } // lib.optionalAttrs (cfg.localUid != null) {
        PASIV_LOCAL_UID = toString cfg.localUid;
      } // lib.optionalAttrs (cfg.oidc != null) {
        PASIV_ISSUER = cfg.oidc.issuer;
        PASIV_AUDIENCE = cfg.oidc.audience;
        PASIV_JWKS = cfg.oidc.jwks;
        PASIV_CLIENT_ID = if cfg.oidc.clientId == null then cfg.oidc.audience else cfg.oidc.clientId;
      };
      serviceConfig = {
        ExecReload = "${package}/bin/pasivd reload-firewall";
        ExecStart = "${package}/bin/pasivd";
        StateDirectory = "pasiv";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "pasiv";
        RuntimeDirectoryMode = "0755";
        Restart = "on-failure";
        RestartSec = 1;
      };
    };
  };
}

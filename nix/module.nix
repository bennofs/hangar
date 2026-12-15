self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.pasiv;
  packages = self.packages.${pkgs.stdenv.hostPlatform.system};
  toml = pkgs.formats.toml { };
  example = builtins.fromTOML (builtins.readFile ../pasiv.example.toml);
  settings =
    example
    // {
      oauth_url = "local";
      firecracker = "${packages.firecracker}/bin/firecracker";
      cloud_hypervisor = "${packages.cloud-hypervisor}/bin/cloud-hypervisor";
      kernel = "${packages.pasiv-kernel}/kernel";
      initrd = "${packages.pasiv-initrd}/initrd";
      guest = "${packages.pasiv-guest}/bin/pasiv-guest";
      runsc = "${packages.gvisor}/bin/runsc";
    }
    // cfg.settings;
  managedStore = settings.root == example.root && cfg.autoStorage;
  # Resolve the Nix-built VMMs' ELF dependencies at build time. Keep the
  # isolated roots free of unrelated files, even from the same package.
  libraries =
    name: binary:
    pkgs.runCommand "pasiv-${name}-libraries"
      {
        nativeBuildInputs = [ pkgs.pax-utils ];
      }
      ''
        set -o pipefail
        lddtree -l ${binary} | tail -n +2 > paths
        while read -r path; do
          [[ "$path" = /nix/store/* && -f "$path" ]] || exit 1
        done < paths
        paste -sd ' ' paths > "$out"
      '';
  configFile = toml.generate "pasiv.toml" settings;
in
{
  options.services.pasiv = {
    enable = lib.mkEnableOption "the pasiv sandbox daemon";

    package = lib.mkOption {
      type = lib.types.package;
      default = packages.pasiv;
      defaultText = lib.literalExpression "pasiv.packages.${pkgs.stdenv.hostPlatform.system}.pasiv";
      description = "Package providing pasiv and pasivd.";
    };

    initialImage = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = packages.pasiv-image;
      defaultText = lib.literalExpression "pasiv.packages.${pkgs.stdenv.hostPlatform.system}.pasiv-image";
      description = "OCI archive to seed public/default on an empty store, or null to skip.";
    };

    autoStorage = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Provision a sparse Btrfs image when the empty default store lacks
        reflinks. Custom store paths must support reflinks directly.
      '';
    };

    enableForwarding = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable host IPv4 and IPv6 forwarding for online sandboxes.";
    };

    settings = lib.mkOption {
      type = toml.type;
      default = { };
      example = {
        oauth_url = "https://identity.example.org/introspect";
      };
      description = ''
        Overrides for pasiv.example.toml. All runtimes and VM boot files default
        to store paths. Set oauth_url to an introspection endpoint to replace
        the default private local login. Keep secrets out of the Nix store.
      '';
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/pasiv.env";
      description = "Runtime environment file for PASIV_INTROSPECTION_AUTH.";
    };
  };

  config = lib.mkIf cfg.enable {
    boot.kernelModules = [
      "tun"
      "loop"
    ]
    ++ lib.optional managedStore "btrfs";
    boot.kernel.sysctl = lib.mkIf cfg.enableForwarding {
      "net.ipv4.ip_forward" = lib.mkDefault 1;
      "net.ipv6.conf.all.forwarding" = lib.mkDefault 1;
      "net.ipv6.conf.default.forwarding" = lib.mkDefault 1;
      "net.ipv6.conf.all.accept_ra" = lib.mkDefault 2;
      "net.ipv6.conf.default.accept_ra" = lib.mkDefault 2;
    };
    networking.firewall.extraForwardRules = lib.mkIf (
      cfg.enableForwarding && config.networking.firewall.filterForward
    ) ''iifname "pvs*" oifname != "pvs*" accept'';

    environment.systemPackages = [ cfg.package ];
    virtualisation.containers.enable = true;
    users.groups.pasiv-frontend.gid = 199999;
    users.users.pasiv-frontend = {
      isSystemUser = true;
      uid = 199999;
      group = "pasiv-frontend";
    };
    users.groups.pasiv-gvisor.gid = 199998;
    users.users.pasiv-gvisor = {
      isSystemUser = true;
      uid = 199998;
      group = "pasiv-gvisor";
      subUidRanges = [ { startUid = 1000000; count = 65535; } ];
      subGidRanges = [ { startGid = 1000000; count = 65535; } ];
    };

    systemd.services.pasiv = {
      description = "pasiv sandbox daemon";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      environment = {
        PASIV_PARENT_UNIT = "pasiv.service";
        PASIV_INITIAL_IMAGE = lib.mkIf (cfg.initialImage != null) (toString cfg.initialImage);
        PASIV_FIRECRACKER_LIBS = lib.mkIf (!(cfg.settings ? firecracker)) (
          toString (libraries "firecracker" settings.firecracker)
        );
        PASIV_CLOUD_HYPERVISOR_LIBS = lib.mkIf (!(cfg.settings ? cloud_hypervisor)) (
          toString (libraries "cloud-hypervisor" settings.cloud_hypervisor)
        );
      };
      unitConfig.RequiresMountsFor = settings.root;
      preStart = lib.mkIf managedStore (builtins.readFile ./prepare-store.sh);
      # The daemon publishes its session after recovery, image import and bind.
      postStart = lib.mkIf (settings.oauth_url == "local") ''
        until test -s /run/pasiv/session; do sleep 0.1; done
      '';
      path =
        with pkgs;
        [
          coreutils
          curl
          e2fsprogs
          iproute2
          nftables
          procps
          systemd
          util-linux
        ]
        ++ lib.optional managedStore pkgs.btrfs-progs;
      serviceConfig = {
        ExecStart = "${cfg.package}/bin/pasivd ${configFile}";
        Restart = "on-failure";
        RestartSec = 5;
      }
      // lib.optionalAttrs (settings.oauth_url == "local") {
        TimeoutStartSec = "12min";
        RuntimeDirectory = "pasiv";
        RuntimeDirectoryMode = "0700";
      }
      // lib.optionalAttrs (cfg.environmentFile != null) {
        EnvironmentFile = cfg.environmentFile;
      };
    };
  };
}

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
    removeAttrs example [ "oauth_url" ]
    // {
      kernel = "${packages.pasiv-kernel}/kernel";
      initrd = "${packages.pasiv-initrd}/initrd";
      guest = "${packages.pasiv-guest}/bin/pasiv-guest";
      runsc = "${pkgs.gvisor}/bin/runsc";
    }
    // cfg.settings;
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

    settings = lib.mkOption {
      type = toml.type;
      default = { };
      example = {
        oauth_url = "https://identity.example.org/introspect";
      };
      description = ''
        Overrides for pasiv.example.toml. Set oauth_url explicitly. The guest
        kernel, initrd, agent and runsc default to store paths. Keep secrets out of the Nix store.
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
    assertions = [
      {
        assertion = settings ? oauth_url;
        message = "Set services.pasiv.settings.oauth_url to the OAuth introspection endpoint.";
      }
    ];

    environment.systemPackages = [ cfg.package ];
    virtualisation.containers.enable = true;

    systemd.services.pasiv = {
      description = "pasiv sandbox daemon";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      unitConfig.RequiresMountsFor = settings.root;
      path = with pkgs; [
        coreutils
        curl
        e2fsprogs
        iproute2
        nftables
        procps
        systemd
        util-linux
      ];
      serviceConfig = {
        ExecStart = "${cfg.package}/bin/pasivd ${configFile}";
        Restart = "on-failure";
        RestartSec = 5;
      }
      // lib.optionalAttrs (cfg.environmentFile != null) {
        EnvironmentFile = cfg.environmentFile;
      };
    };
  };
}

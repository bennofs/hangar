{
  description = "pasiv Linux sandbox service";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      forAllSystems = nixpkgs.lib.genAttrs (import ./nix/platforms.nix);
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        rec {
          inherit (pkgs.callPackage ./nix/guest.nix { }) pasiv-kernel pasiv-initrd;
          pasiv = pkgs.callPackage ./nix/package.nix { };
          pasiv-guest = pkgs.pkgsStatic.callPackage ./nix/package.nix { guest = true; };
          default = pasiv;
        }
      );

      nixosModules.default = import ./nix/module.nix self;

      checks = forAllSystems (
        system:
        let
          host = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                system.stateVersion = "26.11";
                services.pasiv = {
                  enable = true;
                  settings.oauth_url = "https://identity.example.org/introspect";
                  environmentFile = "/run/secrets/pasiv.env";
                };
              }
            ];
          };
        in
        {
          inherit (self.packages.${system})
            pasiv
            pasiv-guest
            pasiv-kernel
            pasiv-initrd
            ;
          service = host.config.systemd.units."pasiv.service".unit;
        }
        // nixpkgs.lib.optionalAttrs (system == "x86_64-linux") {
          boot = nixpkgs.legacyPackages.${system}.callPackage ./nix/boot-check.nix {
            inherit (self.packages.${system}) pasiv-kernel pasiv-initrd;
          };
        }
      );
    };
}

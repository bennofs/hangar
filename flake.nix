{
  description = "Pasiv Linux microVM service";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, crane }: {
    packages = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        pasiv = pkgs.lib.makeOverridable (import ./package.nix) { inherit pkgs crane; };
      in {
        default = pasiv;
        inherit pasiv;
        inherit (pasiv) relai;
        fault-injection = pasiv.override { faultInjection = true; };
        fixture = import ./tests { inherit pkgs; };
        systemd = import ./tests/systemd.nix { inherit pkgs; };
        systemd-raw = import ./tests/systemd.nix { inherit pkgs; raw = true; };
        uefi = import ./tests/uefi.nix { inherit pkgs; inherit (pasiv) guest; };
        jq = pkgs.jq.bin;
      });

    nixosModules.default = import ./module.nix self.packages;
  };
}

{
  description = "Relai Ethernet proxy";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, crane }: {
    packages = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        relai = import ./package.nix { inherit pkgs crane; };
      in {
        default = relai;
        inherit relai;
        static = import ./package.nix { pkgs = pkgs.pkgsStatic; inherit crane; };
      });
  };
}

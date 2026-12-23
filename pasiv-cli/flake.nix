{
  description = "Pasiv command-line client";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
  };

  outputs = { self, nixpkgs, crane }: {
    checks = nixpkgs.lib.mapAttrs (_: packages: { compatibility = packages.pasiv-nix; }) self.packages;
    packages = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        craneLib = crane.mkLib pkgs;
        nixStore = (import ./nix/flake.nix).outputs { inherit nixpkgs; self = nixStore; };
        # Ship the pinned sources, so the tools VM builds for its own architecture.
        bootstrapSource = pkgs.runCommand "pasiv-nix-source.tar" {} ''
          cd ${./nix}
          tar --sort=name --mode=u+w --mtime=@1 --owner=0 --group=0 -cf "$out" \
            flake.lock *.nix *.sh go.mod go.sum *.go cmd native
        '';
        cli = {
          src = pkgs.lib.cleanSourceWith {
            src = ./.;
            filter = path: type: craneLib.filterCargoSources path type || path == toString ./nix/nix-boot.sh || path == toString ./nix/preboot.sh || path == toString ./nix/install.sh;
          };
          strictDeps = true;
        };
        init = arch: cross:
          let
            native = system == "${arch}-linux";
            guest = crane.mkLib (if native then pkgs.pkgsStatic else cross);
          in guest.buildPackage ({
            src = guest.cleanCargoSource ./init;
            strictDeps = true;
            doCheck = false;
          } // pkgs.lib.optionalAttrs (!native) {
            # Use the cached musl cross toolchain, but link without a guest loader.
            RUSTFLAGS = "-C target-feature=+crt-static";
          });
      in rec {
        default = pasiv;
        inherit (nixStore.packages.${system}) bootstrap coordinator client builder adapter;
        pasiv-nix = nixStore.packages.${system}.default;
        nix-weir = nixStore.packages.${system}.weir;
        pasiv = craneLib.buildPackage (cli // {
          cargoArtifacts = craneLib.buildDepsOnly cli;
          nativeCheckInputs = [ pkgs.git pkgs.gnutar ];
          PASIV_NIX_BOOTSTRAP_SRC = bootstrapSource;
          PASIV_NIX_WEIR_WASM = "${nix-weir}/share/pasiv-nix/pasiv_nix.wasm";
          PASIV_CLI_INIT_X86_64 = "${init "x86_64" pkgs.pkgsCross.musl64}/bin/pasiv-cli-init";
          PASIV_CLI_INIT_AARCH64 = "${init "aarch64" pkgs.pkgsCross.aarch64-multiplatform-musl}/bin/pasiv-cli-init";
        });
      });
  };
}

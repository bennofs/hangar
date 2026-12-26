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
        testProgram = name: pkgs.runCommand "pasiv-${name}" {
          nativeBuildInputs = [ pkgs.nim pkgs.stdenv.cc ];
        } ''
          mkdir -p $out/bin tests
          ${pkgs.lib.optionalString (name == "faults") ''
            mkdir server guest
            cp -r ${./server/src} server/src
            cp -r ${./guest/src} guest/src
          ''}
          cd tests
          cp ${./tests/client.nim} client.nim
          cp ${./tests/support.nim} support.nim
          cp ${./tests + "/${name}.nim"} ${name}.nim
          # Keep compiler store paths out of assertions and stack traces.
          nim c --filenames:canonical --excessiveStackTrace:off \
            --nimcache:$TMPDIR/nimcache -o:$out/bin/${name} ${name}.nim
        '';
      in {
        default = pasiv;
        inherit pasiv; inherit (pasiv) guest;
        functional = testProgram "functional";
        faults = testProgram "faults";
        systemd = import ./tests/systemd.nix { inherit pkgs; };
        extrofs = import ./tests/extrofs.nix { inherit pkgs; inherit (pasiv) guest; };
        uefi = import ./tests/uefi.nix { inherit pkgs; inherit (pasiv) guest; inherit (pasiv.guest) kernel; };
        fault-injection = pasiv.override { faultInjection = true; };
      });

    nixosModules.default = import ./module.nix self.packages;
  };
}

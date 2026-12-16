{ pkgs, crane }:
let
  craneLib = crane.mkLib pkgs;
  args = {
    src = pkgs.lib.fileset.toSource {
      root = ./.;
      fileset = pkgs.lib.fileset.unions [ ./Cargo.lock ./Cargo.toml ./src ];
    };
    cargoExtraArgs = "--locked --offline";
    doCheck = false;
    strictDeps = true;
  };
in craneLib.buildPackage (args // {
  cargoArtifacts = craneLib.buildDepsOnly args;
})

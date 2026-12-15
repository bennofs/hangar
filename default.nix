{ pkgs ? import (import ./pin.nix) {}, faultInjection ? false, devBin ? null }:
let
  inherit (pkgs) lib;
  crane = builtins.fetchTarball {
    name = "source";
    url = "https://codeload.github.com/ipetkov/crane/tar.gz/5b11710bb76ad7a97764dc630775a89d34d8c019";
    sha256 = "sha256-YWX0RjFUUEPLpV0YAtHc9YNWkcR8Y7RDJ97E5Dmo5gE=";
  };
  build = p: pname: sources: flags: extra:
    let
      craneLib = import crane { pkgs = p; };
      args = {
        inherit pname;
        version = "0.1.0";
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions ([
            ./Cargo.lock ./Cargo.toml ./cli/Cargo.toml ./server/Cargo.toml ./guest/Cargo.toml
          ] ++ sources);
        };
        cargoExtraArgs = "--locked --offline " + flags;
        doCheck = false;
        strictDeps = true;
      };
    in craneLib.buildPackage (args // {
      cargoArtifacts = craneLib.buildDepsOnly args;
    } // extra);
  init = build pkgs.pkgsStatic "pasiv-init" [ ./guest/src ] "-p pasiv-guest --bins" {
    # Cargo requires a target for every workspace member, including the unselected CLI.
    postPatch = "mkdir -p cli/src && touch cli/src/main.rs";
  };
  guest = import ./guest { inherit pkgs init; };
  host = build pkgs "pasiv" [ ./cli/src ./server/src ./guest/src/lib.rs ] "-p pasiv -p pasiv-server" {
    cargoBuildExtraArgs = lib.optionalString faultInjection "--features pasiv-server/fault-injection";
  };
  # Snapshot only the two Cargo binaries so each test run uses a matching pair.
  bin = if devBin == null then "${host}/bin" else builtins.path {
    path = devBin;
    name = "pasiv-dev-bin";
    filter = path: type: type == "regular" && builtins.elem (baseNameOf path) [ "pasiv" "pasivd" ];
  };
  # Cloud Hypervisor uses a single read-only firmware image and emulated
  # variables. Secure Boot support does not enroll any keys.
  ovmf = pkgs.OVMF-cloud-hypervisor.override {
    secureBoot = true;
    systemManagementModeRequired = false;
    # ArmVirtCloudHv lacks the OVMF TPM measurement drivers.
    tpmSupport = pkgs.stdenv.hostPlatform.isx86_64;
  };
  firmware = if pkgs.stdenv.hostPlatform.isAarch64 then "CLOUDHV_EFI.fd" else "CLOUDHV.fd";
  vmms = [ pkgs.firecracker pkgs.cloud-hypervisor ];
  closure = rootPaths: "${pkgs.closureInfo { inherit rootPaths; }}/store-paths";
in pkgs.runCommand "pasiv" { nativeBuildInputs = [ pkgs.makeWrapper ]; passthru = { inherit guest host init; }; } ''
  mkdir -p $out/bin
  makeWrapper ${bin}/pasiv $out/bin/pasiv --prefix PATH : ${lib.makeBinPath [ pkgs.skopeo pkgs.curl ]}
  makeWrapper ${bin}/pasivd $out/bin/pasivd \
    --prefix PATH : ${lib.makeBinPath (vmms ++ (with pkgs; [ iproute2 nftables systemd coreutils procps ]))} \
    --set PASIV_SWTPM ${pkgs.swtpm}/bin/swtpm \
    --set PASIV_SWTPM_CLOSURE ${closure [ pkgs.swtpm ]} \
    --set PASIV_FIRMWARE ${ovmf.fd}/FV/${firmware} \
    --set PASIV_GUEST ${guest} \
    --set PASIV_CLOSURE ${closure vmms}
''

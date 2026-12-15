{ pkgs ? import (import ./pin.nix) {}, faultInjection ? false }:
let
  inherit (pkgs) lib;
  build = p: name: extra: p.rustPlatform.buildRustPackage {
    pname = name;
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ./.;
      fileset = lib.fileset.unions [ ./Cargo.lock ./Cargo.toml ./cli ./server ./guest/Cargo.toml ./guest/src ];
    };
    cargoLock.lockFile = ./Cargo.lock;
    cargoBuildFlags = extra;
    doCheck = false; # Functional tests require KVM, systemd and reflinks.
  };
  init = build pkgs.pkgsStatic "pasiv-init" [ "-p" "pasiv-guest" "--bins" ];
  guest = import ./guest { inherit pkgs init; };
  host = build pkgs "pasiv" ([ "-p" "pasiv" "-p" "pasiv-server" ] ++ lib.optionals faultInjection [ "--features" "pasiv-server/fault-injection" ]);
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
in pkgs.runCommand "pasiv" { nativeBuildInputs = [ pkgs.makeWrapper ]; passthru = { inherit guest host; }; } ''
  mkdir -p $out/bin
  makeWrapper ${host}/bin/pasiv $out/bin/pasiv --prefix PATH : ${lib.makeBinPath [ pkgs.skopeo pkgs.curl ]}
  makeWrapper ${host}/bin/pasivd $out/bin/pasivd \
    --prefix PATH : ${lib.makeBinPath (vmms ++ (with pkgs; [ iproute2 nftables systemd coreutils procps ]))} \
    --set PASIV_SWTPM ${pkgs.swtpm}/bin/swtpm \
    --set PASIV_SWTPM_CLOSURE ${closure [ pkgs.swtpm ]} \
    --set PASIV_FIRMWARE ${ovmf.fd}/FV/${firmware} \
    --set PASIV_GUEST ${guest} \
    --set PASIV_CLOSURE ${closure vmms}
''

{ pkgs ? import (import ./pin.nix) {}, faultInjection ? false }:
let
  inherit (pkgs) lib;
  build = p: name: extra: p.rustPlatform.buildRustPackage {
    pname = name;
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ./.;
      fileset = lib.fileset.unions [ ./Cargo.lock ./Cargo.toml ./cli ./server ./guest ];
    };
    cargoLock.lockFile = ./Cargo.lock;
    cargoBuildFlags = extra;
    doCheck = false; # Functional tests require KVM, systemd and reflinks.
  };
  init = build pkgs.pkgsStatic "pasiv-init" [ "-p" "pasiv-guest" "--bin" "pasiv-init" ];
  guest = import ./guest { inherit pkgs init; };
  host = build pkgs "pasiv" ([ "-p" "pasiv" "-p" "pasiv-server" ] ++ lib.optionals faultInjection [ "--features" "pasiv-server/fault-injection" ]);
  firmware = if pkgs.stdenv.hostPlatform.isAarch64 then "CLOUDHV_EFI.fd" else "CLOUDHV.fd";
  vmms = [ pkgs.firecracker pkgs.cloud-hypervisor ];
  importTools = [ host pkgs.skopeo pkgs.umoci pkgs.e2fsprogs.bin pkgs.xfsprogs.bin ];
  closure = rootPaths: "${pkgs.closureInfo { inherit rootPaths; }}/store-paths";
in pkgs.runCommand "pasiv" { nativeBuildInputs = [ pkgs.makeWrapper ]; passthru = { inherit guest host; }; } ''
  mkdir -p $out/bin
  makeWrapper ${host}/bin/pasiv $out/bin/pasiv --prefix PATH : ${lib.makeBinPath [ pkgs.skopeo pkgs.curl ]}
  makeWrapper ${host}/bin/pasivd $out/bin/pasivd \
    --prefix PATH : ${lib.makeBinPath (vmms ++ importTools ++ (with pkgs; [ skopeo curl iproute2 nftables systemd coreutils procps ]))} \
    --set PASIV_FIRMWARE ${pkgs.OVMF-cloud-hypervisor.fd}/FV/${firmware} \
    --set PASIV_DNSMASQ ${pkgs.dnsmasq}/bin/dnsmasq \
    --set PASIV_GUEST ${guest} \
    --set PASIV_CLOSURE ${closure vmms} \
    --set PASIV_FETCH_CLOSURE ${closure [ pkgs.skopeo pkgs.curl ]} \
    --set PASIV_CURL ${pkgs.curl}/bin/curl \
    --set PASIV_SKOPEO ${pkgs.skopeo}/bin/skopeo \
    --set PASIV_CA_BUNDLE ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt \
    --set PASIV_IMPORT_CLOSURE ${closure importTools}
''

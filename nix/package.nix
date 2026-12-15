{
  lib,
  rustPlatform,
  guest ? false,
  bash,
  coreutils,
  gnutar,
  skopeo,
  umoci,
  systemd,
  pkgsStatic,
  closureInfo,
}:

let
  workerTools = [
    bash
    coreutils
    gnutar
    skopeo
    umoci
  ];
  workerClosure = closureInfo { rootPaths = workerTools; };
in
rustPlatform.buildRustPackage {
  pname = if guest then "pasiv-guest" else "pasiv";
  version = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).package.version;
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
      ../tests
      ../pasiv.example.toml
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;
  cargoBuildFlags =
    if guest then
      [
        "--bin"
        "pasiv-guest"
      ]
    else
      [
        "--bin"
        "pasiv"
        "--bin"
        "pasivd"
      ];
  buildNoDefaultFeatures = guest;
  cargoTestFlags = lib.optionals guest [
    "--bin"
    "pasiv-guest"
  ];

  # The import units run with an empty root. Expose only their tools and
  # dependencies, and set PATH inside the transient unit itself.
  postPatch = lib.optionalString (!guest) ''
    substituteInPlace src/bin/pasivd/import.rs \
      --replace-fail '"/usr/bin/skopeo"' '"${lib.getExe skopeo}"' \
      --replace-fail '"/usr/bin/busybox"' '"${pkgsStatic.busybox}/bin/busybox"' \
      --replace-fail '"/bin/sh"' '"${bash}/bin/bash"' \
      --replace-fail '"systemd-run"' '"${systemd}/bin/systemd-run"' \
      --replace-fail '/usr /bin /lib /lib64' "$(paste -sd ' ' ${workerClosure}/store-paths)" \
      --replace-fail '/etc/containers /etc/ssl/certs' '/etc/containers/policy.json:/etc/containers/policy.json /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt' \
      --replace-fail '"--pipe",' '"--pipe", "--setenv=PATH=${lib.makeBinPath workerTools}",'
  '';

  meta = {
    mainProgram = if guest then "pasiv-guest" else "pasiv";
    platforms = import ./platforms.nix;
  };
}

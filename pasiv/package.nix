{ pkgs, crane, faultInjection ? false, devBin ? null }:
let
  inherit (pkgs) lib;
  build = p: pname: sources: flags: extra:
    let
      craneLib = crane.mkLib p;
      args = {
        inherit pname;
        version = "0.1.0";
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions ([
            ./Cargo.lock ./Cargo.toml ./server/Cargo.toml ./guest/Cargo.toml ./router/Cargo.toml
          ] ++ sources);
        };
        cargoExtraArgs = "--locked --offline " + flags;
        doCheck = false;
        strictDeps = true;
      };
    in craneLib.buildPackage (args // {
      cargoArtifacts = craneLib.buildDepsOnly args;
    } // extra);
  # Explicit binary targets let Cargo load members whose sources are omitted.
  init = build pkgs.pkgsStatic "pasiv-init" [ ./guest/src ] "-p pasiv-guest --bins" {
    cargoBuildExtraArgs = lib.optionalString faultInjection "--features pasiv-guest/fault-injection";
  };
  guest = import ./guest { inherit pkgs init; };
  host = build pkgs "pasiv" [ ./server/src ./router/src ./guest/src/lib.rs ] "-p pasiv-server -p pasiv-router" {
    cargoBuildExtraArgs = lib.optionalString faultInjection "--features pasiv-server/fault-injection";
  };
  # Snapshot the host binaries for development builds.
  bin = if devBin == null then "${host}/bin" else pkgs.runCommand "pasiv-dev" { nativeBuildInputs = [ pkgs.patchelf ]; buildInputs = [ pkgs.stdenv.cc.cc.lib ]; } ''
    mkdir -p $out
    cp ${builtins.path {
      path = devBin;
      name = "pasiv-dev-bin";
      filter = path: type: type == "regular" && builtins.elem (baseNameOf path) [ "pasivd" "pasiv-router" "pasiv-launch" ];
    }}/* $out/
    for exe in $out/*; do
      chmod +w "$exe"
      patchelf --set-interpreter ${pkgs.stdenv.cc.bintools.dynamicLinker} --set-rpath ${lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib pkgs.glibc ]} "$exe"
    done
  '';
  # Cloud Hypervisor uses a single read-only firmware image and emulated
  # variables. Secure Boot support does not enroll any keys.
  ovmf = pkgs.OVMF-cloud-hypervisor.override {
    secureBoot = true;
    systemManagementModeRequired = false;
    # ArmVirtCloudHv lacks the OVMF TPM measurement drivers.
    tpmSupport = pkgs.stdenv.hostPlatform.isx86_64;
  };
  firmware = if pkgs.stdenv.hostPlatform.isAarch64 then "CLOUDHV_EFI.fd" else "CLOUDHV.fd";
  # The 1 TiB Nix store exceeds Firecracker's 512 GiB guest address range
  # shared by virtio-pmem and virtio-mem. Only actual devices consume mappings.
  # Restoring draws a VM generation ID. AWS-LC seeds itself from CPU jitter
  # on first use, which costs every new VMM about 50 ms. Keep the kernel RNG.
  aws-lc = pkgs.aws-lc.overrideAttrs (old: {
    cmakeFlags = (old.cmakeFlags or []) ++ [ (lib.cmakeBool "DISABLE_CPU_JITTER_ENTROPY" true) ];
  });
  firecracker = (pkgs.firecracker.override { inherit aws-lc; }).overrideAttrs (old: {
    patches = (old.patches or []) ++ [ ./firecracker-restore.patch ./firecracker-disk.patch ];
    postPatch = (old.postPatch or "") + ''
      cp ${./snapshot_holes.rs} src/vmm/src/vstate/snapshot_holes.rs
      for arch in x86_64 aarch64; do
        substituteInPlace "src/vmm/src/arch/$arch/layout.rs" \
          --replace-fail 'pub const PAST_64BITS_MMIO_SIZE: u64 = 512 << 30;' \
                         'pub const PAST_64BITS_MMIO_SIZE: u64 = 32 << 40;'
      done
    '';
  });
  # Both architectures restore sparse RAM. Only x86-64 VMs use the TPM.
  cloudHypervisor = pkgs.cloud-hypervisor.overrideAttrs (old: {
    patches = (old.patches or []) ++ [ ./cloud-hypervisor-restore.patch ./cloud-hypervisor-disk.patch ]
      ++ lib.optional pkgs.stdenv.hostPlatform.isx86_64 ./cloud-hypervisor-tpm.patch;
    postPatch = (old.postPatch or "") + ''
      cp ${./snapshot_holes.rs} vmm/src/snapshot_holes.rs
    '';
  } // lib.optionalAttrs pkgs.stdenv.hostPlatform.isx86_64 {
    # Build just the VMM and test the patched crate. Upstream PCI tests require KVM.
    cargoBuildFlags = [ "--bin" "cloud-hypervisor" ];
    cargoTestFlags = [ "-p" "tpm" ];
  });
  # swtpm installs its Python test suite alongside the runtime.
  swtpm = pkgs.swtpm.overrideAttrs (old: {
    postInstall = (old.postInstall or "") + ''
      rm -rf "$out/libexec/installed-tests"
    '';
  });
  vmms = [ firecracker cloudHypervisor ];
  # Runs inside the VMM sandbox, so its closure must not include the daemon.
  launcher = pkgs.runCommand "pasiv-launch" {} ''
    install -D ${bin}/pasiv-launch $out/bin/pasiv-launch
  '';
  closure = rootPaths: "${pkgs.closureInfo { inherit rootPaths; }}/store-paths";
in pkgs.runCommand "pasiv" {
  nativeBuildInputs = [ pkgs.makeWrapper ];
  disallowedRequisites = [ pkgs.python3 ];
  passthru = { inherit guest host cloudHypervisor firecracker; };
} ''
  mkdir -p $out/bin
  makeWrapper ${bin}/pasivd $out/bin/pasivd \
    --prefix PATH : ${lib.makeBinPath (vmms ++ (with pkgs; [ iproute2 nftables systemd coreutils procps ]))} \
    --set PASIV_BIN $out/bin/pasivd \
    --set PASIV_SWTPM ${swtpm}/bin/swtpm \
    --set PASIV_SWTPM_CLOSURE ${closure [ swtpm ]} \
    --set PASIV_FIRMWARE ${ovmf.fd}/FV/${firmware} \
    --set PASIV_GUEST ${guest} \
    --set PASIV_CLOSURE ${closure (vmms ++ [ launcher ])} \
    --set PASIV_LAUNCH ${launcher}/bin/pasiv-launch
''

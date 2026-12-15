{ gvisor }:

# The pinned Nixpkgs package only installs runsc and the containerd shim.
# Build runsc and its standard sidecars from the same Go source tree.
gvisor.overrideAttrs (old: {
  # Nix reads the PTY master while its builder is still opening the replica.
  patches = (old.patches or [ ]) ++ [ ./gvisor-pty.patch ];
  subPackages = [
    "runsc"
    "runsc/cmd/sentry"
    "runsc/cmd/netgofer"
    "runsc/cmd/metricserver"
    "runsc/checkpointgofer"
  ];
  ldflags = old.ldflags ++ [ "-X=gvisor.dev/gvisor/runsc/version.version=release-${old.version}" ];
  postInstall = ''
    dir=$out/bin/gvisor-bin
    mkdir "$dir"
    mv "$out/bin/sentry" "$dir/gvisor_sentry"
    mv "$out/bin/metricserver" "$dir/runsc-metric-server"
    mv "$out/bin/netgofer" "$dir/runsc-netgofer"
    mv "$out/bin/checkpointgofer" "$dir/checkpointgofer"

    # These helpers have their own _start and run without libc.
    buildHelper() {
      "$CC" -O2 -ffreestanding -nostdlib -static -fno-stack-protector -no-pie \
        "runsc/$1/$1.c" -o "$dir/$2"
    }
    buildHelper procumounter gvisor-proc-umounter
    buildHelper prewarmer gvisor-sentry-prewarmer
    buildHelper fdparking runsc-fd-parking
  '';
})

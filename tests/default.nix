{ pkgs ? import (import ../pin.nix) {} }:
pkgs.runCommand "pasiv-fixture.tar" {
  nativeBuildInputs = [ pkgs.umoci pkgs.gnutar ];
} ''
  BUSYBOX=${pkgs.pkgsStatic.busybox}/bin/busybox bash ${./fixture.sh} "$out"
''

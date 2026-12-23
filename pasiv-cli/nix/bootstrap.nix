{ pkgs }:
let
  helper = pkgs.pkgsStatic.stdenv.mkDerivation {
    name = "pasiv-preboot";
    dontUnpack = true;
    buildPhase = "$CC -Os -static -s -o preboot ${./native/preboot.c}";
    installPhase = "install -Dm755 preboot $out/preboot";
  };
in pkgs.runCommand "pasiv-bootstrap.erofs" { nativeBuildInputs = [ pkgs.erofs-utils ]; } ''
  mkfs.erofs --quiet --all-root -b4096 -T 1 -U 00000000-0000-0000-0000-000000000000 "$out" ${helper}
''

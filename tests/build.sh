#!/usr/bin/env bash
# Check the build graph without compiling or modifying the checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -r Cargo.{lock,toml} flake.{nix,lock} package.nix cloud-hypervisor-tpm.patch module.nix cli server guest "$tmp/"
mkdir "$tmp/relai"
cp -r relai/{Cargo.toml,Cargo.lock,package.nix,flake.nix,flake.lock,src} "$tmp/relai/"
cd "$tmp"

graph() {
  nix eval "path:$PWD#default" --apply 'p:
    [ p.host.drvPath p.guest.drvPath p.relai.drvPath
      p.host.cargoArtifacts.drvPath p.init.cargoArtifacts.drvPath p.relai.cargoArtifacts.drvPath ]'
}

baseline=$(graph)
read -r _ host guest relai hostDeps guestDeps relaiDeps _ <<<"$baseline"
[[ -n $relaiDeps && $hostDeps != "$guestDeps" && $relaiDeps != "$hostDeps" ]]
# Evaluate Relai without the Pasiv workspace or flake.
nix eval --raw "path:$PWD/relai#default.drvPath" >/dev/null

check() {
  local file=$1 h g r hd gd rd result
  cp "$file" original
  echo '// test source edit' >> "$file"
  result=$(graph)
  mv original "$file"
  read -r _ h g r hd gd rd _ <<<"$result"
  [[ $hd == "$hostDeps" && $gd == "$guestDeps" && $rd == "$relaiDeps" ]]
  case "$2" in
    host)  [[ $h != "$host" && $g == "$guest" && $r == "$relai" ]] ;;
    guest) [[ $h == "$host" && $g != "$guest" && $r == "$relai" ]] ;;
    relai) [[ $h == "$host" && $g == "$guest" && $r != "$relai" ]] ;;
    host+guest) [[ $h != "$host" && $g != "$guest" && $r == "$relai" ]] ;;
  esac
  echo "$file rebuilds $2"
}
check cli/src/main.rs host
check server/src/lib.rs host
check guest/src/main.rs guest
check guest/src/bin/pasiv-import.rs guest
check guest/src/lib.rs host+guest
check relai/src/main.rs relai

# Relai dependency changes must leave both Pasiv builds cached.
echo '# test lockfile edit' >> relai/Cargo.lock
read -r _ h g r hd gd rd _ <<<"$(graph)"
[[ $h == "$host" && $g == "$guest" && $r != "$relai" ]]
[[ $hd == "$hostDeps" && $gd == "$guestDeps" && $rd != "$relaiDeps" ]]
echo "relai/Cargo.lock rebuilds only Relai and its dependencies"

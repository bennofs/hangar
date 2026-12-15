#!/usr/bin/env bash
# Check the build graph without compiling or modifying the checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -r Cargo.{lock,toml} default.nix pin.nix cli server guest "$tmp/"
cd "$tmp"

graph() {
  nix-instantiate --eval --strict -E '
    let p = import ./. {}; in
    [ p.host.drvPath p.guest.drvPath p.host.cargoArtifacts.drvPath p.init.cargoArtifacts.drvPath ]'
}

baseline=$(graph)
read -r _ host guest hostDeps guestDeps _ <<<"$baseline"
[[ -n $guestDeps && $hostDeps != "$guestDeps" ]]
check() {
  local file=$1 h g hd gd result
  cp "$file" original
  echo '// test source edit' >> "$file"
  result=$(graph)
  mv original "$file"
  read -r _ h g hd gd _ <<<"$result"
  [[ $hd == "$hostDeps" && $gd == "$guestDeps" ]]
  case "$2" in
    host)  [[ $h != "$host" && $g == "$guest" ]] ;;
    guest) [[ $h == "$host" && $g != "$guest" ]] ;;
    both)  [[ $h != "$host" && $g != "$guest" ]] ;;
  esac
  echo "$file rebuilds $2"
}
check cli/src/main.rs host
check server/src/lib.rs host
check guest/src/main.rs guest
check guest/src/bin/pasiv-import.rs guest
check guest/src/lib.rs both

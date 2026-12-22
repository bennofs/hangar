#!/bin/sh
# Keep the real Nix store and /run outside these disposable mounts.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
nim c --out:"$tmp/roots" roots.nim
PATH=$(dirname "$(readlink -f "$(command -v nix-store)")"):$PATH
unshare -Urm sh -ec '
  mount -t tmpfs none /run
  mount -t tmpfs none /nix/var/nix
  exec "$1" reporter
' sh "$tmp/roots"

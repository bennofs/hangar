#!/bin/sh
# Linux with user namespaces, Nim, iproute2, WireGuard and BusyBox.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
nim c --out:"$tmp/links" links.nim
unshare -Urnm sh link-fixtures.sh "$tmp/links"

#!/bin/sh
# Use a private, disposable filesystem so ENOSPC never affects the host.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
nim c --out:"$tmp/functional" "$(dirname "$0")/functional.nim"
unshare -Urm sh -ec '
    dir=$(mktemp -d)
    trap "umount $dir; rmdir $dir" EXIT
    mount -t tmpfs -o size=1m tmpfs "$dir"
    TMPDIR=$dir RELAI_TEST_TMPFS=1 "$2/functional" "$1"
' sh "$1" "$tmp"

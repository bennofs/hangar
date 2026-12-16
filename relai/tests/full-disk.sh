#!/bin/sh
# Use a private, disposable filesystem so ENOSPC never affects the host.
set -eu
exec unshare -Urm sh -ec '
    dir=$(mktemp -d)
    trap "umount $dir; rmdir $dir" EXIT
    mount -t tmpfs -o size=1m tmpfs "$dir"
    TMPDIR=$dir RELAI_TEST_TMPFS=1 python3 "$2/process.py" "$1" Process.test_full_disk
' sh "$1" "$(dirname "$0")"

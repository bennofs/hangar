#!/usr/bin/env bash
# Compatibility entry point for the Nim tutorial.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
nim c -r --out:"$tmp/functional" "$(dirname "$0")/functional.nim" "$@"

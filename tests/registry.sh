#!/usr/bin/env bash
# Live download checks on a dedicated host with a fresh reflink store.
set -euo pipefail
test "$(id -u)" = 0
bin=$1
source "$(dirname "$0")/jq.sh"
ref=${3:-docker://docker.io/library/busybox:latest}
export PASIV_ROOT=$(mktemp -d "$2/pasiv.XXXXXXXX")
export PASIV_RUN=$(mktemp -d /run/pasiv.XXXXXXXX)
export PASIV_LOCAL_UID=${SUDO_UID:-65534}
export PASIV_HOST=unix
unset PASIV_TOKEN PASIV_SCOPE
chmod 755 "$PASIV_RUN"
tmp=$(mktemp -d)
chown "$PASIV_LOCAL_UID" "$tmp"
client=(setpriv --reuid "$PASIV_LOCAL_UID" --regid "$PASIV_LOCAL_UID" --clear-groups env HOME="$tmp" "$bin")
# A disconnected client can only use the broker's Unix socket.
p() { unshare --net "${client[@]}" "$@"; }
cleanup() {
  set +e
  kill "$broker"; wait "$broker"
  rm -rf "$PASIV_ROOT" "$PASIV_RUN" "$tmp"
}
"$(dirname "$bin")/pasivd" & broker=$!
trap cleanup EXIT
for _ in {1..200}; do
  if p ls >/dev/null 2>&1; then break; fi
  sleep .02
done
if p import malformed docker://; then exit 1; fi
if p import insecure http://example.org/disk.raw --raw; then exit 1; fi
if p import missingflag https://example.org/disk.raw; then exit 1; fi
if p import bad "$ref" --client-pull; then exit 1; fi
digest=$(p import remote "$ref" | jq -er .digest)
p run pulled --from remote -- /bin/sh -c 'test -f /.pasiv.json'
p rm pulled
if p import remote "$ref" --digest "sha256:$(printf '%064d' 0)"; then exit 1; fi
p ls image --json | jq -e --arg d "$digest" 'length == 1 and all(.digest == $d) and any(.name == "remote")'
"${client[@]}" import fallback "$ref" --client-pull --digest "$digest"
if (( $# >= 4 )); then
  [[ $4 == https://* ]]
  p import disk "$4" --raw --digest "$5"
  p export disk "$tmp/disk.raw"
  hash=$(sha256sum "$tmp/disk.raw")
  test "sha256:${hash%% *}" = "$5"
fi
test "$(p ls vm --json)" = '[]'

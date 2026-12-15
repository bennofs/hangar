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
  if p list >/dev/null 2>&1; then break; fi
  sleep .02
done
if p image import malformed docker://; then exit 1; fi
if p image import insecure http://example.org/disk.raw --raw; then exit 1; fi
if p image import missingflag https://example.org/disk.raw; then exit 1; fi
if p image import bad "$ref" --client-pull; then exit 1; fi
digest=$(p image import remote "$ref" | jq -er .digest)
p image export remote "$tmp/archive"
p image import local "$tmp/archive" --digest "$digest"
p image export local "$tmp/copy"
cmp "$tmp/archive" "$tmp/copy"
if p image import remote "$ref" --digest "sha256:$(printf '%064d' 0)"; then exit 1; fi
p image list | jq -e --arg d "$digest" 'length == 2 and all(.digest == $d) and any(.name == "remote")'
"${client[@]}" image import fallback "$ref" --client-pull --digest "$digest"
if (( $# >= 4 )); then
  [[ $4 == https://* ]]
  p image import disk "$4" --raw --digest "$5"
  p image export disk "$tmp/disk.raw"
  hash=$(sha256sum "$tmp/disk.raw")
  test "sha256:${hash%% *}" = "$5"
fi
test -z "$(find "$PASIV_ROOT" -name fetch -print -quit)"

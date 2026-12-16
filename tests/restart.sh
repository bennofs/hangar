#!/usr/bin/env bash
# Real terminal sessions against an isolated broker, without image fixtures.
set -euo pipefail
bin=$(realpath "$1")
export PASIV_ROOT=$(mktemp -d "$(realpath "$2")/pasiv.XXXXXXXX")
export PASIV_RUN=$(mktemp -d /run/pasiv.XXXXXXXX)
export PASIV_LOCAL_UID=${SUDO_UID:-65534} PASIV_HOST=unix
unset PASIV_TOKEN PASIV_SCOPE
chmod 755 "$PASIV_RUN"
p() { setpriv --reuid "$PASIV_LOCAL_UID" --regid "$PASIV_LOCAL_UID" --clear-groups "$bin" "$@"; }
eventually() {
  local deadline=$((SECONDS + 30))
  until "$@" >/dev/null 2>&1; do
    if (( SECONDS >= deadline )); then echo "Timeout waiting for $*" >&2; return 1; fi
    sleep .1
  done
}
boot() {
  "$(dirname "$bin")/pasivd" >>"$PASIV_RUN/log" 2>&1 &
  broker=$!
  eventually p ls
}
cleanup() {
  local status=$?
  set +e
  if (( status )); then cat "$PASIV_RUN"/{log,*.out,*.err} >&2; fi
  p kill term 2>/dev/null
  kill "$broker"
  wait "$broker"
  rm -rf "$PASIV_ROOT" "$PASIV_RUN"
}
trap cleanup EXIT
boot
cd "$PASIV_RUN"
# Exercise both REST and WebSocket failure paths with private parser input.
echo 'sentinel_secret = [' >bad.toml
for flag in -t -d; do
  if p run bad --initrd --blank 64MiB "$flag" --relai-config "$PWD/bad.toml" 2>bad.err; then exit 1; fi
  grep -q 'invalid Relai configuration.*relai check failed' bad.err
done
test "$(grep -c 'operation=Run.*invalid Relai configuration' log)" -eq 2
if grep -q sentinel_secret log; then exit 1; fi

mkfifo main.in exec.in
exec 3<>main.in 4<>exec.in
p run term --initrd --blank 64MiB --memory 512 -t -- sh <&3 >main.out 2>main.err &
main=$!
echo 'v=main; echo ready-$v' >&3
eventually grep -q ready-main main.out
p exec term -t sh <&4 >exec.out 2>exec.err &
other=$!
echo 'v=exec; echo ready-$v' >&4
eventually grep -q ready-exec exec.out
kill -KILL "$broker"
wait "$broker" 2>/dev/null || :
boot
for session in main exec; do eventually grep -q 'terminal reconnected' "$session.err"; done
echo 'echo resumed-$v' >&3
echo 'echo resumed-$v; exit 7' >&4
eventually grep -q resumed-main main.out
eventually grep -q resumed-exec exec.out
if wait "$other"; then exit 1; else test "$?" = 7; fi
printf '\020\021' >&3
wait "$main"
p attach term <&3 >attach.out 2>attach.err &
attached=$!
echo 'echo attached-$v' >&3
eventually grep -q attached-main attach.out
kill "$broker"
wait "$broker" || :
boot
eventually grep -q 'terminal reconnected' attach.err
echo 'echo again-$v; exit' >&3
eventually grep -q again-main attach.out
wait "$attached"
p inspect term | grep -q '"running": true'
p kill term
p rm term
# A reconnected foreground shell still controls the VM lifetime.
p run term --backend cloud-hypervisor --initrd --blank 64MiB --memory 512 -t -- sh <&3 >cloud.out 2>cloud.err &
main=$!
echo 'v=cloud; echo ready-$v' >&3
eventually grep -q ready-cloud cloud.out
kill "$broker"
wait "$broker" || :
boot
eventually grep -q 'terminal reconnected' cloud.err
echo 'echo resumed-$v; exit 9' >&3
eventually grep -q resumed-cloud cloud.out
if wait "$main"; then exit 1; else test "$?" = 9; fi
trashed() { p inspect term | grep -q '"trash": true'; }
eventually trashed
p rm term
echo "terminal restart checks passed"

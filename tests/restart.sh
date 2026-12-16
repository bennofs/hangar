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
  if [[ -n ${blocked:-} ]]; then rmdir "$blocked" 2>/dev/null; fi
  p kill term 2>/dev/null
  p kill stuck 2>/dev/null
  if [[ -n ${unit:-} ]]; then systemctl reset-failed "$unit" "$worker" 2>/dev/null; fi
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

# Failed transient units can retain names without a PID or a network namespace.
id=$(p inspect term | awk -F'"' '$2 == "id" {print $4}')
[[ $id =~ ^[0-9a-f]{24}$ ]]
unit=pasiv-$id.service
worker=pasiv-relai-pv${id:0:12}.service
retain_failed() {
  if systemd-run --quiet --wait --unit="$1" /bin/false; then exit 1; fi
  test "$(systemctl show --value -p ActiveState "$1")" = failed
}
retain_failed "$unit"
retain_failed "$worker"
p kill term
for name in "$unit" "$worker"; do
  test "$(systemctl show --value -p LoadState "$name")" = not-found
done
# A direct retry must also work without an intervening kill.
retain_failed "$unit"
# A crash during ip netns add can leave just the namespace file.
touch "/run/netns/pv${id:0:12}"
test "$(p run term -d -- sleep 3600)" = "$id"
# A live mode change must recover a failed worker without a VM reboot.
p network term online
retain_failed "$worker"
p network term relai
systemctl is-active --quiet "$worker"
# Retry immediately, even if the exit monitor has not reaped the VMM yet.
systemctl stop "$unit"
test "$(p run term -d)" = "$id"
p kill term
p rm term
# A namespace path that ip cannot delete must not break another VM's
# terminal on broker restart, or allow the affected disk to be reused.
stuck=$(p run stuck --initrd --blank 64MiB --memory 512 -d)
p kill stuck
# This blank disk has no filesystem to trim. Its maintenance VM must exit.
if p disk trim stuck 2>trim.err; then exit 1; fi
test "$(systemctl show --value -p LoadState "pasiv-$stuck.service")" = not-found
test ! -e "/run/netns/pv${stuck:0:12}"
blocked=/run/netns/pv${stuck:0:12}
mkdir "$blocked"
if p kill stuck 2>cleanup.err; then exit 1; fi
grep -q 'cleanup incomplete' cleanup.err
# A reconnected foreground shell still controls the VM lifetime.
p run term --backend cloud-hypervisor --initrd --blank 64MiB --memory 512 -t -- sh <&3 >cloud.out 2>cloud.err &
main=$!
echo 'v=cloud; echo ready-$v' >&3
eventually grep -q ready-cloud cloud.out
kill "$broker"
wait "$broker" || :
boot
eventually grep -q 'terminal reconnected' cloud.err
p inspect stuck | grep -q '"state": "cleanup-required"'
for op in rm run; do
  if p "$op" stuck 2>cleanup.err; then exit 1; fi
  grep -q 'Retry pasiv kill' cleanup.err
done
rmdir "$blocked"
unset blocked
p kill stuck
test "$(p run stuck -d)" = "$stuck"
p kill stuck
p rm stuck
echo 'echo resumed-$v; exit 9' >&3
eventually grep -q resumed-cloud cloud.out
if wait "$main"; then exit 1; else test "$?" = 9; fi
trashed() { p inspect term | grep -q '"trash": true'; }
eventually trashed
p rm term
echo "terminal restart checks passed"

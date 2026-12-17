#!/usr/bin/env bash
# Run from a checkout against a dedicated NixOS test machine.
set -euo pipefail
cd "$(dirname "$0")/.."
host=${1:?usage: tests/run.sh root@host [quick|cli|full]}
mode=${2:-quick}
case $mode in
  quick|cli) pkg=$(./build --dev);;
  full) pkg=$(./build .#fault-injection);;
  *) exit 2;;
esac
paths=("$pkg")
scheme=-
if [[ $mode != cli ]]; then
  scheme=$(./build .#scheme)
  paths+=("$scheme")
fi
if [[ $mode == full ]]; then
  systemd=$(./build .#systemd)
  uefi=$(./build .#uefi)
  paths+=("$systemd" "$uefi")
fi
nix copy --to "ssh://$host" "${paths[@]}"
dir=$(ssh "$host" mktemp -d)
scp -q tests/{client,functional}.ss tests/cli.sh "$host:$dir/"
ssh "$host" bash -s -- "$dir" "$pkg" "$scheme" "${systemd:-}" "${uefi:-}" <<'REMOTE'
set -euo pipefail
cd "$1"
args=()
if [[ -n ${4:-} ]]; then
  args=(--ipv4-subnet 172.29.80.0/29 --ipv6-subnet fd2a:ba5e::/63)
  export PASIV_TEST_SUBNETS=1
fi
# A dedicated runtime test deployment can coexist with a NixOS unit
# definition on disk. Restore its original command at the end of the run.
unit=/run/systemd/system.control/pasiv.service
cleanup() {
  if [[ -f original ]]; then
    systemctl stop pasiv
    mv original "$unit"
    systemctl daemon-reload
    systemctl start pasiv
  elif [[ ${fault_daemon:-} == yes ]]; then
    systemctl stop pasiv
  fi
  rm -f client.ss functional.ss cli.sh
  rmdir "$1"
}
trap 'cleanup "$1"' EXIT
if [[ -f $unit ]] && grep -qx 'Description=Pasiv test deployment' "$unit"; then
  cp "$unit" original
  sed -i "s|^ExecStart=.*|ExecStart=$2/bin/pasivd ${args[*]}|;s|^ExecReload=.*|ExecReload=$2/bin/pasivd reload|" "$unit"
  systemctl daemon-reload
  systemctl restart pasiv
else
  if systemctl is-active --quiet pasiv; then
    test "$(systemctl show -p Transient --value pasiv)" = yes
    systemctl stop pasiv
  fi
  systemd-run --collect --unit pasiv --service-type=exec "$2/bin/pasivd" "${args[@]}"
fi
export PASIV_RESTART=1
if [[ -n ${4:-} ]]; then
  fault_daemon=yes
  export PASIV_IMAGES=1 SYSTEMD_IMAGE="$4" UEFI_IMAGE="$5"
  export PASIV_FAULTS=1 PASIV_SNAPSHOTS=1
fi
sleep 1
if [[ $3 != - ]]; then "$3/bin/scheme" --script functional.ss; fi
if [[ $3 == - ]]; then PATH="$2/bin:$PATH" bash cli.sh; fi
REMOTE

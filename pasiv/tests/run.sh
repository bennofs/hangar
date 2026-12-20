#!/usr/bin/env bash
# Run from a checkout against a dedicated NixOS test machine.
set -euo pipefail
cd "$(dirname "$0")/.."
host=${1:?usage: tests/run.sh root@host [quick|full|faults|crashes|pmem]}
mode=${2:-quick}
case $mode in
  quick) pkg=$(./build --dev);;
  full|faults|crashes|pmem) pkg=$(./build .#fault-injection);;
  *) exit 2;;
esac
paths=("$pkg")
if [[ $mode == quick || $mode == full ]]; then
  functional=$(./build .#functional)
  paths+=("$functional")
fi
if [[ $mode != quick ]]; then
  faults=$(./build .#faults)
  paths+=("$faults")
fi
if [[ $mode == full ]]; then
  systemd=$(./build .#systemd)
  uefi=$(./build .#uefi)
  paths+=("$systemd" "$uefi")
fi
nix copy --to "ssh://$host" "${paths[@]}"
dir=$(ssh "$host" mktemp -d)
ssh "$host" bash -s -- "$dir" "$pkg" "${functional:--}" "$mode" "${systemd:--}" "${uefi:--}" "${faults:--}" <<'REMOTE'
set -euo pipefail
cd "$1"
args=()
if [[ $4 == full ]]; then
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
  if [[ -n ${storage:-} ]]; then rm -rf -- "$storage"; fi
  rmdir "$1"
}
trap 'cleanup "$1"' EXIT
storage=
service_env=()
if [[ $4 != quick ]]; then
  # Use a fresh catalog on the host's reflink filesystem for each fault run.
  storage=$(mktemp -d /var/lib/pasiv-test.XXXXXXXX)
  export PASIV_TEST_ROOT=$storage
  service_env=(--setenv=PASIV_TEST_ROOT --property=Restart=on-failure)
fi
if [[ -f $unit ]] && grep -qx 'Description=Pasiv test deployment' "$unit"; then
  cp "$unit" original
  sed -i "s|^ExecStart=.*|ExecStart=$2/bin/pasivd ${args[*]}|;s|^ExecReload=.*|ExecReload=$2/bin/pasivd reload|" "$unit"
  if [[ -n ${storage:-} ]]; then
    printf '\n[Service]\nEnvironment=PASIV_TEST_ROOT=%s\nRestart=on-failure\n' "$storage" >> "$unit"
  fi
  systemctl daemon-reload
  systemctl restart pasiv
else
  if systemctl is-active --quiet pasiv; then
    test "$(systemctl show -p Transient --value pasiv)" = yes
    systemctl stop pasiv
  fi
  systemd-run "${service_env[@]}" --collect --unit pasiv --service-type=exec "$2/bin/pasivd" "${args[@]}"
fi
if [[ $4 != quick ]]; then fault_daemon=yes; fi
export PASIV_RESTART=1
if [[ $4 == full ]]; then
  export PASIV_IMAGES=1 SYSTEMD_IMAGE="$5" UEFI_IMAGE="$6"
  export PASIV_SNAPSHOTS=1
fi
if [[ $4 == crashes ]]; then
  export PASIV_CRASHES_ONLY=1
elif [[ $4 == pmem ]]; then
  export PASIV_PMEM_ONLY=1
fi
sleep 1
if [[ $3 != - ]]; then "$3/bin/functional"; fi
if [[ $7 != - ]]; then "$7/bin/faults"; fi
REMOTE

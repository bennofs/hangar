#!/usr/bin/env bash
# Run in a private mount namespace. See docs/pmem-probe.md.
set -euo pipefail
cpus=${2:-2}
if [[ $cpus == hold && $# == 2 ]]; then
    cpus=2
    set -- "$1" "$cpus" hold
fi
if [[ ! $cpus =~ ^[1-9][0-9]?$ || $cpus -gt 32 || ${3:-hold} != hold || $# -gt 3 ]]; then
    echo "expected 1-32 vCPUs and optional hold" >&2
    exit 2
fi
case ${1:-} in
    firecracker) option=(--api-sock api --log-path fc.log) ;;
    cloud-hypervisor) option=(--api-socket api) ;;
    *) echo "usage: $0 firecracker|cloud-hypervisor [vcpus] [hold]" >&2; exit 2 ;;
esac
src=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
cd "$tmp"
cleanup() {
    set +e
    if [[ -n ${fs:-} ]]; then printf x >&3; fi
    if [[ -n ${vm:-} ]]; then
        kill -KILL "$vm" 2>/dev/null
        wait "$vm" 2>/dev/null
    fi
    if [[ -n ${fs:-} ]]; then
        umount -l mnt 2>/dev/null
        kill "$fs" 2>/dev/null
        wait "$fs"
    fi
    cd /
    rm -rf "$tmp"
}
trap cleanup EXIT
touch fc.log
mkdir mnt save
mkfifo reply events
exec 4<>events
exec 3<>reply
"$src/gate" mnt "${3:-run}" <&3 >events &
fs=$!
wait_for() {
    for _ in {1..300}; do
        if "$@"; then return; fi
        sleep 0.02
    done
    echo "timeout: $*" >&2
    tail -n 15 vmm.log serial >&2
    exit 1
}
wait_for test -f mnt/gate
api() {
    curl --fail-with-body -sS --max-time 4 --unix-socket api -X "$1" -H 'Content-Type: application/json' \
        "http://localhost$2" -d "${3:-}"
}
args="console=ttyS0 quiet panic=-1 iomem=relaxed probe.cpus=$cpus"
if [[ $1 == firecracker ]]; then
    firecracker "${option[@]}" >serial 2>vmm.log &
    vm=$!
    wait_for test -S api
    api PUT /machine-config "{\"vcpu_count\":$cpus,\"mem_size_mib\":256}"
    api PUT /boot-source "{\"kernel_image_path\":\"$KERNEL\",\"initrd_path\":\"$src/initrd\",\"boot_args\":\"$args pci=off\"}"
    api PUT /pmem/gate "{\"id\":\"gate\",\"path_on_host\":\"$tmp/mnt/gate\"}"
    api PUT /actions '{"action_type":"InstanceStart"}'
else
    cloud-hypervisor --cpus boot="$cpus" --api-socket api --kernel "$KERNEL" --initramfs "$src/initrd" \
        --cmdline "$args" --pmem file="$tmp/mnt/gate" --serial tty --console off >serial 2>vmm.log &
    vm=$!
fi
expect() {
    local event
    if ! read -r -t 10 event <&4 || [[ $event != "$1" ]]; then
        echo "expected $1, got ${event:-timeout}" >&2
        tail -n 15 fc.log vmm.log serial >&2
        exit 1
    fi
}
for round in 0 1 2; do
    expect "fault $((round % 2))"
    if [[ $1 == firecracker ]]; then
        api PATCH /vm '{"state":"Paused"}'
    else
        api PUT /api/v1/vm.pause
    fi
    expect interrupt
    dest="$tmp/save/$round"
    mkdir "$dest"
    if [[ $1 == firecracker ]]; then
        api PUT /snapshot/create "{\"snapshot_type\":\"Full\",\"snapshot_path\":\"$dest/vm\",\"mem_file_path\":\"$dest/ram\"}"
    else
        api PUT /api/v1/vm.snapshot "{\"destination_url\":\"file://$dest\"}"
    fi
    if grep -q "round $round callers" serial; then
        echo 'Load completed before resume' >&2
        exit 1
    fi
    printf A >&3
    expect ready
    if [[ $1 == firecracker ]]; then
        api PATCH /vm '{"state":"Resumed"}'
    else
        api PUT /api/v1/vm.resume
    fi
done

# A subsequent fault can stop the only vCPU mid-serial transmission.
# Drain all results after the last resume.
wait_for grep -q "round 2 callers $cpus result 0x41" serial
grep "round 0 callers 1 result 0x41" serial
grep "round 1 callers $cpus result 0x41" serial
grep "round 2 callers $cpus result 0x41" serial

# Reopening the file drops the cached page. A different byte on restore
# distinguishes a replayed load from a saved register containing A.
kill -KILL "$vm"
wait "$vm" 2>/dev/null || true
unset vm
rm -f api
echo 'Restoring into a fresh VMM'
"$1" "${option[@]}" >serial 2>vmm.log &
vm=$!
wait_for test -S api
printf B >&3
expect ready
if [[ $1 == firecracker ]]; then
    api PUT /snapshot/load "{\"snapshot_path\":\"$dest/vm\",\"mem_backend\":{\"backend_type\":\"File\",\"backend_path\":\"$dest/ram\"},\"resume_vm\":true}"
else
    api PUT /api/v1/vm.restore "{\"source_url\":\"file://$dest\",\"memory_restore_mode\":\"CopyOnWrite\",\"resume\":true}"
fi
wait_for grep "round $round callers $cpus result 0x42" serial

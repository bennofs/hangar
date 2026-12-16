#!/bin/sh
# One process per row so each peak RSS is independent.
set -eu
binary=$(cargo test --locked -p relai --release --no-run --message-format=json-render-diagnostics | python3 -c '
import json,sys
for line in sys.stdin:
    obj=json.loads(line)
    if obj.get("executable") and obj["profile"]["test"]:
        print(obj["executable"])')
test -n "$binary"
echo "protocol ingress pcap MiB/s median_ms CPU_ms peak_KiB"
run_case() {
    output=$(RELAI_CASE="$*" "$binary" benchmark --ignored --nocapture) || { echo "$output" >&2; exit 1; }
    echo "$output" | sed -n "s/^RESULT //p"
}
for proto in tcp udp tls intercept fetch; do
    run_case "$proto" direct off
    for device in raw stream vhost; do
        for pcap in off on; do
            run_case "$proto" "$device" "$pcap"
        done
    done
done

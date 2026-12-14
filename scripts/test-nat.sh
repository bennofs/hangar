#!/bin/bash
set -euo pipefail
test_binary=$(cargo test --bin pasivd --no-run --message-format=json | python3 -c '
import json,sys
for record in map(json.loads,sys.stdin):
 if record.get("executable"): print(record["executable"])
')
sudo unshare --mount --net sh -ec '
 mount --make-rprivate /
 mount -t tmpfs none /run
 mkdir /run/netns
 mount -t sysfs none /sys
 exec "$1" --ignored --exact net::tests::dual_stack_nat --nocapture
' sh "$test_binary"

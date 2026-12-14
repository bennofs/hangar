# Local measurements

Five runs per row on a two-vCPU Debian 13 host with nested KVM. Debug
build, local OAuth introspection, Debian 13 container image, 512 MiB guest
memory and 8 GiB sparse ext4 disks on a loop-mounted Btrfs store. CLI
wall time in milliseconds includes the API request. Start and restore
finish on the guest agent reply. Disk delta is the median change in
host filesystem usage after a start, measured after sync.

| Backend | Snapshot | Start p50 / p95 | Snapshot p50 / p95 | Restore p50 / p95 | Disk delta |
|---|---|---:|---:|---:|---:|
| gVisor | Disk | 228 / 256 | 58 / 65 | 255 / 269 | 40 KiB |
| gVisor | Memory + disk | 231 / 242 | 114 / 121 | 244 / 277 | 40 KiB |
| Firecracker | Disk | 595 / 620 | 51 / 53 | 597 / 651 | 36 KiB |
| Firecracker | Memory + disk | 557 / 608 | 1732 / 2362 | 240 / 242 | 36 KiB |
| Cloud Hypervisor | Disk | 629 / 703 | 59 / 63 | 619 / 679 | 40 KiB |
| Cloud Hypervisor | Memory + disk | 632 / 694 | 1264 / 1395 | 1045 / 1161 | 40 KiB |

gVisor launch p95 was 281 ms idle, 531 ms with a competing launch and
318 ms during an archive import. These measurements predate concurrent
lifecycle operations.

In a separate five-run comparison, gVisor start p95 with a competing
launch went from 462 ms with the global lock to 379 ms with scoped locks.
Idle p95 went from 252 ms to 253 ms. The original run hit a guest socket
connection refusal during import. After adding connection retries during
startup, p95 during import was 571 ms. There is no paired baseline for
that phase.

At five samples the nearest-rank p95 is the slowest observation. These
are smoke measurements. Use a dedicated store and a longer run before
setting a latency budget. Disk deltas include filesystem metadata and
exclude subsequent guest writes.

```sh
PASIV_RUNS=5 cargo test --test acceptance benchmark -- --ignored --test-threads=1 --nocapture
```

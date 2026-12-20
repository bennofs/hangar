# Blocking guest checkpoints with virtio-pmem

Run from the pasiv directory on an x86-64 Linux test host with KVM and FUSE.
The probe runs the packaged VMM and a minimal trusted guest as root in a
private mount namespace. It bypasses pasivd and removes the temporary mount,
VM and snapshots on exit.

```sh
probe=$(./build .#pmem-probe)/bin/probe
sudo unshare -m "$probe" firecracker 4
sudo unshare -m "$probe" cloud-hypervisor 4
```

The optional CPU count defaults to two and accepts 1 through 32. The guest
checks the online count and pins the first caller to the highest CPU index.
For the next two checkpoints it synchronizes one caller per vCPU at a
pthread barrier. All callers in a round share one checkpoint and must
receive the same result. The host checks three original results (0x41)
and restores the final snapshot in a fresh VMM to check for 0x42.

## Protocol

The guest maps the last two pages of a 2 MiB virtio-pmem device through
/dev/mem. Successive rounds alternate pages. The guest joins all callers
before advancing to the next round.

1. The first cold load generates a FUSE read. The server disables readahead
   and leaves that request pending while the supervisor requests a VM pause.
2. When the VMM signals the blocked vCPU, Linux sends a matching FUSE
   interrupt. The server replies with a zero page so the vCPU can acknowledge
   the pause. Any caller that observes zero retries the load. An unrelated
   interrupt can release the fault but cannot authorize completion.
3. After the VMM confirms pause and full snapshot creation, the supervisor
   authorizes 0x41. A worker invalidates both pages while the FUSE loop
   services any writeback from KVM's writable mapping. The supervisor waits
   for invalidation to finish before resuming the VM.
4. The next load receives the result and the other page is cold for the next
   checkpoint. On restore the fresh mapping gets 0x42 for the saved round.

The blocking guarantee applies to the guest call. Sibling vCPUs can run until
the VMM pauses them, and callers may retry a load. The probe requires Linux
FUSE interrupt delivery and checks one VM at a time. It sets no latency bound.

Append `hold` to suppress the interrupt response as a negative control.
The pause should time out and the probe should exit with an error.

## Pasiv guest checkpoint ABI

The server attaches a 2 MiB virtio-pmem device to each VM so permission
can change without hot-plugging hardware. The VM spec field
`guest_checkpoint` defaults to false. Enabling it requires
`checkpoint: "full"`. The supervisor checks permission when handling a
request, serialized with live spec updates. Revocation does not cancel
a capture already in progress. An authorized guest can repeatedly pause
the entire pod and replace its one checkpoint.

Map the device as shared memory. Use the byte at offset 0x1fe000 for
the first request and alternate with 0x1ff000 on every subsequent request,
including after an error. Read only. Coordinate all callers in the guest
so nobody starts a new round until everyone has consumed the previous
result. A repeated load from the same page returns the same result.
Do not use the device as storage or let another driver probe these pages.

For example, on x86-64 with rdi pointing to the first byte of the
current request page, the following loop returns the result in al and
advances rdi to the next page (assuming a page-aligned mapping of the
device with bit 12 clear in its base address).

```asm
.retry:
    mov al, [rdi]
    test al, al
    jnz .done
    pause
    jmp .retry
.done:
    xor rdi, 0x1000
```

| Byte | Meaning |
| --- | --- |
| 0 | Retry the same load |
| 0x41 | Capture succeeded in the original VM |
| 0x42 | This execution resumed from the requested checkpoint |
| 0x45 | Denied, interrupted or failed before acknowledgement |

Pasiv returns zero immediately on the initial FUSE fault and invalidates
both cached pages on completion. This avoids dependence on FUSE interrupt
delivery. The supervisor captures the entire pod according to each VM's
checkpoint policy. Guest requests skip sync and memory compaction for
all members. Coordinate any required flushes before issuing the load.
Success precedes final publication, which can still fail and leave the
previous checkpoint in place. API checkpoints retain their preparation
steps and preserve the device's last result.

The per-VM helper outlives a supervisor crash. Recovery fails pending
requests, preserves completed results and resumes paused VMs. Loss of
the helper stops its VMM through systemd. The backing mount is detached
during runtime cleanup. Full snapshots from before this device was added
lack its saved state and must be discarded before upgrading.

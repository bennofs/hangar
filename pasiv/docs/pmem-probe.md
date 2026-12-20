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

# Batching mount allocations on Linux 6.12.94

This experiment targets the cost of copying a large mount namespace. Only
`copy_mnt_ns()` opts in. Each group of 32 mounts gets one bulk slab allocation
and, on SMP, one array of 32 independent counter pairs per possible CPU.
The copy holds one reference to the array. Each initialized mount takes its
own reference and drops it when freed, including after deferred RCU cleanup.
Unused slab objects go back to the cache on success or error. A short tail
or failed refill uses the original individual allocations.

The mount tree, IDs, device name copies, propagation, namespace index and
locking are unchanged. Cloning still scales with mount count. SMP builds add
one pointer per mount, and one long-lived mount can pin an entire counter
array. With 32 slots this retains 256 bytes per possible CPU plus allocator
overhead. Check slab size classes and memory use on the intended guest config
before considering deployment.

## Reproduce

Use a fresh Linux 6.12.94 source tree, an x86-64 kernel build toolchain,
static libc, static BusyBox, cpio and QEMU with KVM. From the Hangar root,
set `linux` to the absolute path of the disposable kernel tree. Both images
use the same configuration. These commands modify only the disposable
tree and a new temporary directory.

```bash
set -eu
out=$(mktemp -d)
patch_file=$PWD/mount-batch.patch
(
  cd "$linux"
  make tinyconfig
  scripts/config -e 64BIT -e SMP -e PRINTK -e TTY -e SERIAL_8250 \
    -e SERIAL_8250_CONSOLE -e BLK_DEV_INITRD -e RD_GZIP -e BINFMT_ELF \
    -e BINFMT_SCRIPT -e FUTEX -e SHMEM -e TMPFS -e PROC_FS -e SYSFS \
    -e MULTIUSER -e NAMESPACES -e USER_NS -e POSIX_TIMERS -e ACPI -e PCI \
    -e HYPERVISOR_GUEST -e PARAVIRT -e KVM_GUEST -e X86_LOCAL_APIC \
    -d CC_OPTIMIZE_FOR_SIZE -e CC_OPTIMIZE_FOR_PERFORMANCE -d SLUB_TINY \
    -d BASE_SMALL -e BUG -e KALLSYMS -e EXPERT -e HIGH_RES_TIMERS \
    -e X86_IO_APIC -e DEVTMPFS -e UNIX
  make olddefconfig
  make -j"$(nproc)" bzImage
  cp arch/x86/boot/bzImage "$out/stock"
  git apply "$patch_file"
  make -j"$(nproc)" bzImage
  cp arch/x86/boot/bzImage "$out/patched"
)
mkdir -p "$out/root"/{bin,dev,mnt,proc}
cp "$(command -v busybox)" "$out/root/bin/"
gcc -O2 -Wall -Wextra -Werror -static mount-bench.c -o "$out/root/bench"
cat > "$out/root/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bench
/bin/busybox reboot -f
INIT
chmod +x "$out/root/init"
(cd "$out/root" && find . | cpio -o -H newc | gzip -1) > "$out/init.gz"
for kernel in stock patched patched stock stock patched; do
  echo "$kernel"
  timeout 90 qemu-system-x86_64 -accel kvm -cpu host -smp 2 -m 1024 \
    -no-reboot -nodefaults -display none -serial stdio \
    -kernel "$out/$kernel" -initrd "$out/init.gz" \
    -append 'console=ttyS0 panic=1 quiet'
done
```

Look for `PASS` on every boot. Each point uses four warmups and the median
of 31 trials with directory binds between two private tmpfs mounts. The
first timing covers only `unshare(CLONE_NEWNS)`. The second covers fork
through wait, including synchronous teardown. Deferred frees can happen
later. The benchmark also tests busy unmount, independent sibling unmount,
lazy detach, namespace switching and writes via a surviving directory fd.

## Observations

Median of three per-boot medians in a two-vCPU, 1 GiB KVM guest, in
milliseconds. These are measurements of the minimal config above. The host
Debian kernel has a different config and is not the baseline.

| Added binds | Stock unshare | Patched unshare | Stock fork to wait | Patched fork to wait |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 0.628 | 0.273 | 1.034 | 0.620 |
| 5,000 | 3.046 | 1.949 | 4.419 | 3.454 |
| 10,000 | 5.802 | 3.957 | 9.084 | 7.020 |
| 20,000 | 11.873 | 8.064 | 18.774 | 15.640 |

At 10,000 binds, stock per-boot unshare medians ranged from 5.64 to
7.17 ms and patched medians from 3.64 to 4.30 ms. All six boots passed.
Both builds emitted the same six objtool unreachable-instruction warnings
during linking.

A separate diagnostic build simulated a failed refill after successful
batches. In `refill_mnt_batch()`, after decrementing `remaining`, it
substituted NULL for the pool allocation when 9000 < remaining < 9950
and zero for the slab allocation when 4000 < remaining < 4950. The suite
passed with both fallbacks. Those substitutions are absent from the patch.
This does not test real memory pressure, failure of individual allocations,
concurrent namespace churn, or non-SMP kernels.

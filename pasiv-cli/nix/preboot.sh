#!/run/busybox sh
# Shared by the tools initrd, installed clients and disposable workers.
set -eu
bb=/run/busybox
root=
case "$0" in /mnt/*) root=/mnt ;; esac
state=$root/var/lib/pasiv-nix
if [ ! -f /run/pasiv-boot ]; then
    if [ "$1" = worker ]; then
        desc=$2
        shift 2
        set -- builder "$@"
        # Shared-seed clones already have the initialized root filesystem.
        # Keep the older cold-worker path for installations without a seed.
        if [ ! -f /etc/pasiv-nix-seed ]; then
            mkfs.ext4 -q -m 0 -E nodiscard,assume_storage_prezeroed=1,lazy_journal_init=1 /dev/vda >&2
            $bb mount -t ext4 /dev/vda /mnt
            $bb mkdir -p /mnt/etc
            $bb touch /mnt/etc/pasiv-nix-template
            root=/mnt
        fi
    else
        if [ "$1" = enroll ] && [ "$#" -ge 5 ]; then
            $bb mkdir -p "$state"
            $bb chmod 700 "$state"
            printf '%s\n' "$5" > "$state/initial"
            set -- "$1" "$2" "$3" "$4"
        fi
        if [ -f "$state/boot" ]; then
            desc=$($bb cat "$state/boot")
        else
            desc=$($bb cat "$state/initial")
        fi
    fi
    read -r offset length meta size end runtime digest <<PARAMS
$desc
PARAMS
    tries=0
    while :; do
        dev=
        for f in /sys/block/pmem*/size; do
            [ -f "$f" ] && read -r sectors < "$f" && [ "$sectors" = 2147483648 ] || continue
            dir=${f%/size}
            dev=/dev/${dir##*/}
        done
        [ -b "$dev" ] && break
        tries=$((tries+1))
        [ "$tries" -lt 250 ] || exit 1
        $bb sleep 0.02
    done
    $bb mkdir -p /run/preboot /nix/store
    loop=$($bb losetup -f)
    if [ -f "$state/boot" ] || [ -f "$state/$digest.erofs" ]; then
        $bb losetup -r "$loop" "$state/$digest.erofs"
    else
        $bb losetup -r -o "$offset" "$loop" "$dev"
    fi
    $bb mount -t erofs -o ro "$loop" /run/preboot
    /run/preboot/preboot "$dev" "$meta" "$size" "$end"
    $bb umount /run/preboot
    $bb losetup -d "$loop"
    echo "$desc" > /run/pasiv-boot
    echo "$runtime" > /run/pasiv-runtime-path
    # The merged catalog already registers the entire runtime.
    : > /etc/pasiv-nix-registration
fi
runtime=$($bb cat /run/pasiv-runtime-path)
export PASIV_RUNTIME=$runtime PASIV_ROOT=$root
exec "$bb" sh "$runtime/boot" "$@"

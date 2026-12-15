# The daemon requires reflinks. On a fresh non-reflink host, keep its
# filesystem in a sparse file beside the mountpoint across reboots.
set -euo pipefail
umask 077
root=/var/lib/pasiv
storage=/var/lib/pasiv-storage
image=$storage/store.btrfs

mkdir -p "$root"
if mountpoint -q "$root"; then exit 0; fi
if [[ -L $root || -L $storage ]]; then
    echo "Refusing a symlink for the pasiv store" >&2
    exit 1
fi
if [[ ! -e $image ]]; then
    probe=$(mktemp -d "$root/.reflink.XXXXXXXX")
    trap 'rm -rf "$probe"' EXIT
    echo probe > "$probe/source"
    if cp --reflink=always "$probe/source" "$probe/copy" 2>/dev/null; then exit 0; fi
    rm -rf "$probe"
    trap - EXIT
fi
if [[ -n $(ls -A "$root") ]]; then
    echo "Refusing to mount over a nonempty pasiv store" >&2
    exit 1
fi
install -d -m 0700 "$storage"
if [[ ! -e $image ]]; then
    # Format a new temporary file only. Never reformat an existing store.
    tmp=$(mktemp "$storage/new.XXXXXXXX")
    trap 'rm -f "$tmp"' EXIT
    available=$(df -B1 --output=avail "$storage" | tail -1)
    truncate -s "$((available * 3 / 4))" "$tmp"
    mkfs.btrfs -q "$tmp"
    mv -T "$tmp" "$image"
    trap - EXIT
fi
mount -t btrfs -o loop,discard=async,nodev,nosuid "$image" "$root"
chmod 0700 "$root"

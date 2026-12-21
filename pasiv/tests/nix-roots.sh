#!/bin/sh
# Run on Linux with user namespaces, BusyBox and Nix.
set -eu
if [ "${1:-}" != inside ]; then
    exec unshare -Urm sh "$0" inside
fi
PATH=$(dirname "$(readlink -f "$(command -v nix-store)")"):$PATH
mount -t tmpfs none /run
mount -t tmpfs none /nix/var/nix
mount -t tmpfs none /mnt
sed -n -e 's|cp /bin/pasiv-nix-boot |cp /run/roots.sh |' \
    -e '/^upgrade_nix_roots() {/,/^}/p' -e '/^share_nix_roots() {/,/^}/p' \
    "$(dirname "$0")/../guest/nix-boot.sh" > /run/roots.sh
. /run/roots.sh
state=/run/pasiv-nix
roots=/nix/var/nix/gcroots
bb=busybox
export NIX_STATE_DIR=$state/nix-state NIX_STORE_DIR=/run/store NIX_REMOTE=local
export NIX_CONFIG='build-users-group ='
mkdir -p /mnt/bin "$NIX_STATE_DIR/gcroots" "$NIX_STATE_DIR/profiles" /nix/var/nix/profiles
echo selected > /run/selected
selected=$(nix-store --add /run/selected)
echo "$selected" > /run/expected
ln -s "$selected" "$NIX_STATE_DIR/gcroots/system"
ln -s "$NIX_STATE_DIR/gcroots/system" /nix/var/nix/profiles/system
upgrade_nix_roots
share_nix_roots
test "$(readlink /nix/var/nix/profiles/system)" = "$roots/system"
test "$(readlink -f /nix/var/nix/profiles/system)" = "$selected"

# Create stage 2 roots in a separate mount namespace from the reporter.
unshare -m sh -eu <<'SH'
for name in booted-system current-system generation result; do
    echo "$name" > "/run/$name-input"
    path=$(nix-store --add "/run/$name-input")
    echo "$path" >> /run/expected
    case "$name" in
        generation) ln -s "$path" /nix/var/nix/profiles/test-1-link ;;
        result) nix-store --realise "$path" --add-root /run/result >/dev/null ;;
        *)
            ln -s "$path" "/run/$name"
            ln -s "/run/$name" "/nix/var/nix/gcroots/$name"
            ;;
    esac
done
SH
nix-store --store local --gc --print-live > /run/live
sort /run/expected > /run/want
sort /run/live > /run/got
diff -u /run/want /run/got

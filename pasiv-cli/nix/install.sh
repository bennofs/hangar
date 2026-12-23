# The first invocation runs in the tools initrd with /nix on the store disk.
# Subsequent invocations run under the installed system and share its Nix DB.
set -eu
state=/var/lib/pasiv-nix
if [ "$1" = init ]; then
    mkdir -p /mnt/nix /mnt/tmp /mnt/var/lib /mnt/etc /mnt/bin /mnt/sbin
    chmod 1777 /mnt/tmp
    mount --bind /mnt/nix /nix
    mount --bind /mnt/tmp /tmp
    mkdir -p /var/lib
    mount --bind /mnt/var/lib /var/lib
    mkdir -m700 "$state"
    touch /mnt/etc/pasiv-store
    echo '{"env":["HOME=/root","PATH=/run/current-system/sw/bin:/bin"]}' > /mnt/.pasiv.json
else
    export PATH=/run/current-system/sw/bin:/bin
    exec 9>"$state/upgrade.lock"
    flock 9
    # Fence a stale CLI that read the namespace before another switch.
    installed=$(cat "$state/release")
    if [ "$installed" != "$3" ] && [ -n "$2" ] && [ "$installed" != "$2" ]; then
        echo "Store release changed during upgrade" >&2
        exit 1
    fi
fi
src=$(mktemp -d)
trap 'rm -rf "$src"' EXIT
tar -xf - -C "$src"
if [ "$1" = init ]; then
    release=$(nix build --no-update-lock-file --no-link --print-out-paths --cores 2 "path:$src#release")
else
    release=$(unshare -m --propagation private /bin/pasiv-nix-coordinator build-release "$src")
fi
system=$(readlink "$release/system")
test -x "$system/init"
mkdir -p /nix/var/nix/gcroots /nix/var/nix/profiles
select_release() {
    ln -sfn "$1" /nix/var/nix/gcroots/pasiv-next
    mv -Tf /nix/var/nix/gcroots/pasiv-next /nix/var/nix/gcroots/pasiv
}
if [ "$1" = init ]; then
    select_release "$release"
    ln -s /nix/var/nix/gcroots/pasiv/system /nix/var/nix/profiles/system
    ln -s /nix/var/nix/profiles/system/init /mnt/sbin/init
    ln -s /nix/var/nix/gcroots/pasiv/boot /mnt/bin/pasiv-nix-boot
    ln -s /nix/var/nix/gcroots/pasiv/coordinator/bin/pasiv-nix-coordinator /mnt/bin/pasiv-nix-coordinator
    # The tools initrd has no NixOS configuration yet.
    PATH="$system/sw/bin:/bin"
    export PATH
    umask 077
    wg genkey > "$state/wg.key"
    cat > "$state/coordinator.json" <<JSON
{"Role":"coordinator","State":"$state","VolumeBytes":1099511627776,"ResultBytes":17179869184,"FetcherCache":true,
 "TrustedCaches":["https://cache.nixos.org"],"WireGuard":"wg0","Address":"10.77.0.1:9600",
 "EnrollmentAddress":"10.78.0.1:9601","WireGuardPort":51820,"WeirwallURL":"$2","WeirTokenFile":"$state/token"}
JSON
    PASIV_NIX_CONFIG="$state/coordinator.json" "$release/coordinator/bin/pasiv-nix-coordinator" activate "$release"
    echo "$3" > "$state/release"
    sync
    exit
fi
old=$(readlink /nix/var/nix/gcroots/pasiv)
ready() {
    for i in $(seq 1 120); do
        if systemctl is-active --quiet pasiv-store && /bin/pasiv-nix-boot coordinator-ready; then return 0; fi
        sleep 0.25
    done
    return 1
}
activate() {
    "$1/coordinator/bin/pasiv-nix-coordinator" activate "$1" || return 1
    if [ "$(readlink -f /run/current-system)" != "$(readlink -f "$1/system")" ]; then
        "$1/system/bin/switch-to-configuration" test >&2 || return 1
    fi
    ready || return 1
    select_release "$1" || return 1
    sync
}
if [ "$old" != "$release" ]; then
    ln -sfn "$old" /nix/var/nix/gcroots/pasiv-previous
fi
if ! activate "$release"; then
    echo 'Activation failed, restoring previous store release' >&2
    activate "$old"
    exit 1
fi
echo "$3" > "$state/release.next"
mv -Tf "$state/release.next" "$state/release"
sync

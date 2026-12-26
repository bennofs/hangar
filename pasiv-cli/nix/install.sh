# The first invocation runs in the tools initrd with /nix on the store disk.
# Subsequent invocations run under the installed system and share its Nix DB.
set -eu
state=/var/lib/pasiv-nix
# Matches volumeFormat in manifest.go.
format=2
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
    # Keep the new binary available to resume an interrupted one-way migration.
    builder=/bin/pasiv-nix-coordinator
    if [ -L "$state/migrating" ]; then
        builder="$state/migrating/coordinator/bin/pasiv-nix-coordinator"
    fi
    release=$(unshare -m --propagation private "$builder" build-release "$src")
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
    cat > "$state/coordinator.json" <<JSON
{"Role":"coordinator","State":"$state","VolumeBytes":1099511627776,"ResultBytes":274877906944,"FetcherCache":true,
 "TrustedCaches":["https://cache.nixos.org"],"Address":"[$4]:9600",
 "EnrollmentAddress":"[$4]:9601","WeirwallURL":"$2","WeirTokenFile":"$state/token"}
JSON
    PASIV_NIX_CONFIG="$state/coordinator.json" "$release/coordinator/bin/pasiv-nix-coordinator" activate "$release"
    echo "$format" > "$state/volume-format"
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
    if [ -L "$state/migrating" ]; then
        systemctl start pasiv-store || return 1
    fi
    ready || return 1
    select_release "$1" || return 1
    sync
}
if [ "$old" != "$release" ]; then
    ln -sfn "$old" /nix/var/nix/gcroots/pasiv-previous
fi
if /run/busybox grep -q '"ResultBytes":17179869184' "$state/coordinator.json"; then
    /run/busybox sed 's/"ResultBytes":17179869184/"ResultBytes":274877906944/' "$state/coordinator.json" > "$state/coordinator.json.next"
    chmod 600 "$state/coordinator.json.next"
    mv -Tf "$state/coordinator.json.next" "$state/coordinator.json"
fi
# Drain the legacy writer before importing its catalog and allocation journal
# or changing the volume layout. An older coordinator cannot safely roll
# either of them back.
if [ ! -e "$state/catalog.sqlite" ] || [ -L "$state/migrating" ] ||
    [ "$(cat "$state/volume-format" 2>/dev/null)" != "$format" ]; then
    systemctl stop pasiv-store
    ln -sfn "$release" /nix/var/nix/gcroots/pasiv-migrating
    ln -sfn /nix/var/nix/gcroots/pasiv-migrating "$state/migrating"
    sync
fi
if ! activate "$release"; then
    if [ -L "$state/migrating" ]; then
        echo 'Store migration interrupted. Retry the upgrade with this CLI.' >&2
        exit 1
    fi
    echo 'Activation failed, restoring previous store release' >&2
    activate "$old"
    exit 1
fi
echo "$format" > "$state/volume-format"
sync
rm -f "$state/migrating" /nix/var/nix/gcroots/pasiv-migrating
echo "$3" > "$state/release.next"
mv -Tf "$state/release.next" "$state/release"
sync

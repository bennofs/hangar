#!/run/busybox sh
# Runs in the tools initrd and on enrolled disks. Keep the interpreter
# independent of /bin/sh, which NixOS points into the not-yet-mounted store.
set -eu
export HOME=/root PATH=/bin
state=/var/lib/pasiv-nix
roots=/nix/var/nix/gcroots
image=/etc/pasiv-nix-bootstrap.erofs
socket=/nix/var/nix/daemon-socket/socket
bb=/run/busybox

fail() { echo "pasiv-nix-boot: $*" >&2; exit 1; }

peer=10.78.0.1

validate_vid() {
    case "$1" in ''|0*|*[!0-9]*|????*) fail "invalid peer VLAN" ;; esac
    [ "$1" -le 253 ] || fail "invalid peer VLAN"
}

peer_routes() {
    # Never send enrollment or tunnel traffic to the default gateway if
    # a device disappears. The more specific host routes win while up.
    for subnet in 10.77.0.0/24 10.78.0.0/24; do
        uplink=$(ip -4 address show dev eth0 to "$subnet")
        [ -z "$uplink" ] || fail "uplink overlaps reserved $subnet"
    done
    ip route replace unreachable 10.78.0.0/24
    ip route replace unreachable 10.77.0.0/24 metric 32767
    ip link set eth1 up
}

client_link() {
    validate_vid "$1"
    peer_routes
    addr=10.78.0.$(($1 + 1))
    ip address replace "$addr/32" dev eth1
    ip route replace "$peer/32" dev eth1 src "$addr"
}

coordinator_link() {
    validate_vid "$1"
    dev=eth1.$1
    if ! ip link show dev "$dev" >/dev/null 2>&1; then
        ip link add link eth1 name "$dev" type vlan id "$1"
    fi
    # Reject a source belonging to a different VLAN.
    echo 1 > "/proc/sys/net/ipv4/conf/$dev/rp_filter"
    ip link set "$dev" up
    ip route replace "10.78.0.$(($1 + 1))/32" dev "$dev" src "$peer"
}

coordinator_network() {
    peer_routes
    # Linux answers ARP for this local address on every peer VLAN. Keep
    # it available for bind even when there are no enrolled clients.
    ip address replace "$peer/32" dev lo
    mkdir -p "$state/links"
    for link in "$state"/links/*; do
        [ -f "$link" ] || continue
        coordinator_link "${link##*/}"
    done
}

bootstrap() {
    [ -s "$image" ] || fail "missing pasiv-nix bootstrap image"
    if ! $bb mountpoint -q /nix/store; then
        $bb mkdir -p /nix/store
        loop=$($bb losetup -f)
        $bb losetup -r "$loop" "$image"
        $bb mount -t erofs -o ro "$loop" /nix/store
        $bb losetup -d "$loop"
    fi
    export PATH="$($bb cat /etc/pasiv-nix-path):/bin"
    export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
}

disk() {
    [ ! -f /run/pasiv-nix-disk ] || fail "disk already mounted"
    # The CLI builds the closure once on a template disk. Keep the same
    # /etc paths in the tools initrd and on subsequent boots from this disk.
    for file in "$image" /etc/pasiv-nix-path /etc/pasiv-nix-registration; do
        [ -s "/mnt$file" ] || fail "missing $file on the Nix disk"
        ln -s "/mnt$file" "$file"
    done
    if [ "$1" = new ]; then
        [ -f /mnt/etc/pasiv-nix-template ] || fail "expected a fresh Nix template"
        rm /mnt/etc/pasiv-nix-template
        mkdir -p /mnt/var/lib /mnt/nix/var/nix /mnt/tmp
        chmod 1777 /mnt/tmp
        mkdir -m 700 "/mnt$state"
    elif [ "$1" = resume ]; then
        [ -f /mnt/etc/pasiv-nix-nixos ] && [ "$(cat "/mnt$state/vm-id")" = "$2" ] || fail "NixOS VM identity mismatch"
    else
        [ -s "/mnt$state/coordinator.json" ] || fail "missing coordinator configuration"
    fi
    for dir in var/lib nix/var tmp; do
        mkdir -p "/$dir"
        $bb mount -o bind "/mnt/$dir" "/$dir"
    done
    touch /run/pasiv-nix-disk
}

install_disk() {
    mkdir -p /mnt/bin /mnt/sbin /mnt/root /mnt/etc /mnt/usr/bin /mnt/nix/store
    touch /mnt/etc/pasiv-nix-client
    cp /bin/busybox /mnt/bin/
    ln -s busybox /mnt/bin/sh
    ln -s busybox /mnt/bin/env
    ln -s /bin/env /mnt/usr/bin/env
    ln -s "$(command -v bash)" /mnt/bin/bash
    cp -a /etc/nix /etc/ssl /etc/group /etc/passwd /etc/mke2fs.conf /mnt/etc/
}

store_device() {
    # The checkpoint gate is also a virtio-pmem device. PCI probe order
    # isn't stable. A client has one store slot plus the 2 MiB gate.
    # On a normal boot the agent may be ready before the PMEM probe.
    tries=0
    while :; do
        device=
        for size in /sys/block/pmem*/size; do
            [ -f "$size" ] && read -r sectors < "$size" && [ "$sectors" -gt 4096 ] || continue
            [ -z "$device" ] || fail "ambiguous store PMEM"
            devdir=${size%/size}
            device=/dev/${devdir##*/}
        done
        [ -b "$device" ] && break
        [ "$tries" -lt 250 ] || fail "missing store PMEM"
        tries=$((tries + 1))
        "$bb" sleep 0.02
    done
    ln -sfn "$device" /dev/pasiv-nix-store
}

local_store() {
    NIX_REMOTE=local NIX_STATE_DIR="$state/nix-state" nix-store --store local "$@"
}

connect_client() {
    if [ -f "$state/peer-vid" ]; then
        client_link "$(cat "$state/peer-vid")"
    fi
    pasiv-nix-client connect
}

upgrade_nix_roots() {
    # Older disks keep the selected system and indirect roots in the
    # private tree. Preserve them before the bind mounts hide it.
    if [ -L "$state/nix-state/gcroots/system" ]; then
        cp -an "$state/nix-state/gcroots" "$state/nix-state/profiles" /nix/var/nix/
        if [ "$(readlink /nix/var/nix/profiles/system)" = "$state/nix-state/gcroots/system" ]; then
            ln -sfn "$roots/system" /nix/var/nix/profiles/system.next
            mv -Tf /nix/var/nix/profiles/system.next /nix/var/nix/profiles/system
        fi
        mv "$state/nix-state/gcroots" "$state/legacy-gcroots"
    fi
}

share_nix_roots() {
    # Keep the database private, but scan the same roots and generations
    # that NixOS and user tools create outside the daemon.
    for dir in gcroots profiles; do
        mkdir -p "/nix/var/nix/$dir" "$state/nix-state/$dir"
        $bb mount -o bind "/nix/var/nix/$dir" "$state/nix-state/$dir"
    done
}

start_client() {
    [ ! -f /run/pasiv-nix-active ] || fail "client already running"
    share_nix_roots
    store_device
    if [ "$1" = connect ]; then connect_client; fi
    mkdir -p "${socket%/*}"
    rm -f "$socket"
    # Stage 2 can bind-remount /nix/store read-only. Propagate the
    # daemon's initial mount out, then isolate it from those remounts.
    if [ -f /etc/pasiv-nix-nixos ]; then
        mount --make-shared /nix/store
        set -- unshare -m --propagation unchanged
    else
        set --
    fi
    "$@" pasiv-nix-client daemon </dev/null >/run/pasiv-nix.log 2>&1 &
    pid=$!
    i=0
    until [ -S "$socket" ]; do
        if ! kill -0 "$pid" 2>/dev/null || [ "$i" -ge 1200 ]; then
            cat /run/pasiv-nix.log >&2
            fail "daemon did not start"
        fi
        sleep 0.05
        i=$((i + 1))
    done
    if [ -f /etc/pasiv-nix-nixos ]; then
        mount --make-rprivate /nix/store
        systemd_hooks
    fi
    echo "$pid" > /run/pasiv-nix-active
    export NIX_REMOTE=daemon
}

systemd_hooks() {
    if [ -f "$state/peer-vid" ]; then
        # Keep stage 2 from replacing the early boot addresses and routes.
        mkdir -p /run/systemd/network /run/NetworkManager/conf.d
        cat > /run/systemd/network/00-pasiv-nix.network <<'NETWORK'
[Match]
Name=eth1 wg-pasiv
[Link]
Unmanaged=yes
NETWORK
        cat > /run/NetworkManager/conf.d/90-pasiv-nix.conf <<'NETWORK'
[device-pasiv-nix]
match-device=interface-name:eth1;interface-name:wg-pasiv
managed=0
NETWORK
    fi
    units=/run/systemd/system
    # NixOS installs units in /etc. Mask them at higher precedence.
    mkdir -p "$units/multi-user.target.wants" "$units.control"
    ln -s /dev/null "$units.control/nix-daemon.socket"
    ln -s /dev/null "$units.control/nix-daemon.service"
    cat > "$units/pasiv-nix.service" <<'UNIT'
[Unit]
Description=Report Pasiv Nix roots before network shutdown
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/run/busybox true
ExecStop=/bin/pasiv-nix-boot shutdown
UNIT
    ln -s ../pasiv-nix.service "$units/multi-user.target.wants/"
}

# Keep SQLite journals, Git locks and newly fetched inputs on a private
# writable overlay backed by the guest disk.
fetcher_cache() {
    base=/run/pasiv-fetcher
    [ -s /run/pasiv-fetcher.erofs ] || $bb mountpoint -q "$base/lower" || return 0
    if $bb mountpoint -q "$base/cache"; then
        export XDG_CACHE_HOME="$base/cache"
        return 0
    fi
    scratch=$state/fetcher-cache
    mkdir -p "$base/lower" "$base/cache" "$scratch" || return 1
    if ! $bb mountpoint -q "$base/lower"; then
        mount -t erofs -o loop,ro,nodev,nosuid /run/pasiv-fetcher.erofs "$base/lower" || return 1
    else
        echo "Pasiv: mounted the coordinator's flake cache from PMEM" >&2
    fi
    # A new lower image may have been published since the last boot.
    rm -rf "$scratch/upper" "$scratch/work"
    mkdir -p "$scratch/upper" "$scratch/work" || return 1
    mount -t overlay overlay -o "lowerdir=$base/lower,upperdir=$scratch/upper,workdir=$scratch/work" "$base/cache" || return 1
    export XDG_CACHE_HOME="$base/cache"
    echo "Pasiv: using the coordinator's nixpkgs flake cache" >&2
}

# Nix enables its native activity display only on a terminal. Give it a
# private PTY after consuming the upload. Preserve stdout for system paths
# and print-dev-env, and never interpolate flake arguments into shell code.
run_nix() (
    if [ -z "${PASIV_NIX_COLUMNS:-}" ]; then exec nix "$@"; fi
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    printf '%s\0' "$@" > "$tmp/args"
    export tmp TERM=xterm-256color
    export SHELL=$(command -v bash)
    script -qef -c '
        stty cols "$PASIV_NIX_COLUMNS" rows 24 -onlcr
        mapfile -d "" -t args < "$tmp/args"
        exec nix --log-format bar "${args[@]}" > "$tmp/out"
    ' /dev/null </dev/null >&2 || exit $?
    cat "$tmp/out"
)

# A private copy of the builder disk can be initialized before it has an
# identity, network peer or store. The volume snapshot shares these blocks.
seed_client() {
    install_disk
    rm /mnt/etc/pasiv-nix-client
    cat > /mnt/.pasiv-init
    chmod 755 /mnt/.pasiv-init
    mkdir -p "$state/upper" "$state/work"
    mount -t overlay overlay -o "lowerdir=/nix/store,upperdir=$state/upper,workdir=$state/work" /nix/store
    local_store --load-db < /etc/pasiv-nix-registration
    truncate -s 256G "$state/store.img"
    mkfs.ext4 -q -F -b 4096 -E nodiscard,assume_storage_prezeroed=1,lazy_journal_init=1 "$state/store.img"
    # The first boot starts without a workload. After provisioning, the
    # standard entrypoint is persisted for all subsequent cold boots.
    cat > /mnt/bin/pasiv-nix-entry <<'ENTRY'
#!/run/busybox sh
if [ ! -f /etc/pasiv-nix-env ]; then exec "$@"; fi
exec /bin/bash -c 'declare -ar pasiv_args=("$@"); source /etc/pasiv-nix-env && exec "${pasiv_args[@]}"' pasiv-nix "$@"
ENTRY
    chmod 755 /mnt/bin/pasiv-nix-entry
    cat > /mnt/.pasiv.json <<JSON
{"args":["/bin/bash"],"env":["HOME=/root","USER=root","SHELL=/bin/bash","PATH=$PATH:/usr/bin","NIX_REMOTE=daemon"],"dir":"/","entrypoint":["/bin/pasiv-nix-entry"]}
JSON
    touch /mnt/etc/pasiv-nix-seed
}

prepare() {
    kind=$1
    shift
    [ "$#" -gt 0 ] || fail "missing workload"
    [ -x "$root"/.pasiv-init ] || fail "install-init required"
    case "$kind" in
        packages|devshell|nixos) export PASIV_NIX_FETCHER_CACHE=1 ;;
    esac
    if [ -f /run/pasiv-nix-ready ]; then
        rm /run/pasiv-nix-ready
        [ -S "$socket" ] && kill -0 "$(cat /run/pasiv-nix-active)" || fail "warm daemon unavailable"
        export NIX_REMOTE=daemon
        if $bb mountpoint -q /run/pasiv-fetcher/cache; then
            export XDG_CACHE_HOME=/run/pasiv-fetcher/cache
        fi
    elif [ -f /run/pasiv-nix-resume ]; then
        case "$kind" in nixos|local-nixos) ;; *) fail "expected NixOS update" ;; esac
        start_client connect
    else
        if [ -z "$root" ]; then export PASIV_NIX_FRESH=1; fi
        start_client enrolled
        if [ -n "$root" ]; then local_store --load-db < /etc/pasiv-nix-registration; fi
    fi
    if [ -z "${XDG_CACHE_HOME:-}" ]; then
        fetcher_cache || echo "Pasiv: could not mount the fetcher cache, using local Nix fetching" >&2
    fi
    case "$kind" in
        local-*)
            for drv do
                case "$drv" in /nix/store/*.drv) ;; *) fail "expected derivation path" ;; esac
            done
            local_store --import >/dev/null
            ;;
        devshell|nixos)
            [ "$#" = 1 ] || fail "expected one flake output"
            src=$(mktemp -d)
            trap 'rm -rf "$src"' EXIT
            $bb tar -xf - -C "$src"
            [ -f "$src/flake.nix" ] && [ -f "$src/flake.lock" ] || fail "locked flake required"
            if [ "$kind" = devshell ]; then
                attr="devShells.$(uname -m)-linux.$1"
            else
                attr="nixosConfigurations.$1.config.system.build.toplevel"
            fi
            set -- --no-update-lock-file --no-write-lock-file "path:$src#.$attr"
            ;;
        packages) ;;
        *) fail "unknown workload $kind" ;;
    esac
    case "$kind" in
        nixos|local-nixos)
            if [ "$kind" = local-nixos ]; then
                [ "$#" = 1 ] || fail "expected one system derivation"
                set -- "$1^out"
            fi
            system=$(run_nix build --no-link --print-out-paths "$@")
            [ -x "$system/init" ] || fail "missing NixOS stage 2"
            # One atomic rename selects the boot target and its GC root.
            # Keep the old target intact through evaluation and realization.
            if [ ! -f /run/pasiv-nix-resume ]; then
                ln -s "$roots/system" /nix/var/nix/profiles/system
                ln -s /nix/var/nix/profiles/system/init "$root"/sbin/init
                touch "$root"/etc/pasiv-nix-nixos
                echo '{"env":["HOME=/root","PATH=/run/current-system/sw/bin:/bin","NIX_REMOTE=daemon"]}' > "$root"/.pasiv.json
            fi
            ln -sfn "$system" "$roots/system.next"
            mv -Tf "$roots/system.next" "$roots/system"
            return
            ;;
        devshell|local-devshell)
            run_nix print-dev-env --profile "$roots/devshell" "$@" > "$root"/etc/pasiv-nix-env
            ;;
        packages|local-packages)
            for pkg do
                shift
                if [ "$kind" = packages ]; then pkg="nixpkgs#$pkg"; else pkg="$pkg^*"; fi
                set -- "$@" "$pkg"
            done
            run_nix build --out-link "$roots/package-1" "$@"
            echo 'for p in /nix/var/nix/gcroots/package-*; do export PATH="$p/bin:$PATH"; done' > "$root"/etc/pasiv-nix-env
            ;;
    esac
    write_defaults
}

write_defaults() {
    cat > "$root"/.pasiv.json <<JSON
{"args":["/bin/bash"],"env":["HOME=/root","USER=root","SHELL=/bin/bash","PATH=$PATH:/usr/bin","NIX_REMOTE=daemon"],"dir":"/","entrypoint":["/bin/bash","-c","declare -ar pasiv_args=(\"\$@\"); source /etc/pasiv-nix-env && exec \"\${pasiv_args[@]}\"","pasiv-nix"]}
JSON
}

root=/mnt
if [ "$0" = /bin/pasiv-nix-boot ]; then root=; fi
case "${1:-}" in
    restore) [ ! -f /run/pasiv-nix-active ] || exit 0 ;;
    enroll|enroll-link)
        if [ -n "$root" ]; then
            disk new
        else
            [ -f /etc/pasiv-nix-seed ] || fail "expected an unenrolled client"
            "$bb" rm /etc/pasiv-nix-seed
            "$bb" touch /run/pasiv-nix-disk /etc/pasiv-nix-client
        fi
        ;;
    seed-client|coordinator-init|builder) disk new ;;
    resume) disk resume "$2" ;;
    coordinator-serve) [ -f /run/pasiv-nix-disk ] || disk existing ;;
    coordinator-ready)
        # 0x2581 = 9601, TCP_LISTEN = 0x0A. Don't open a bogus enrollment.
        exec /bin/awk '$2 == "01004E0A:2581" && $4 == "0A" { found=1 } END { exit !found }' /proc/net/tcp
        ;;
    shutdown)
        [ -f /run/pasiv-nix-active ] || exit 0
        bootstrap
        if [ -f /etc/pasiv-nix-nixos ]; then
            nsenter -t "$(cat /run/pasiv-nix-active)" -m -r -- pasiv-nix-client shutdown
        else
            pasiv-nix-client shutdown
        fi
        rm -f /run/pasiv-nix-active
        exit 0
        ;;
esac
bootstrap
case "$1" in
    seed-client) seed_client ;;
    enroll|enroll-link)
        [ "$#" = 3 ] && [ -n "$3" ] || fail "expected endpoint and VM ID"
        if [ "$1" = enroll-link ]; then
            case "$3" in *[!0-9a-f]*) fail "invalid VM ID" ;; esac
            [ "${#3}" = 24 ] || fail "invalid VM ID"
            client_link "$2"
        fi
        if [ -n "$root" ]; then install_disk; fi
        if [ "$1" = enroll-link ]; then
            printf '%s\n' "$2" > "$state/peer-vid"
            set -- enroll "$peer:9601" "$3"
        fi
        echo "$3" > "$state/vm-id"
        if [ -z "$root" ]; then export PASIV_NIX_FRESH=1; fi
        id=$(pasiv-nix-client enroll "$2" "$3")
        if [ -n "$root" ]; then cp /etc/pasiv-nix.json /mnt/etc/; fi
        printf '%s\n' "$id"
        ;;
    resume)
        upgrade_nix_roots
        cp "$state/client.json" /etc/pasiv-nix.json
        touch /run/pasiv-nix-resume
        ;;
    install-init)
        [ -f /run/pasiv-nix-disk ] || fail "disk is not mounted"
        cat > /mnt/.pasiv-init.new
        [ -s /mnt/.pasiv-init.new ] || fail "empty init"
        chmod 755 /mnt/.pasiv-init.new
        mv -Tf /mnt/.pasiv-init.new /mnt/.pasiv-init
        ;;
    prewarm)
        [ -z "$root" ] && [ -f /run/pasiv-nix-disk ] || fail "expected an enrolled client"
        export PASIV_NIX_FRESH=1 PASIV_NIX_FETCHER_CACHE=1
        start_client enrolled
        fetcher_cache || echo "Pasiv: fetcher cache unavailable" >&2
        # Open the fetcher database and registry without network access,
        # evaluating outputs or reading a user-supplied flake.
        if [ -n "${XDG_CACHE_HOME:-}" ]; then
            nix flake metadata --offline --no-write-lock-file --json nixpkgs >/dev/null || true
        fi
        touch /run/pasiv-nix-ready
        ;;
    prepare)
        [ -f /run/pasiv-nix-disk ] || fail "disk is not mounted"
        shift
        prepare "$@"
        ;;
    restore) start_client connect ;;
    coordinator-init)
        case "$2" in http://*|https://*) ;; *) fail "expected Weirwall URL" ;; esac
        case "$2" in *[!a-zA-Z0-9._:/%~\[\]-]*) fail "unsupported Weirwall URL" ;; esac
        umask 077
        cat > "$state/token"
        [ -s "$state/token" ] || fail "empty Weirwall token"
        wg genkey > "$state/wg.key"
        cat > "$state/coordinator.json" <<JSON
{"Role":"coordinator","FetcherCache":true,"State":"$state","VolumeBytes":1099511627776,"ResultBytes":17179869184,
 "TrustedCaches":["https://cache.nixos.org"],"WireGuard":"wg0","Address":"10.77.0.1:9600",
 "EnrollmentAddress":"$peer:9601","WireGuardPort":51820,"WeirwallURL":"$2","WeirTokenFile":"$state/token"}
JSON
        ;;
    coordinator-link|coordinator-unlink)
        [ "$#" = 2 ] || fail "expected peer VLAN"
        validate_vid "$2"
        [ -s "$state/coordinator.json" ] || fail "missing coordinator configuration"
        if [ "$1" = coordinator-link ]; then
            coordinator_link "$2"
            # Install the binding before the CLI lets the peer enroll.
            if [ -n "${PASIV_NIX_ENROLL_VM:-}" ]; then
                case "$PASIV_NIX_ENROLL_VM" in *[!0-9a-f]*) fail "invalid peer VM" ;; esac
                [ "${#PASIV_NIX_ENROLL_VM}" = 24 ] || fail "invalid peer VM"
                printf '%s\n' "$PASIV_NIX_ENROLL_VM" > "$state/link-$2.tmp"
                mv -f "$state/link-$2.tmp" "$state/links/$2"
            else
                touch "$state/links/$2"
            fi
        else
            rm -f "$state/links/$2"
            if ip link show dev "eth1.$2" >/dev/null 2>&1; then
                ip link del "eth1.$2"
            fi
        fi
        ;;
    coordinator-serve)
        coordinator_network
        export PASIV_NIX_CONFIG="$state/coordinator.json"
        # Exec sessions start with the initrd's default PATH. Resolve the
        # absolute binary before installing the administrative command.
        coordinator=$(command -v pasiv-nix-coordinator)
        case "$coordinator" in /nix/store/*) ;; *) fail "missing coordinator binary" ;; esac
        cat > /bin/pasiv-nix-coordinator <<WRAPPER
#!/run/busybox sh
export PATH="$PATH" PASIV_NIX_CONFIG="$PASIV_NIX_CONFIG" SSL_CERT_FILE="$SSL_CERT_FILE"
exec "$coordinator" "\$@"
WRAPPER
        chmod 755 /bin/pasiv-nix-coordinator
        ip link add wg0 type wireguard
        wg set wg0 private-key "$state/wg.key"
        ip address add 10.77.0.1/24 dev wg0
        ip link set wg0 up
        # Local Nix commands on the coordinator require a writable store.
        mkdir -p "$state/upper" "$state/work"
        mount -t overlay overlay -o "lowerdir=/nix/store,upperdir=$state/upper,workdir=$state/work" /nix/store
        exec "$coordinator" serve
        ;;
    builder)
        echo '{"Role":"builder","State":"/var/lib/pasiv-nix","VolumeBytes":1099511627776,"ResultBytes":17179869184}' > /etc/pasiv-nix.json
        exec pasiv-nix-builder "$2"
        ;;
    *) fail "unknown operation" ;;
esac

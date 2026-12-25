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

validate_vm() {
    case "$1" in ''|*[!0-9a-f]*) fail "invalid VM ID" ;; esac
    [ "${#1}" -le 24 ] || fail "invalid VM ID"
}

coordinator_ready() {
    "$bb" awk '$4 == "0A" && $2 ~ /:2580$/ { rpc=1 }
               $4 == "0A" && $2 ~ /:2581$/ { enroll=1 }
               END { exit !(rpc && enroll) }' /proc/net/tcp6
}

bootstrap() {
    if [ -n "${PASIV_RUNTIME:-}" ]; then
        export PATH="$($bb cat "$PASIV_RUNTIME/path"):/bin"
        export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
        return
    fi
    if [ -f /etc/pasiv-store ]; then
        export PATH=/run/current-system/sw/bin:/bin
        return
    fi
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
    # An explicitly supplied external coordinator uses a local closure.
    if [ -z "${PASIV_RUNTIME:-}" ]; then
        for file in "$image" /etc/pasiv-nix-path /etc/pasiv-nix-registration; do
            [ -s "/mnt$file" ] || fail "missing $file on the Nix disk"
            ln -s "/mnt$file" "$file"
        done
    fi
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
    # PCI probe order isn't stable across virtio-pmem devices. Managed clients
    # restored from nix/seed also inherit the 256 GiB uncheckpointed result PMEM;
    # match the 1 TiB store size (same as preboot.sh) when running under a managed runtime.
    # On a normal boot the agent may be ready before the PMEM probe.
    tries=0
    while :; do
        device=
        for size in /sys/block/pmem*/size; do
            [ -f "$size" ] && read -r sectors < "$size" || continue
            if [ -n "${PASIV_RUNTIME:-}" ]; then
                [ "$sectors" = 2147483648 ] || continue
            else
                [ "$sectors" -gt 4096 ] || continue
            fi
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
    until [ -S "$socket" ]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            cat /run/pasiv-nix.log >&2
            fail "daemon did not start"
        fi
        sleep 0.01
    done
    if [ -f /etc/pasiv-nix-nixos ]; then
        mount --make-rprivate /nix/store
        systemd_hooks
    fi
    echo "$pid" > /run/pasiv-nix-active
    export NIX_REMOTE=daemon
}

prepare_nixos_root() {
    # With a systemd initrd, init is systemd itself. Pasiv replaces that
    # initrd, so run its activation step after the store is mounted. A
    # scripted stage 2 still performs activation itself as PID 1.
    system=/nix/var/nix/profiles/system
    [ -e "$system/prepare-root" ] || return 0
    [ "$(head -c 2 "$system/init")" != '#!' ] || return 0
    IN_NIXOS_SYSTEMD_STAGE1=true "$system/prepare-root" 2>&1 ||
        fail "NixOS prepare-root failed"
    [ "$(readlink -f /run/current-system)" = "$(readlink -f "$system")" ] &&
        [ -d /etc/systemd/system ] || fail "NixOS activation did not install the selected system"

    # The guest root is already writable. Create the ID here so systemd
    # does not have to commit a transient bind mount on first boot.
    setup=$system/systemd/bin/systemd-machine-id-setup
    if [ ! -e /etc/machine-id ] && [ -x "$setup" ]; then
        "$setup" 2>&1 || fail "NixOS machine ID setup failed"
    fi
}

install_fstab_generator() {
    generators=/run/systemd/system-generators
    mkdir -p "$generators"
    cat > "$generators/systemd-fstab-generator" <<'GENERATOR'
#!/run/busybox sh
set -eu
/run/current-system/systemd/lib/systemd/system-generators/systemd-fstab-generator "$@"
for mount in boot.mount boot-efi.mount efi.mount; do
    unit=$1/$mount
    [ -f "$unit" ] || continue
    /run/busybox grep -qx 'Type=vfat' "$unit" || continue
    device=$(/run/busybox sed -n 's/^What=//p' "$unit")
    case "$device" in /dev/disk/by-*) ;; *) continue ;; esac
    [ ! -e "$device" ] || continue
    /run/busybox rm -f "$1/local-fs.target.requires/$mount" "$1/local-fs.target.wants/$mount"
done
GENERATOR
    chmod 755 "$generators/systemd-fstab-generator"
}

systemd_hooks() {
    # Pasiv boots the kernel directly on one unpartitioned disk. A
    # hardware configuration can still require an EFI partition. Keep
    # the generated mount available for explicit use, but don't wait
    # for an absent ESP on the way to local-fs.target.
    if [ -x /nix/var/nix/profiles/system/systemd/lib/systemd/system-generators/systemd-fstab-generator ]; then
        install_fstab_generator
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
use_fetcher_cache() {
    export XDG_CACHE_HOME=/run/pasiv-fetcher/cache
    if [ -f "$XDG_CACHE_HOME/registry.json" ]; then
        export NIX_CONFIG="${NIX_CONFIG:-}
flake-registry = $XDG_CACHE_HOME/registry.json"
    fi
}

fetcher_cache() {
    base=/run/pasiv-fetcher
    $bb mountpoint -q "$base/lower" || return 0
    if $bb mountpoint -q "$base/cache"; then
        use_fetcher_cache
        return 0
    fi
    scratch=$state/fetcher-cache
    mkdir -p "$base/lower" "$base/cache" "$scratch" || return 1
    echo "Pasiv: mounted the coordinator's flake cache from the store" >&2
    # A new lower image may have been published since the last boot.
    rm -rf "$scratch/upper" "$scratch/work"
    mkdir -p "$scratch/upper" "$scratch/work" || return 1
    mount -t overlay overlay -o "lowerdir=$base/lower,upperdir=$scratch/upper,workdir=$scratch/work" "$base/cache" || return 1
    use_fetcher_cache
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

timing_ns() {
    if [ "${PASIV_NIX_TIMINGS:-}" = 1 ]; then
        date +%s%N
    else
        echo 0
    fi
}

timing_log() {
    if [ "${PASIV_NIX_TIMINGS:-}" = 1 ]; then
        printf 'Pasiv timing: outer phase=%s duration=%sms\n' "$1" "$(( ($3 - $2) / 1000000 ))" >&2
    fi
}

prepare() {
    kind=$1
    shift
    [ "$#" -gt 0 ] || fail "missing workload"
    [ -x "$root"/.pasiv-init ] || fail "install-init required"
    t_client_start=$(timing_ns)
    case "$kind" in
        packages|devshell|nixos) export PASIV_NIX_FETCHER_CACHE=1 ;;
    esac
    if [ -f /run/pasiv-nix-ready ]; then
        rm /run/pasiv-nix-ready
        [ -S "$socket" ] && kill -0 "$(cat /run/pasiv-nix-active)" || fail "warm daemon unavailable"
        export NIX_REMOTE=daemon
        if $bb mountpoint -q /run/pasiv-fetcher/cache; then
            use_fetcher_cache
        fi
    elif [ -f /run/pasiv-nix-resume ]; then
        case "$kind" in nixos|local-nixos) ;; *) fail "expected NixOS update" ;; esac
        start_client
    else
        if [ -z "$root" ]; then export PASIV_NIX_FRESH=1; fi
        start_client
        if [ -n "$root" ]; then local_store --load-db < /etc/pasiv-nix-registration; fi
    fi
    if [ -z "${XDG_CACHE_HOME:-}" ]; then
        fetcher_cache || echo "Pasiv: could not mount the fetcher cache, using local Nix fetching" >&2
    fi
    timing_log client_daemon_and_cache "$t_client_start" "$(timing_ns)"
    case "$kind" in
        local-*)
            for drv do
                case "$drv" in /nix/store/*.drv) ;; *) fail "expected derivation path" ;; esac
            done
            local_store --import >/dev/null
            ;;
        devshell|nixos)
            [ "$#" = 1 ] || fail "expected one flake output"
            t_unpack_start=$(timing_ns)
            src=$(mktemp -d)
            trap 'rm -rf "$src"' EXIT
            $bb tar -xf - -C "$src"
            [ -f "$src/flake.nix" ] && [ -f "$src/flake.lock" ] || fail "locked flake required"
            timing_log flake_unpack "$t_unpack_start" "$(timing_ns)"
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
            t_nix_start=$(timing_ns)
            system=$(run_nix build --no-link --print-out-paths "$@")
            timing_log nix_build_cmd "$t_nix_start" "$(timing_ns)"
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
if [ -n "${PASIV_RUNTIME:-}" ]; then root=$PASIV_ROOT; fi
case "${1:-}" in
    restore) [ ! -f /run/pasiv-nix-active ] || exit 0 ;;
    enroll)
        if [ -n "$root" ]; then
            disk new
        else
            [ -f /etc/pasiv-nix-seed ] || fail "expected an unenrolled client"
            "$bb" rm /etc/pasiv-nix-seed
            "$bb" touch /run/pasiv-nix-disk /etc/pasiv-nix-client
        fi
        ;;
    builder)
        [ -f /etc/pasiv-nix-seed ] || fail "expected a fresh Nix seed"
        "$bb" rm /etc/pasiv-nix-seed
        "$bb" mkdir -p /var/lib /nix/var/nix /tmp "$state"
        "$bb" chmod 1777 /tmp
        "$bb" chmod 700 "$state"
        "$bb" touch /run/pasiv-nix-disk
        ;;
    resume) disk resume "$2" ;;
    coordinator-ready) coordinator_ready; exit ;;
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
    enroll)
        [ "$#" = 4 ] && [ -n "$4" ] || fail "expected endpoint, VM ID and incarnation"
        validate_vm "$3"
        if [ -n "$root" ]; then install_disk; fi
        echo "$3" > "$state/vm-id"
        if [ -z "$root" ]; then
            export PASIV_NIX_FRESH=1
            if [ -n "${PASIV_RUNTIME:-}" ]; then
                ln -sfn "$(command -v bash)" /bin/bash
                write_defaults
            fi
        fi
        id=$(pasiv-nix-client enroll "$2" "$3" "$4")
        if [ -n "$root" ]; then cp /etc/pasiv-nix.json /mnt/etc/; fi
        printf '%s\n' "$id"
        ;;
    resume)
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
        start_client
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
    restore)
        if [ -n "${PASIV_RUNTIME:-}" ] && [ ! -f /etc/pasiv-nix-nixos ]; then
            ln -sfn "$(command -v bash)" /bin/bash
            write_defaults
        fi
        start_client
        if [ -f /etc/pasiv-nix-nixos ]; then prepare_nixos_root; fi
        ;;
    task)
        echo '{"Role":"builder","State":"/var/lib/pasiv-nix","VolumeBytes":1099511627776,"ResultBytes":274877906944}' > /etc/pasiv-nix.json
        exec pasiv-nix-builder supervisor
        ;;
    *) fail "unknown operation" ;;
esac

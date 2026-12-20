#!/run/busybox sh
# Container images need neither a shell nor iproute2.
set -ef
bb=/run/busybox
managed_dns() {
    [ ! -L /etc/resolv.conf ] && { [ ! -s /etc/resolv.conf ] || [ "$($bb head -n 1 /etc/resolv.conf)" = "# Pasiv DHCP" ]; }
}
case "$1" in
    deconfig)
        $bb ip -4 addr flush dev eth0
        $bb rm -f /run/pasiv-bound
        if managed_dns; then $bb rm -f /etc/resolv.conf; fi
        ;;
    bound|renew)
        addr="$ip/${mask:-32}"
        if [ "$1" = bound ] || [ "$($bb cat /run/pasiv-bound 2>/dev/null)" != "$addr" ]; then
            $bb ip -4 addr flush dev eth0
            $bb ip addr add "$addr" dev eth0
        fi
        if [ -n "$router" ]; then
            $bb ip -4 route replace default via "${router%% *}" dev eth0
        else
            $bb ip -4 route del default dev eth0 2>/dev/null || :
        fi
        if [ -n "$dns" ] && managed_dns; then
            $bb mkdir -p /etc
            { echo '# Pasiv DHCP'; printf 'nameserver %s\n' $dns; } > /etc/resolv.conf || :
        fi
        echo "$addr" > /run/pasiv-bound
        ;;
esac

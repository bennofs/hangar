#!/bin/sh
# Run directly on Linux with iproute2, WireGuard, BusyBox, Python 3 and user namespaces.
set -eu
if [ "${1:-}" != inside ]; then
    exec unshare -Urnm sh "$0" inside
fi
PATH=$PATH:/usr/sbin
umask 077
mount -t tmpfs none /run
mkdir /run/store
# Use host tools and a disposable state directory in place of the bootstrap
# image and disk. Exercise the same link commands as an exec in the initrd.
cat > /run/fixtures <<'SH'
bootstrap() { :; }
disk() { :; }
install_disk() { :; }
cp() { :; }
case "$1" in
    network) coordinator_network; exit ;;
    reconnect) connect_client; exit ;;
esac
SH
cat > /run/pasiv-nix-client <<'SH'
#!/bin/sh
set -eu
case "$1" in
    enroll)
        test "$2" = 10.78.0.1:9601
        test "$3" = 0123456789abcdef01234567
        python3 -c 'import socket; socket.create_connection(("10.78.0.1",9601),2).close()'
        echo owner ;;
    connect) ip route get 10.78.0.1 | grep -q 'dev eth1' ;;
    *) exit 1 ;;
esac
SH
chmod +x /run/pasiv-nix-client
sed -e 's|^export HOME=.*|export PATH=/run:$PATH|' -e 's|^state=.*|state=/run/$guest|' \
    -e '/^case "${1:-}" in$/i . /run/fixtures' \
    "$(dirname "$0")/../nix-boot.sh" > /run/boot
server() { ip netns exec server env guest=store busybox sh /run/boot "$@"; }
client() { ip netns exec "c$vid" env guest="c$vid" "$@"; }
reject() { if "$@" >/dev/null 2>&1; then echo "unexpected success: $*" >&2; exit 1; fi; }

# One tagged trunk, two untagged access ports and an unrelated default
# route in every namespace.
ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
ip link set br0 up
for ns in server c1 c253; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
    ip -n "$ns" link add eth0 type dummy
    ip -n "$ns" link set eth0 up
    ip -n "$ns" addr add 192.0.2.2/24 dev eth0
    ip -n "$ns" route add default via 192.0.2.1
    ip link add "$ns" type veth peer name eth1 netns "$ns"
    ip link set "$ns" master br0 up
done
ip -n server addr add 10.78.0.2/30 dev eth0
reject server network
ip -n server addr del 10.78.0.2/30 dev eth0
printf token | server coordinator-init https://weir.example
test "$(stat -c %a /run/store/token)" = 600
test "$(cat /run/store/token)" = token
test -s /run/store/wg.key
server network
ip netns exec server env guest=store python3 - <<'PY' &
import json, socket
with socket.socket() as listener:
    endpoint = json.load(open("/run/store/coordinator.json"))["EnrollmentAddress"]
    assert endpoint == "10.78.0.1:9601"
    listener.bind(("10.78.0.1", 9601))
    listener.listen()
    listener.settimeout(10)
    for expected in ["10.78.0.2", "10.78.0.254"]:
        conn, (addr, _) = listener.accept()
        assert addr == expected
        conn.close()
PY
listener=$!
trap 'kill "$listener" 2>/dev/null || :' EXIT
attempts=0
until server coordinator-ready; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 100 ] || exit 1
    sleep 0.05
done
for invalid in 0 01 254 -1 1.2 ../token; do
    reject server coordinator-link "$invalid"
    reject server coordinator-unlink "$invalid"
    reject server enroll-link "$invalid" 0123456789abcdef01234567
done

wg genkey > /run/key
pub=$(wg pubkey < /run/key)
ip -n server link add wg0 type wireguard
ip netns exec server wg set wg0 private-key /run/key listen-port 51820
ip -n server addr add 10.77.0.1/24 dev wg0
ip -n server link set wg0 up
for vid in 1 253; do
    bridge vlan add dev server vid "$vid"
    bridge vlan add dev "c$vid" vid "$vid" pvid untagged
    server coordinator-link "$vid"
    server coordinator-link "$vid"
    mkdir "/run/c$vid"
    test "$(client busybox sh /run/boot enroll-link "$vid" 0123456789abcdef01234567)" = owner
    test "$(cat "/run/c$vid/peer-vid")" = "$vid"
    client ping -q -c1 -W2 10.78.0.1
    addr=10.77.0.$((vid + 1))
    wg genkey > /run/client
    ip netns exec server wg set wg0 peer "$(wg pubkey < /run/client)" allowed-ips "$addr/32"
    client ip link add wg-pasiv type wireguard
    client wg set wg-pasiv private-key /run/client peer "$pub" endpoint 10.78.0.1:51820 allowed-ips 10.77.0.1/32
    client ip addr add "$addr/32" dev wg-pasiv
    client ip link set wg-pasiv up
    client ip route add 10.77.0.1/32 dev wg-pasiv
    client ping -q -c1 -W2 10.77.0.1
done
wait "$listener"
trap - EXIT

# Rebuild the coordinator's underlay from disk and force fresh ARP.
ip -n server link del eth1.1
ip -n server link del eth1.253
ip -n server addr del 10.78.0.1/32 dev lo
server network
for vid in 1 253; do
    client ip neigh flush dev eth1
    client ping -q -c1 -W2 10.77.0.1
done
server coordinator-unlink 1
server coordinator-unlink 1
server network
reject ip -n server route get 10.78.0.2
vid=1
reject client ping -q -c1 -W1 10.78.0.1
reject client ip route get 10.78.0.254
vid=253
client ping -q -c1 -W2 10.77.0.1
client ip link set eth1 down
reject client ip route get 10.78.0.1
echo 254 > /run/c253/peer-vid
reject client busybox sh /run/boot reconnect
echo 253 > /run/c253/peer-vid
client busybox sh /run/boot reconnect
client ping -q -c1 -W2 10.77.0.1

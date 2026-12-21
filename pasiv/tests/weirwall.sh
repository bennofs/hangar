# Run by network::weirwall::tests::live_forwarding in a fresh host netns.
set -eu
: "${BASE:?Run through the live_forwarding test in an isolated network namespace}"
router=ww-router-$$
guest=ww-guest-$$
remote=ww-remote-$$
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  for ns in "$router" "$guest" "$remote"; do ip netns del "$ns"; done
}
trap cleanup EXIT
for ns in "$router" "$guest" "$remote"; do ip netns add "$ns"; done
ip link set lo up
ip link add pztest type veth peer name uplink netns "$router"
ip -n "$router" link add tap0 type veth peer name eth0 netns "$guest"
ip link add netbird type veth peer name eth0 netns "$remote"
ip link set pztest up
ip link set netbird up
ip -n "$router" link set uplink up
ip -n "$router" link set tap0 up
ip -n "$guest" link set eth0 up
ip -n "$remote" link set eth0 up
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.pztest.route_localnet=1
ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip addr add fe80::1/64 dev pztest nodad
ip -n "$router" addr add fe80::2/64 dev uplink nodad
ip -n "$router" addr add 10.192.0.1 peer 10.192.0.2/32 dev tap0
ip -n "$router" addr add fd84:7061:7370::1/64 dev tap0 nodad
ip -n "$guest" addr add 10.192.0.2/24 dev eth0
ip -n "$guest" addr add fd84:7061:7370::2/64 dev eth0 nodad
ip addr add fd95::1/64 dev netbird nodad
ip -n "$remote" addr add fd95::12/64 dev eth0 nodad
ip route add 10.192.0.2 via inet6 fe80::2 dev pztest
ip route add fd84:7061:7370::/64 via fe80::2 dev pztest
ip -n "$router" -4 route add default via inet6 fe80::1 dev uplink
ip -n "$router" -6 route add default via fe80::1 dev uplink
ip -n "$guest" route add default via 10.192.0.1
ip -n "$guest" -6 route add default via fd84:7061:7370::1

python3 -m http.server 8080 -b 127.0.0.1 &
python3 -m http.server 8080 -b fd95::1 &
ip netns exec "$remote" python3 -m http.server 8080 -b fd95::12 &
request() {
  ip netns exec "$guest" curl --noproxy '*' -gfs --max-time 1 -o /dev/null "http://$1/"
}
blocked() {
  if request "$1"; then echo "unexpected access to $1"; exit 1; fi
}
v4=10.192.0.1:1055
v6='[fd84:7061:7370::1]:1055'
nft -f - <<<"$BASE"
nft -f - <<<"$HOST_V4"
ip netns exec "$router" nft -f - <<<"$ROUTER_V4"
nft -f - <<<"$BASE"
for attempt in {1..10}; do
  if request "$v4"; then break; fi
  sleep 0.1
done
request "$v4"
blocked 169.254.105.5:1055
blocked 10.192.0.1:8080
blocked "$v6"
nft -f - <<<"$REMOVE"
ip netns exec "$router" nft -f - <<<"$DISABLED"
nft -f - <<<"$HOST_OFF"
blocked "$v4"
blocked 169.254.105.5:1055
nft -f - <<<"$HOST_V6"
ip netns exec "$router" nft -f - <<<"$ROUTER_V6"
nft -f - <<<"$BASE"
request "$v6"
blocked '[fd95::12]:8080'
blocked '[fd95::1]:8080'
blocked "$v4"
nft -f - <<<"$REMOVE"

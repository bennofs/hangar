#!/usr/bin/env bash
# network::incoming_firewall supplies the generated rulesets.
set -eu
: "${DEFAULT_RULES:?}" "${CUSTOM_RULES:?}"
exec unshare -Urnm bash -eu <<'TEST'
export PATH="$PATH:/usr/sbin"
mount -t tmpfs tmpfs /run
sysctl -qw net.ipv4.ip_forward=1

endpoint() {
  local ns=$1 link=$2 subnet=$3
  ip netns add "$ns"
  ip link add "$link" type veth peer name eth0 netns "$ns"
  ip addr add "$subnet.1/24" dev "$link"
  ip link set "$link" up
  ip -n "$ns" addr add "$subnet.2/24" dev eth0
  ip -n "$ns" link set eth0 up
  ip -n "$ns" route add default via "$subnet.1"
}
endpoint guest pvtest 10.192.0
endpoint client vpn 10.1.0
ip -6 addr add fd84:7061:7370::1/64 dev pvtest nodad
ip -n guest -6 addr add fd84:7061:7370::2/64 dev eth0 nodad
ip -n client addr add 10.1.0.3/24 dev eth0

probe() {
  ip netns exec "$1" ping -q -c1 -W1 -I "$2" "$3"
}
blocked() {
  if probe "$@"; then
    echo "unexpected connectivity from $2 to $3" >&2
    exit 1
  else
    test "$?" = 1
  fi
}

nft -f - <<<"$DEFAULT_RULES"
nft -f - <<<"$VM_RULES"
# Host connections work even when Relai blocks forwarded clients.
ping -q -c1 -W1 10.192.0.2
ping -q -c1 -W1 fd84:7061:7370::2
blocked guest 10.192.0.2 10.192.0.1
blocked guest fd84:7061:7370::2 fd84:7061:7370::1
blocked client 10.1.0.2 10.192.0.2
# Change only the shared chain while the guest stays connected.
nft -f - <<<"$CUSTOM_RULES"
blocked client 10.1.0.2 10.192.0.2
# Switching to direct mode enables the shared incoming policy.
nft flush chain inet pvtest relai
probe client 10.1.0.2 10.192.0.2
blocked client 10.1.0.3 10.192.0.2
blocked guest 10.192.0.2 10.1.0.2
# A failed update must leave the last policy intact.
if nft -f - <<<"${CUSTOM_RULES/icmp type echo-request/invalid syntax}" 2>/dev/null; then
  exit 1
fi
probe client 10.1.0.2 10.192.0.2
nft -f - <<<"$DEFAULT_RULES"
blocked client 10.1.0.2 10.192.0.2
# Recovery and cleanup must both tolerate existing or missing state.
nft -f - <<<"$VM_RULES"
nft -f - <<<"$REMOVE_RULES"
nft -f - <<<"$REMOVE_RULES"
nft list chain inet pasiv incoming
if nft list chain inet pasiv pvtest 2>/dev/null || nft list table inet pvtest 2>/dev/null; then
  exit 1
fi
TEST

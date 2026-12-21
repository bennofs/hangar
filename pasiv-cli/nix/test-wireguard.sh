#!/bin/sh
# Source only in a disposable network and mount namespace. Both UDP sockets
# live on the original loopback, but inner TCP crosses two WireGuard devices.
set -eu
ip link set lo up
previous_umask=$(umask)
umask 077
keys=$(mktemp -d)
for name in server writer reader; do
  wg genkey >"$keys/$name"
  wg pubkey <"$keys/$name" >"$keys/$name.pub"
done
export PN_SERVER=$(cat "$keys/server.pub") PN_WRITER=$(cat "$keys/writer.pub") PN_READER=$(cat "$keys/reader.pub")
ip link add wg-server type wireguard
ip link add wg-client type wireguard
wg set wg-server private-key "$keys/server" listen-port 51111 peer "$PN_WRITER" allowed-ips 10.77.0.2/32 peer "$PN_READER" allowed-ips 10.77.0.3/32
wg set wg-client private-key "$keys/writer" peer "$PN_SERVER" allowed-ips 10.77.0.1/32 endpoint 127.0.0.1:51111
rm -r "$keys"
umask "$previous_umask"
ip addr add 10.77.0.1/24 dev wg-server
ip link set wg-server up
unshare -n sh -c 'ip link set lo up; exec sleep 3600' &
export PN_CLIENT_PID=$!
# Wait until unshare has moved the child to its own namespace.
while [ "$(readlink /proc/$PN_CLIENT_PID/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.01; done
ip link set wg-client netns "$PN_CLIENT_PID"
nsenter -t "$PN_CLIENT_PID" -n ip addr add 10.77.0.2/24 dev wg-client
nsenter -t "$PN_CLIENT_PID" -n ip link set wg-client up

## Run ./tests/nix-links.sh from pasiv-cli/nix. The launcher creates private
## network and mount namespaces and substitutes only the disk setup.
import std/[json, net]
import support

const
  store = "ip netns exec server env guest=store busybox sh /run/boot "
  vm = "0123456789abcdef01234567"
  boot = "busybox sh /run/boot "
  ping = "ping -q -c1 -W2 10.77.0.1"

proc client(vid: int): string =
  "ip netns exec c" & $vid & " env guest=c" & $vid & " "

proc enroll() =
  doAssert paramStr(2) == "10.78.0.1:9601" and paramStr(3) == vm
  let s = newSocket()
  s.connect("10.78.0.1", Port(9601), 2000)
  s.close()
  echo "owner"

proc listenForGuests() =
  let s = newSocket()
  s.bindAddr(Port(9601), "10.78.0.1")
  s.listen()
  for expected in ["10.78.0.2", "10.78.0.254"]:
    var peer: owned(Socket)
    var address: string
    s.acceptAddr(peer, address)
    doAssert address == expected
    peer.close()

proc tutorial() =
  echo "1. Give the coordinator a tagged trunk and each guest an access port"
  run("ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0")
  run("ip link set br0 up")
  for ns in ["server", "c1", "c253"]:
    run("ip netns add " & ns)
    let ip = "ip -n " & ns & " "
    run(ip & "link set lo up")
    run(ip & "link add eth0 type dummy")
    run(ip & "link set eth0 up")
    run(ip & "addr add 192.0.2.2/24 dev eth0")
    run(ip & "route add default via 192.0.2.1")
    run("ip link add " & ns & " type veth peer name eth1 netns " & ns)
    run("ip link set " & ns & " master br0 up")

  echo "2. Reject an overlapping route and initialize the coordinator"
  run("ip -n server addr add 10.78.0.2/30 dev eth0")
  reject(store & "network")
  run("ip -n server addr del 10.78.0.2/30 dev eth0")
  run(store & "coordinator-init https://weir.example", input = "token")
  doAssert getFilePermissions("/run/store/token") == {fpUserRead, fpUserWrite}
  doAssert readFile("/run/store/token") == "token"
  doAssert getFileSize("/run/store/wg.key") > 0
  run(store & "network")
  doAssert parseFile("/run/store/coordinator.json")["EnrollmentAddress"] == %"10.78.0.1:9601"
  let listener = startProcess("ip", args = ["netns", "exec", "server", getAppFilename(), "listen"],
                              options = {poParentStreams, poUsePath})
  defer:
    if listener.running: listener.terminate()
    listener.close()
  for attempt in 1..100:
    if execCmdEx(store & "coordinator-ready").exitCode == 0: break
    sleep(50)
  run(store & "coordinator-ready")
  for invalid in ["0", "01", "254", "-1", "1.2", "../token"]:
    reject(store & "coordinator-link " & invalid)
    reject(store & "coordinator-unlink " & invalid)
    reject(store & "enroll-link " & invalid & " " & vm)

  echo "3. Enroll the first and last VLAN and exchange WireGuard traffic"
  run("wg genkey > /run/key")
  let pub = run("wg pubkey < /run/key")
  run("ip -n server link add wg0 type wireguard")
  run("ip netns exec server wg set wg0 private-key /run/key listen-port 51820")
  run("ip -n server addr add 10.77.0.1/24 dev wg0")
  run("ip -n server link set wg0 up")
  for vid in [1, 253]:
    let guest = client(vid)
    let tag = $vid
    run("bridge vlan add dev server vid " & tag)
    run("bridge vlan add dev c" & tag & " vid " & tag & " pvid untagged")
    reject(store & "coordinator-link " & tag & " bad-id")
    run(store & "coordinator-link " & tag & " " & vm)
    run(store & "coordinator-link " & tag)
    doAssert readFile("/run/store/links/" & tag).strip == vm
    createDir("/run/c" & tag)
    doAssert run(guest & boot & "enroll-link " & tag & " " & vm) == "owner"
    doAssert readFile("/run/c" & tag & "/peer-vid").strip == tag
    run(guest & "ping -q -c1 -W2 10.78.0.1")
    let address = "10.77.0." & $(vid + 1) & "/32"
    run("wg genkey > /run/client")
    let peer = run("wg pubkey < /run/client")
    run("ip netns exec server wg set wg0 peer " & peer & " allowed-ips " & address)
    run(guest & "ip link add wg-pasiv type wireguard")
    run(guest & "wg set wg-pasiv private-key /run/client peer " & pub &
        " endpoint 10.78.0.1:51820 allowed-ips 10.77.0.1/32")
    run(guest & "ip addr add " & address & " dev wg-pasiv")
    run(guest & "ip link set wg-pasiv up")
    run(guest & "ip route add 10.77.0.1/32 dev wg-pasiv")
    run(guest & ping)
  doAssert listener.waitForExit(3000) == 0

  echo "4. Rebuild both links from disk and remove only the first"
  run("ip -n server link del eth1.1")
  run("ip -n server link del eth1.253")
  run("ip -n server addr del 10.78.0.1/32 dev lo")
  run(store & "network")
  for vid in [1, 253]:
    run(client(vid) & "ip neigh flush dev eth1")
    run(client(vid) & ping)
  for attempt in 1..2: run(store & "coordinator-unlink 1")
  run(store & "network")
  reject("ip -n server route get 10.78.0.2")
  reject(client(1) & "ping -q -c1 -W1 10.78.0.1")
  reject(client(1) & "ip route get 10.78.0.254")
  run(client(253) & ping)

  echo "5. Repair an invalid saved VLAN before reconnecting"
  run(client(253) & "ip link set eth1 down")
  reject(client(253) & "ip route get 10.78.0.1")
  writeFile("/run/c253/peer-vid", "254\n")
  reject(client(253) & boot & "reconnect")
  writeFile("/run/c253/peer-vid", "253\n")
  run(client(253) & boot & "reconnect")
  run(client(253) & ping)

case paramStr(1)
of "links": tutorial()
of "listen": listenForGuests()
of "enroll": enroll()
of "connect": doAssert "dev eth1" in run("ip route get 10.78.0.1")
else: quit("Run nix-links.sh in isolated namespaces")

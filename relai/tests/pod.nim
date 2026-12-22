## nim c tests/pod.nim
## sudo unshare -n tests/pod target/debug/relai
## Use a fresh network namespace. The gateway owns eth1 and eth2.
import std/[net, streams]
import support

proc echoClient(port, label: string) =
  let s = newSocket()
  defer: s.close()
  s.bindAddr(Port(23456), "10.0.2.15")
  s.connect("192.0.2.99", Port(parseInt(port)), 4000)
  s.send(label)
  doAssert s.recv(1, 4000) == label

proc exercise(binary: string) =
  let root = createTempDir("pod-", "")
  defer: removeDir(root)
  echo "1. Reject missing, reserved and duplicate gateway interfaces"
  for args in ["", "eth0 config", "eth1 config eth1 config"]:
    let invalid = execCmdEx(quoteShell(binary) & " pod " & args, workingDir = root)
    doAssert invalid.exitCode != 0 and "interface" in invalid.output.toLowerAscii

  echo "2. Give each guest the same address on a separate link"
  discard run("ip".findExe, "link", "set", "lo", "up")
  discard run("ip".findExe, "addr", "add", "192.0.2.99/32", "dev", "lo")
  let server = newSocket()
  defer: server.close()
  server.bindAddr(Port(0), "192.0.2.99")
  server.listen()
  let port = $server.getLocalAddr()[1]
  var peers, clients: seq[Process]
  var sockets: seq[Socket]
  defer:
    for s in sockets: s.close()
    for p in clients & peers:
      if p.running: p.terminate()
      discard p.waitForExit(3000)
      p.close()
  var args = @["pod"]
  proc inside(i: int): seq[string] = @["-n", "-t", $peers[i-1].processID]
  for i in 1..2:
    let link = "eth" & $i
    let peer = startProcess("unshare", args = ["-n", "sh", "-c", "echo ready; exec sleep 30"],
                            options = {poUsePath})
    peers.add(peer)
    doAssert readable(peer.outputHandle) and peer.outputStream.readLine() == "ready"
    discard run(findExe("ip"), "link", "add", link, "type", "veth", "peer", "name", "eth0",
                "netns", $peer.processID)
    for command in ["ip link set eth0 up", "ip addr add 10.0.2.15/24 dev eth0",
                    "ip route add default via 10.0.2.2"]:
      discard run(findExe("nsenter"), inside(i) & command.splitWhitespace)
    writeFile(root / ("config" & $i), "policies=['policy" & $i & "']\n")
    writeFile(root / ("policy" & $i), "[dns]\n'mirror.test'=['192.0.2." & $i &
      "']\n[[rules]]\nmode='pass'\nprotocol='tcp'\nhost='192.0.2.99'\nport=" & port)
    args.add([link, "config" & $i])
  let gateway = startProcess(binary, workingDir = root, args = args, options = {})
  defer: finish(gateway)
  doAssert readable(gateway.errorHandle, 5000) and gateway.errorStream.readLine() == "ready"

  echo "3. Check per-link DNS and independent simultaneous TCP flows"
  for i in 1..2:
    let answer = run(findExe("nsenter"), inside(i) & @["busybox", "nslookup", "mirror.test", "10.0.2.2"])
    doAssert "192.0.2." & $i in answer
    doAssert dirExists(root / "relai-logs" / ("eth" & $i))
    clients.add startProcess("nsenter", args = inside(i) & @[getAppFilename(), port, $i],
                             options = {poUsePath, poParentStreams})
    doAssert readable(server.getFd.cint, 4000)
    var conn: owned(Socket)
    server.accept(conn)
    doAssert conn.recv(1, 4000) == $i
    sockets.add(conn)
  for i, conn in sockets:
    conn.send($(i+1))
    doAssert clients[i].waitForExit(5000) == 0

if paramCount() == 2: echoClient(paramStr(1), paramStr(2))
else: exercise(absolutePath(paramStr(1)))

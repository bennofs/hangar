## cargo build --locked
## nim c -r tests/functional.nim target/debug/relai
## A socket pair stands in for a guest NIC. All upstream traffic stays on
## loopback. The optional full-disk runner supplies a private 1 MiB tmpfs.
import std/[net, sequtils]
import support

template example(title: string, body: untyped) =
  block:
    echo title
    let root {.inject.} = createTempDir("relai-", "")
    defer: removeDir(root)
    let config {.inject.} = root / "config"
    let logs {.inject.} = root / "logs"
    let pcap {.inject.} = root / "pcap"
    let base {.inject.} = "[log]\ndirectory='" & logs & "'\n"
    let capture {.inject.} = "[pcap]\nenabled=true\ndirectory='" & pcap & "'\n"
    body

let relai = absolutePath(paramStr(1))

if existsEnv("RELAI_TEST_TMPFS"):
  example "Keep reserved log and capture space usable on a full disk":
    writeFile(config, base & capture)
    withLink relai, config, false, guest, child:
      guest.send(datagram(8080))
      for attempt in 1..100:
        if toSeq(walkFiles(logs / "*")).anyIt(getFileSize(it) > 0): break
        sleep(10)
      doAssert toSeq(walkFiles(logs / "*")).anyIt(getFileSize(it) > 0)
      fillTmpfs(root)
    doAssert parseJson(relai.run("logs", logs))["decision"] == %"deny"
    doAssert datagram(8080) in relai.run("pcap", pcap)
  quit(0)

example "1. Validate relative policy paths and inspect effective settings":
  writeFile(config, "settings='limits'\npolicies=['policy']\n" & base)
  writeFile(root / "limits", "[limits]\nflows=3\n")
  writeFile(root / "policy", "")
  let settings = parseJson(relai.run("check", config, "--settings"))
  doAssert settings["limits"]["flows"] == %3
  doAssert settings["pcap"]["enabled"] == %false
  writeFile(root / "policy", "not TOML")
  let invalid = execCmdEx(quoteShellCommand([relai, "check", config]))
  doAssert invalid.exitCode != 0 and invalid.output.len > 0

example "2. Resolve a static DNS name without granting outbound access":
  writeFile(config, "policies=['policy']\n" & base)
  writeFile(root / "policy", "[dns]\n'mirror.test'=['192.0.2.42']\n")
  withLink relai, config, false, guest, child:
    let answer = guest.lookup("mirror")
    doAssert answer.endsWith("\xc0\0\2\x2a")
    doAssert (guest.lookup("missing")[3].ord and 15) == 5 # REFUSED
    guest.send(datagram(8080))
    guest.send(arp)
    doAssert guest.receive(1500)[0..11] == mac & gateway
  let denied = parseJson(relai.run("logs", logs, "--filter", "127.0.0.1"))
  doAssert denied["decision"] == %"deny" and denied["port"] == %8080
  doAssert relai.run("logs", logs, "--filter", "absent").len == 0

example "3. Forward UDP only while every policy permits the flow":
  let upstream = newSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, buffered = false)
  defer: upstream.close()
  upstream.bindAddr(Port(0), "127.0.0.1")
  let port = upstream.getLocalAddr()[1].int
  let allow = "[[rules]]\nmode='pass'\nprotocol='udp'\nhost='127.0.0.1'\nport=" & $port & "\n"
  let outer = root / "outer"
  writeFile(outer, allow)
  writeFile(root / "inner", allow)
  writeFile(config, "policies=['outer','inner']\n" & base)
  withLink relai, config, false, guest, child:
    guest.send(datagram(port))
    doAssert upstream.getFd.cint.receive(4) == "test"
    # Invalid edits leave the last good policy active.
    writeFile(outer, "invalid policy")
    sleep(350)
    guest.send(datagram(port))
    doAssert upstream.getFd.cint.receive(4) == "test"
    # An atomic replacement with an empty policy revokes the existing flow.
    writeFile(root / "replacement", "")
    moveFile(root / "replacement", outer)
    sleep(350)
    guest.send(datagram(port))
    doAssert not readable(upstream.getFd.cint, 300)

example "4. Match an IPv6 reply and drop a damaged datagram":
  let upstream = newSocket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP, buffered = false)
  defer: upstream.close()
  upstream.bindAddr(Port(0), "::1")
  let port = upstream.getLocalAddr()[1].int
  writeFile(config, "ipv6='fd00::/64'\npolicies=['policy']\n" & base)
  writeFile(root / "policy", "[[rules]]\nmode='pass'\nprotocol='udp'\nhost='::1'\nport=" & $port)
  withLink relai, config, false, guest, child:
    let frame = gateway & mac & "\x86\xdd" & udp(guestV6, loopbackV6, 3456, port, "hello")
    guest.send(frame)
    doAssert readable(upstream.getFd.cint)
    var data, host: string
    var peer: Port
    doAssert upstream.recvFrom(data, 32, host, peer) == 5 and data == "hello"
    upstream.sendTo(host, peer, "world")
    let reply = mac & gateway & "\x86\xdd" & udp(loopbackV6, guestV6, port, 3456, "world")
    doAssert guest.receive(1500) == reply
    guest.send(frame[0..^2] & "!")
    doAssert not readable(upstream.getFd.cint, 300)

example "5. Route a hooked UDP flow through a local provider":
  let pair = inboundPair()
  defer: closePair(pair)
  let provider = pair[0]
  writeFile(config, "inbound=[" & $pair[1] & "]\npolicies=['policy']\n" & base)
  writeFile(root / "policy", """
[[rules]]
mode = "hook"
protocol = "udp"
host = "192.0.2.1"
port = 1000
hook_token = "tutorial"
""")
  withLink relai, config, false, guest, child:
    # The inbound link carries raw IP. A provider claims a token on port
    # 1094 and then exchanges whole IP packets inside its UDP payload.
    let peer = "\xc0\0\2\x63"
    let target = "\xc0\0\2\1"
    let magic = parseHexStr("08675265c1708253869839ee6754d92f")
    proc submit(payload: string) = provider.send(udp(peer, gatewayIp, 4567, 1094, payload))
    proc receivePayload(): string = provider.receive(1500)[28..^1]
    submit(magic & "CLAIM unknown")
    doAssert not readable(provider, 200)
    submit(magic & "CLAIM tutorial")
    doAssert receivePayload() == "OK"
    guest.send(datagram(1000, 3456, "ping", target))
    doAssert receivePayload() == udp(guestIp, target, 3456, 1000, "ping")
    let reply = udp(target, guestIp, 1000, 3456, "pong")
    submit(reply)
    doAssert guest.receive(1500) == mac & gateway & "\x08\0" & reply

example "6. Lower a live limit without evicting existing flows":
  let upstream = newSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, buffered = false)
  defer: upstream.close()
  upstream.bindAddr(Port(0), "127.0.0.1")
  let port = upstream.getLocalAddr()[1].int
  let settings = root / "settings"
  let audit = root / "audit"
  writeFile(settings, "[limits]\nflows=2\n")
  writeFile(root / "policy", "[[rules]]\nmode='pass'\nprotocol='udp'\nhost='127.0.0.1'\nport=" & $port)
  writeFile(config, "settings='settings'\npolicies=['policy']\naudit_socket='" & audit &
    "'\n" & base & "[pcap]\ndirectory='" & pcap & "'\n")
  withLink relai, config, false, guest, child:
    proc flow(source: int): Port =
      guest.send(datagram(port, source))
      doAssert readable(upstream.getFd.cint)
      var data, host: string
      doAssert upstream.recvFrom(data, 8, host, result) == 4 and data == "test"
    let peers = [flow(1234), flow(1235)]
    writeFile(settings, "[limits]\nflows=1\n[pcap]\nenabled=true\n")
    doAssert waitLimit(audit, 1)["flows"] == %2
    doAssert peers == [flow(1234), flow(1235)]
    guest.send(datagram(port, 1236))
    doAssert not readable(upstream.getFd.cint, 300)
    writeFile(settings, "[limits]\nflows=3\n")
    let usage = waitLimit(audit, 3)
    doAssert usage["pcap"]["enabled"] == %false and usage["pcap"]["used_bytes"].getInt > 0
    discard flow(1236)
    doAssert waitLimit(audit, 3)["flows"] == %3

example "7. Split a stream header and combine two Ethernet frames":
  writeFile(config, base & capture)
  withLink relai, config, true, guest, child:
    let frame = "\0\0\0\x2a" & arp
    guest.send(frame[0..1])
    guest.send(frame[2..^1] & frame)
    for i in 1..2:
      doAssert guest.readExactly(4) == frame[0..3]
      doAssert guest.readExactly(42)[0..11] == mac & gateway
  let data = relai.run("pcap", pcap)
  doAssert data.count("\x0a\x0d\x0d\x0a") == 1 and data.count(arp) == 2
  doAssert toSeq(walkDir(pcap)).len == 1 and toSeq(walkDir(logs)).len == 0

example "8. Follow a capture across flushes and segment rotation":
  # A section header and four padded 42-byte packets fit in 352 bytes.
  writeFile(config, base & capture & "segment_bytes=352\n")
  var live = ""
  withLink relai, config, false, guest, child:
    let reader = startProcess(relai, args = ["pcap", pcap, "--follow"])
    defer:
      reader.terminate()
      discard reader.waitForExit(3000)
      reader.close()
    for expected in [200, 352, 552]:
      guest.send(arp)
      doAssert guest.receive(42)[0..11] == mac & gateway
      while live.len < expected: live.add reader.outputHandle.receive(4096)
      doAssert live.len == expected
  doAssert toSeq(walkDir(pcap)).len == 2
  doAssert live == relai.run("pcap", pcap) and live.count(arp) == 3

when defined(linux):
  import vhost
  example "9. Exchange ARP through shared vhost-user queues":
    writeFile(config, base)
    checkVhost(relai, config, root)

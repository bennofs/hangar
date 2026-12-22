import std/[json, os, osproc, posix, streams, strutils, tempfiles]
import std/net as net
export json, os, osproc, strutils, tempfiles

proc readable*(fd: cint, ms = 3000): bool =
  var event = TPollfd(fd:fd, events:POLLIN)
  let count = poll(addr event, 1, ms.cint)
  doAssert count >= 0
  count == 1

proc receive*(fd: cint, size: int): string =
  doAssert readable(fd), "timed out waiting for data"
  result.setLen(size)
  let n = posix.read(fd, addr result[0], size)
  doAssert n > 0, "unexpected EOF"
  result.setLen(n)

proc send*(fd: cint, bytes: string) =
  doAssert posix.write(fd, bytes.cstring, bytes.len) == bytes.len

proc finish*(child: Process) =
  if child.running: child.terminate()
  defer: child.close()
  doAssert child.waitForExit(3000) == 0

proc run*(binary: string, args: varargs[string]): string =
  let child = startProcess(binary, args = args, options = {poStdErrToStdOut})
  defer: child.close()
  result = child.outputStream.readAll()
  doAssert child.waitForExit() == 0, result

proc launch*(binary, config, mode, link: string): Process =
  startProcess(binary, args = ["run", "--config", config, mode, link, "--ready-fd", "1"],
               options = {})

proc ready*(child: Process) =
  doAssert child.outputHandle.receive(1) == "1"

template withLink*(binary, config: string, stream: bool, guest, child, body: untyped) =
  block:
    var pair: array[2, cint]
    let kind = if stream: posix.SOCK_STREAM else: posix.SOCK_DGRAM
    doAssert socketpair(posix.AF_UNIX, kind, 0, pair) == 0
    let guest = pair[0]
    doAssert fcntl(guest, F_SETFD, FD_CLOEXEC) == 0
    defer: discard posix.close(guest)
    let mode = if stream: "--fd" else: "--ethernet-fd"
    let child = launch(binary, config, mode, $pair[1])
    discard posix.close(pair[1])
    defer: finish(child)
    child.ready()
    body
    if stream:
      doAssert shutdown(SocketHandle(guest), SHUT_WR) == 0
      doAssert child.waitForExit(3000) == 0

const
  mac* = "\x02\x02\x02\x02\x02\x02"
  gateway* = "\x02\x02\x02\x02\x02\x03"
  arp* = repeat('\xff', 6) & mac & parseHexStr("08060001080006040001") &
    mac & parseHexStr("0a00020f0000000000000a000202")

proc be16(n: int): string = $char(n shr 8) & $char(n and 255)

proc checksum(bytes: string): string =
  var total = 0
  for i in countup(0, bytes.high, 2):
    total += bytes[i].ord * 256
    if i+1 < bytes.len: total += bytes[i+1].ord
  while total > 65535: total = (total and 65535) + (total shr 16)
  be16(65535 - total)

const
  guestIp* = "\x0a\0\2\x0f"
  gatewayIp* = "\x0a\0\2\2"
  guestV6* = parseHexStr("fd000000000000000000000000000002")
  loopbackV6* = parseHexStr("00000000000000000000000000000001")

proc udp*(src, dst: string, source, port: int, payload: string): string =
  let length = be16(8 + payload.len)
  var body = be16(source) & be16(port) & length & "\0\0" & payload
  let sum = checksum(src & dst & "\0\x11" & length & body)
  body[6..7] = if sum == "\0\0": "\xff\xff" else: sum
  if src.len == 16:
    return "\x60\0\0\0" & length & "\x11\xff" & src & dst & body
  var ip = "\x45\0" & be16(20 + body.len) & parseHexStr("0000400040110000") & src & dst
  ip[10..11] = checksum(ip)
  ip & body

proc datagram*(port: int, source = 2345, payload = "test", dest = "\x7f\0\0\1"): string =
  gateway & mac & "\x08\0" & udp(guestIp, dest, source, port, payload)

proc inboundPair*(): array[2, cint] =
  doAssert socketpair(posix.AF_UNIX, posix.SOCK_DGRAM, 0, result) == 0
  doAssert fcntl(result[0], F_SETFD, FD_CLOEXEC) == 0

proc closePair*(pair: array[2, cint]) =
  for fd in pair: discard posix.close(fd)

proc readExactly*(fd: cint, size: int): string =
  while result.len < size: result.add fd.receive(size - result.len)

proc lookup*(guest: cint, name: string): string =
  let query = parseHexStr("123401000001000000000000") & $char(name.len) & name &
    "\x04test\0\0\1\0\1"
  guest.send(datagram(53, 5300, query, "\x0a\0\2\2"))
  let packet = guest.receive(1500)
  doAssert packet[0..11] == mac & gateway and packet[42..43] == "\x12\x34"
  packet[42..^1]

proc waitLimit*(path: string, limit: int): JsonNode =
  for attempt in 1..100:
    let s = newSocket(net.AF_UNIX, net.SOCK_STREAM, net.IPPROTO_IP)
    defer: s.close()
    s.connectUnix(path)
    s.send("\2\0")
    var data = ""
    while true:
      let chunk = s.recv(4096, 2000)
      if chunk.len == 0: break
      data.add(chunk)
    result = parseJson(data)
    if result["settings"]["limits"]["flows"].getInt == limit: return
    sleep(20)
  raise newException(IOError, "settings did not reload: " & $result)

proc fillTmpfs*(root: string) =
  let file = open(root / "padding", fmWrite)
  defer: file.close()
  var space: Statvfs
  doAssert statvfs(root.cstring, space) == 0
  doAssert space.f_blocks * space.f_frsize <= 1024 * 1024
  doAssert posix_fallocate(file.getFileHandle, 0, Off(space.f_bavail * space.f_frsize)) == 0
  doAssert statvfs(root.cstring, space) == 0 and space.f_bavail == 0

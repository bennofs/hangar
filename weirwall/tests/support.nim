from std/posix import access, F_OK
import std/[httpclient, json, net, os, osproc, strutils]
export httpclient, json, net, os, osproc

proc stop*(p: Process) =
  if p.running: p.terminate()
  discard p.waitForExit(3000)
  p.close()

proc waitFor*(p: Process, path: string) =
  for attempt in 1..500:
    doAssert p.running, "process exited before creating " & path
    if access(path.cstring, F_OK) == 0: return
    sleep(10)
  raise newException(IOError, "timed out waiting for " & path)

proc freePort*(): Port =
  let s = newSocket()
  defer: s.close()
  s.bindAddr(Port(0), "127.0.0.1")
  s.getLocalAddr()[1]

proc serve*(binary, config: string, port: Port): Process =
  result = startProcess(binary, args = ["serve", config], options = {poParentStreams})
  for attempt in 1..500:
    doAssert result.running, "server exited during startup"
    let s = newSocket()
    try:
      s.connect("127.0.0.1", port, 500)
      return
    except OSError:
      sleep(10)
    finally: s.close()
  result.stop()
  raise newException(IOError, "server did not start")

proc request*(url, token: string, verb: HttpMethod, body = "", expected = 200): string =
  let client = newHttpClient(timeout = 15000)
  defer: client.close()
  client.headers = newHttpHeaders({"Authorization": "Bearer " & token,
    "Content-Type": (if url.endsWith("/call") or url.endsWith("/weir"): "application/cbor" else: "application/json")})
  let response = client.request(url, verb, body)
  doAssert response.code.int == expected, url & " returned " & response.status & " " & response.body
  response.body

# A tiny local service. Each request is a single CBOR unsigned integer.
# Incrementing it makes a successful round trip distinguishable from an echo.
proc backend*(path: string) =
  let listener = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_IP)
  listener.bindUnix(path)
  listener.listen()
  writeFile(path & ".ready", "")
  for count in [1, 2]:
    var peer: owned(Socket)
    listener.accept(peer)
    for i in 1..count:
      doAssert peer.recv(1, 3000) == $char(i)
      peer.send($char(i + 1))
    peer.close()
  listener.close()

# A registration is a CBOR map. Wasm is a byte string, while upstream
# names and tokens are text. The log example needs one 64 KiB memory page.
proc registration*(wasm, upstream: string): string =
  proc size(n: int): string =
    result = newString(4)
    for i in 0..3: result[3-i] = char((n shr (8*i)) and 255)
  proc text(s: string): string =
    doAssert s.len <= 255
    "\x78" & $char(s.len) & s
  "\xa4" & text("wasm") & "\x5a" & size(wasm.len) & wasm &
    text("upstreams") & "\xa1" & text("counter") & text(upstream) &
    text("memory_size") & "\x1a" & size(65536) &
    text("keepalive_seconds") & "\x18\x3c"

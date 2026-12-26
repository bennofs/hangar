## Pasiv API v1 uses a sequence of definite-length CBOR items on a Unix socket.
import std/[json, net, os]
export json, net

proc head(buf: var string, kind: int, n: uint64) =
  if n < 24:
    buf.add char(kind * 32 + int(n))
  else:
    let size = if n < 256: 0 elif n < 65536: 1 elif n <= high(uint32): 2 else: 3
    buf.add char(kind * 32 + 24 + size)
    for i in countdown((1 shl size) - 1, 0):
      buf.add char((n shr (8 * i)) and 255)

proc encode*(buf: var string, v: JsonNode) =
  case v.kind
  of JNull: buf.add char(246)
  of JBool: buf.add char(244 + ord(v.getBool))
  of JInt:
    let n = v.getBiggestInt
    if n < 0: buf.head(1, uint64(-1 - n))
    else: buf.head(0, uint64(n))
  of JString:
    buf.head(3, uint64(v.str.len))
    buf.add v.str
  of JArray:
    buf.head(4, uint64(v.len))
    for item in v: buf.encode(item)
  of JObject:
    buf.head(5, uint64(v.len))
    for key, item in v:
      buf.encode(%key)
      buf.encode(item)
  of JFloat: raise newException(ValueError, "unexpected floating point request")

proc encodeBytes*(buf: var string, data: string) =
  buf.head(2, uint64(data.len))
  buf.add data

proc encodeDataFrame*(buf: var string, data: string) =
  buf.head(5, 1)
  buf.encode(%"Data")
  buf.encodeBytes(data)

proc readByte(s: Socket): uint8 =
  if s.recv(addr result, 1) != 1:
    raise newException(IOError, "incomplete CBOR item")

proc receive*(s: Socket): JsonNode =
  let tag = s.readByte()
  let info = tag and 31
  var n = uint64(info)
  if info >= 24:
    if info > 27: raise newException(ValueError, "invalid CBOR length")
    n = 0
    for i in 0 ..< (1 shl (info - 24)):
      n = (n shl 8) or s.readByte()
  case tag shr 5
  of 0: return %int64(n)
  of 1: return %(-1 - int64(n))
  of 2:
    if n == 0: return %""
    let data = s.recv(int(n))
    if data.len != int(n): raise newException(IOError, "truncated CBOR bytes")
    return %data
  of 3:
    if n == 0: return %""
    let text = s.recv(int(n))
    if text.len != int(n): raise newException(IOError, "truncated CBOR text")
    return %text
  of 4:
    result = newJArray()
    for i in 0 ..< int(n): result.add s.receive()
  of 5:
    result = newJObject()
    for i in 0 ..< int(n):
      let key = s.receive().str
      result[key] = s.receive()
  of 7:
    case info
    of 20, 21: return %(info == 21)
    of 22: return newJNull()
    of 26: return %cast[float32](uint32(n))
    of 27: return %cast[float64](n)
    else: raise newException(ValueError, "unsupported CBOR value " & $tag)
  else: raise newException(ValueError, "unsupported CBOR tag " & $tag)

let brokerSocket* = getEnv("PASIV_TEST_SOCKET", "/run/pasiv.sock")

proc connect*(): Socket =
  result = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_IP)
  result.connectUnix(brokerSocket)

proc send*(s: Socket, v: JsonNode) =
  var buf: string
  buf.encode(v)
  s.send(buf)

var namespace* = "functional"

template inNamespace*(name: string, body: untyped) =
  block:
    let previous = namespace
    namespace = name
    defer: namespace = previous
    body

proc message*(op: string, fields: JsonNode): JsonNode =
  result = %*{"version": 1, "namespace": namespace, "op": op}
  for key, value in fields: result[key] = value

proc request*(op: string, fields = newJObject()): Socket =
  result = connect()
  result.send(message(op, fields))

proc raw*(op: string, fields = newJObject()): JsonNode =
  let s = request(op, fields)
  defer: s.close()
  result = s.receive()
  if op == "checkpoint" and not result.hasKey("error"):
    doAssert result == %*{"type":"captured"}
    result = s.receive()
    if not result.hasKey("error"):
      doAssert result["type"] == %"done"
      result = result["vm"]

proc check*(v: JsonNode): JsonNode =
  if v.kind == JObject and v.hasKey("error"):
    raise newException(IOError, v["error"].str)
  v

proc api*(op: string, fields = newJObject()): JsonNode {.discardable.} =
  check(raw(op, fields))

proc expectError*(op: string, fields = newJObject()) =
  let reply = raw(op, fields)
  doAssert reply.hasKey("error"), op & " unexpectedly succeeded: " & $reply

proc bytes*(data: JsonNode): string =
  if data.kind == JString:
    return data.str
  for b in data: result.add char(b.getInt)

proc encodeSession*(buf: var string, vm: string, guest: JsonNode) =
  buf.encode(message("vsock", %*{"vm": vm, "port": 1025}))
  buf.encode(guest)

proc session*(vm: string, guest: JsonNode): Socket =
  result = connect()
  var buf: string
  buf.encodeSession(vm, guest)
  result.send(buf)

proc exec*(vm, script: string): string {.discardable.} =
  let s = session(vm, %*{"Run":{"args":["sh", "-c", script], "tty":false}})
  defer: s.close()
  while true:
    let v = check(s.receive())
    if v.hasKey("Exit"):
      if v["Exit"] != %0: raise newException(IOError, script & ": " & result)
      return
    result.add bytes(if v.hasKey("Data"): v["Data"] else: v["Error"])

# A session keeps one connection to a VM's supervisor. Replies repeat the ID
# of their command. State events can arrive between them, so set them aside.
type Session* = ref object
  socket*: Socket
  sent: int
  events: seq[JsonNode]
  replies: seq[JsonNode]

proc attach*(vm: string): Session =
  Session(socket: request("attach", %*{"vm": vm}))

proc submit*(s: Session, op: string, fields = newJObject()): int =
  inc s.sent
  let command = %*{"id": s.sent, "op": op}
  for key, value in fields: command[key] = value
  s.socket.send(command)
  s.sent

proc read(s: Session) =
  let frame = s.socket.receive()
  if frame.hasKey("event"): s.events.add frame
  elif frame.hasKey("id"): s.replies.add frame
  else: discard check(frame)

proc event*(s: Session): JsonNode =
  while s.events.len == 0: s.read()
  result = s.events[0]
  s.events.delete(0)

proc reply*(s: Session, id: int): JsonNode =
  while true:
    for i, frame in s.replies:
      if frame["id"] == %id:
        s.replies.delete(i)
        return frame
    s.read()

proc call*(s: Session, op: string, fields = newJObject()): JsonNode {.discardable.} =
  s.reply(s.submit(op, fields)).check()["result"]

proc expectError*(s: Session, op: string, fields = newJObject()) =
  let reply = s.reply(s.submit(op, fields))
  doAssert reply.hasKey("error"), op & " unexpectedly succeeded: " & $reply

# Skip events until the VM is in this state. Return why its guest ended.
proc await*(s: Session, state: string): JsonNode {.discardable.} =
  while true:
    let event = s.event()
    if event["state"] == %state:
      return if event.hasKey("ended"): event["ended"] else: newJNull()

proc close*(s: Session) = s.socket.close()

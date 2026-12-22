## A minimal vhost-user frontend with one receive and one transmit buffer.
import std/[net, posix, strutils]
import support

proc eventfd(init: cuint, flags: cint): cint {.importc, header: "<sys/eventfd.h>".}

proc le(value: int, width = 4): string =
  for i in 0..<width: result.add char((value shr (8*i)) and 255)

proc command(s: Socket, request: int, body = "", fd: cint = -1) =
  let data = le(request) & le(1) & le(body.len) & body
  if fd < 0:
    s.send(data)
    return
  var vector = IOVec(iov_base: data[0].addr, iov_len: data.len.csize_t)
  var control = newString(CMSG_SPACE(sizeof(cint).csize_t).int)
  var msg = Tmsghdr(msg_iov: addr vector, msg_iovlen: 1,
                    msg_control: addr control[0], msg_controllen: control.len.csize_t)
  let header = CMSG_FIRSTHDR(addr msg)
  header.cmsg_level = SOL_SOCKET
  header.cmsg_type = SCM_RIGHTS
  header.cmsg_len = CMSG_LEN(sizeof(cint).csize_t)
  copyMem(CMSG_DATA(header), fd.addr, sizeof(fd))
  doAssert sendmsg(s.getFd, addr msg, 0) == data.len

proc checkVhost*(binary, config, root: string) =
  let path = root / "vhost"
  let child = launch(binary, config, "--vhost-user", path)
  defer: finish(child)
  let conn = newSocket(net.AF_UNIX, net.SOCK_STREAM, net.IPPROTO_IP)
  for attempt in 1..100:
    if access(path.cstring, F_OK) == 0: break
    sleep(10)
  conn.connectUnix(path)
  child.ready()
  conn.command(1)
  let features = conn.recv(20, 2000)
  doAssert features == le(1) & le(5) & le(8) & le(5 shl 30, 8)
  conn.command(2, features[12..^1])

  let memory = open(root / "ram", fmReadWrite)
  defer: memory.close()
  let fd = memory.getFileHandle
  doAssert ftruncate(fd, 65536) == 0
  conn.command(5, le(1) & le(0) & le(0, 8) & le(65536, 8) & le(0, 8) & le(0, 8), fd)
  proc put(offset: int, data: string) =
    doAssert pwrite(fd, data.cstring, data.len, offset) == data.len
  proc get(offset, size: int): string =
    result.setLen(size)
    doAssert pread(fd, result[0].addr, size, offset) == size

  for queue in 0..1:
    let ring = queue * 4096
    let buffer = 32768 + ring
    let tx = queue == 1
    if tx: put(buffer, repeat('\0', 12) & arp)
    put(ring, le(buffer, 8) & le(if tx: 54 else: 1500) & le(if tx: 0 else: 2))
    put(ring + 512, le(0, 2) & le(1, 2) & le(0, 2))
    conn.command(8, le(queue) & le(8))
    conn.command(9, le(queue) & le(0) & le(ring, 8) & le(ring+1024, 8) & le(ring+512, 8) & le(0, 8))
    let kick = eventfd(1, 0)
    doAssert kick >= 0
    conn.command(12, le(queue, 8), kick)
    discard posix.close(kick)
    conn.command(18, le(queue) & le(1))
  for attempt in 1..100:
    if get(1026, 2) == le(1, 2): break
    sleep(10)
  doAssert get(1026, 2) == le(1, 2)
  doAssert get(32768 + 12, 12) == mac & gateway
  conn.close()
  doAssert child.waitForExit(3000) == 0

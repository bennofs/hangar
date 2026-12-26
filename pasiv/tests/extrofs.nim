## # extrofs
##
## extrofs merges a directory of an EROFS filesystem into the root of an ext4
## filesystem. This tutorial runs as root in a disposable VM with a blank
## PMEM device and an empty ext4 image. See `extrofs.sh`.

import std/[algorithm, os, posix, sequtils, sets, strformat, strutils, tables]

# ---------------------------------------------------------------------------
# System calls
# ---------------------------------------------------------------------------

const
  MntDetach = 2
  MS_RDONLY = 1.culong
  MS_REMOUNT = 32.culong
  AtEmptyPath = 0x1000.cint
  ODirectory = 0o200000.cint
  Page = 4096

proc mount(source, target, fs: cstring, flags: culong, data: cstring): cint
  {.importc, header: "<sys/mount.h>".}
proc umount2(target: cstring, flags: cint): cint {.importc, header: "<sys/mount.h>".}
proc ioctl(fd: cint, request: culong): cint {.importc, varargs, header: "<sys/ioctl.h>".}
proc openat(dir: cint, path: cstring, flags: cint): cint {.importc, varargs, header: "<fcntl.h>".}
proc setxattr(path, name: cstring, value: pointer, size: csize_t, flags: cint): cint
  {.importc, header: "<sys/xattr.h>".}
proc getxattr(path, name: cstring, value: pointer, size: csize_t): int
  {.importc, header: "<sys/xattr.h>".}
proc vmsplice(fd: cint, iov: ptr IOVec, count: csize_t, flags: cuint): int
  {.importc, header: "<fcntl.h>".}
proc rename(source, target: cstring): cint {.importc, header: "<stdio.h>".}
proc fstatat(dir: cint, path: cstring, st: var Stat, flags: cint): cint
  {.importc, header: "<sys/stat.h>".}
proc syscall(number: clong): clong {.importc, varargs, header: "<unistd.h>".}
var SYS_getdents64 {.importc, header: "<sys/syscall.h>".}: clong

type
  Reload = object
    fd: int32
    reserved: uint32
    nid: uint64
  Range = object
    start, len: uint64
  InUse = object
    ranges, used: uint64
    count, usedCount: uint32

const
  ReloadIoctl = 0x4010b801.culong
  InUseIoctl = 0xc018b802.culong

proc check(ok: bool, what: string) =
  if not ok: raiseAssert what & ": " & $strerror(errno)

template fails(want: cint, call: untyped) =
  ## The call returns a negative value and sets errno.
  let got = if call < 0: errno else: 0
  doAssert got == want, astToStr(call) & " gave errno " & $got & ", not " & $want

proc openFile(path: string, flags: cint = O_RDONLY): cint =
  result = posix.open(path.cstring, flags or O_CLOEXEC, 0o644)
  check(result >= 0, "open " & path)

proc stat(path: string): Stat = check(lstat(path.cstring, result) == 0, "stat " & path)
proc exists(path: string): bool =
  var st: Stat
  if lstat(path.cstring, st) == 0: return true
  check(errno == ENOENT, "stat " & path)

# ---------------------------------------------------------------------------
# A minimal EROFS writer
# ---------------------------------------------------------------------------
# Each inode starts a new block and its data follows in further blocks. An
# inode number (nid) is the byte offset of the inode divided by 32.

type
  Kind = enum File = 1, Dir = 2, Link = 7
  Node = ref object
    kind: Kind
    data: string
    children: Table[string, Node]
    links: int
    start, size: int  ## bytes on the volume, once written

const
  Volume = "/dev/pmem0"
  VolumeSize = 64 shl 20
  FirstByte = 1 shl 20

var
  writer: cint       ## another machine's view of the volume
  next = FirstByte

proc file(data: string): Node = Node(kind: File, data: data)
proc link(target: string): Node = Node(kind: Link, data: target)
proc dir(children: varargs[(string, Node)]): Node =
  for (_, child) in children: inc child.links
  Node(kind: Dir, children: children.toTable)

proc nid(n: Node): uint64 = uint64(n.start div 32)
proc extent(n: Node): Range = Range(start: n.start.uint64, len: n.size.uint64)

proc put[T](s: var string, at: int, value: T) =
  copyMem(addr s[at], unsafeAddr value, sizeof(T))

proc padded(s: string): string =
  s & repeat('\0', (Page - s.len mod Page) mod Page)

proc dirBlocks(n: Node, parent: uint64): string =
  var entries = @[(".", n.nid, Dir), ("..", parent, Dir)]
  for name, child in n.children: entries.add (name, child.nid, child.kind)
  entries.sort(proc(a, b: auto): int = cmp(a[0], b[0]))
  var first = 0
  while first < entries.len:
    var last = first
    var used = 0
    while last < entries.len and used + 12 + entries[last][0].len <= Page:
      used += 12 + entries[last][0].len
      inc last
    var blk = repeat('\0', Page)
    var name = 12 * (last - first)
    for i, (text, nid, kind) in entries[first ..< last]:
      blk.put(12 * i, nid)
      blk.put(12 * i + 8, name.uint16)
      blk.put(12 * i + 10, kind.uint8)
      blk[name ..< name + text.len] = text
      name += text.len
    result.add blk
    first = last

proc write(n: Node, parent = 0'u64, at = -1) =
  ## Write a tree. Nodes that are on the volume already are shared.
  if n.start != 0: return
  n.start = if at >= 0: at else: next
  if at < 0: next += Page
  for child in n.children.values: child.write(n.nid)
  let data = if n.kind == Dir: n.dirBlocks(parent) else: n.data
  var start = n.start + Page
  if at < 0:
    start = next
    next += data.padded.len
  var inode = repeat('\0', Page)
  let mode = case n.kind
    of File: S_IFREG.int or 0o444
    of Dir: S_IFDIR.int or 0o555
    of Link: S_IFLNK.int or 0o777
  inode.put(0, 1'u16)  # 64-byte inode with contiguous data
  inode.put(4, mode.uint16)
  inode.put(8, data.len.uint64)
  inode.put(16, uint32(start div Page))
  inode.put(32, 1'u64)
  inode.put(44, uint32(if n.kind == Dir: 2 else: max(n.links, 1)))
  n.size = Page
  if n.kind != Dir and data.len > 0 and at < 0:
    doAssert start == n.start + Page
    n.size += data.padded.len
  for (pos, bytes) in {n.start: inode, start: data.padded}:
    check(pwrite(writer, bytes.cstring, bytes.len, (pos - FirstByte).Off) == bytes.len, "write volume")
  check(fsync(writer) == 0, "sync volume")

proc formatVolume() =
  var super = repeat('\0', 2 * Page)
  super.put(1024, 0xe0f5e1e2'u32)
  super[1024 + 12] = 12.char
  super.put(1024 + 16, 1'u64)
  super.put(1024 + 36, uint32(VolumeSize div Page))
  super.put(1024 + 80, 0x84'u32)
  super.put(1024 + 112, uint64(FirstByte div 32))
  let fd = openFile(Volume, O_RDWR)
  check(pwrite(fd, super.cstring, super.len, 0) == super.len, "write superblock")
  check(fsync(fd) == 0, "sync superblock")
  # A partition has a page cache of its own. Writes through it look like
  # those of another machine to the filesystem on the whole device.
  type
    Partition = object
      start, length: int64
      number: cint
      names: array[128, char]
    Arg = object
      op, flags, len: cint
      data: pointer
  var part = Partition(start: FirstByte, length: VolumeSize - FirstByte, number: 1)
  var arg = Arg(op: 1, len: sizeof(part).cint, data: addr part)
  check(ioctl(fd, 0x1269, addr arg) == 0, "add partition")
  discard close(fd)
  for _ in 0 ..< 200:
    if fileExists("/sys/class/block/pmem0p1/dev"): break
    sleep 10
  writer = openFile(Volume & "p1", O_RDWR)

# ---------------------------------------------------------------------------
# Helpers for the examples
# ---------------------------------------------------------------------------

const Root = "/mnt"
var root, erofs: cint

proc mountExt() =
  check(mount("/dev/loop0", Root, "extrofs", 0, nil) == 0, "mount extrofs")
  root = openFile(Root, ODirectory)

proc unmountExt() =
  discard close(root)
  check(umount2(Root, 0) == 0, "unmount extrofs")

proc tryReload(fd: cint, nid: uint64): cint =
  var arg = Reload(fd: fd, nid: nid)
  ioctl(root, ReloadIoctl, addr arg)

proc publish(n: Node) =
  n.write()
  check(tryReload(erofs, n.nid) == 0, "reload")

proc query(ranges: openArray[Range], used: var seq[Range]): cint =
  var arg = InUse(count: ranges.len.uint32, usedCount: used.len.uint32)
  if ranges.len > 0: arg.ranges = cast[uint64](unsafeAddr ranges[0])
  if used.len > 0: arg.used = cast[uint64](addr used[0])
  result = ioctl(root, InUseIoctl, addr arg)
  if result == 0: used.setLen(arg.usedCount)

proc inUse(nodes: varargs[Node]): seq[Range] =
  result.setLen(100)
  let ranges = nodes.mapIt(it.extent).sortedByIt(it.start)
  check(query(ranges, result) == 0, "query extents")

proc waitUnused(nodes: varargs[Node]) =
  ## The last close can finish in the background.
  for _ in 0 ..< 100:
    if inUse(nodes).len == 0: return
    sleep 10
  raiseAssert "still in use: " & $inUse(nodes)

type Entry = object
  name: string
  ino: uint64
  offset: int64
  kind: uint8

proc entries(fd: cint, size = 512): seq[Entry] =
  var buf = newString(size)
  while true:
    let n = syscall(SYS_getdents64, fd, addr buf[0], size)
    check(n >= 0, "getdents")
    if n == 0: return
    var at = 0
    while at < n:
      var e = Entry(name: $cast[cstring](addr buf[at + 19]), kind: buf[at + 18].uint8)
      copyMem(addr e.ino, addr buf[at], 8)
      copyMem(addr e.offset, addr buf[at + 8], 8)
      var len: uint16
      copyMem(addr len, addr buf[at + 16], 2)
      result.add e
      at += len.int

proc names(path: string): seq[string] =
  let fd = openFile(path, ODirectory)
  defer: discard close(fd)
  for e in entries(fd):
    if e.name notin [".", "..", "lost+found"]: result.add e.name
  result.sort()

template section(title: string, body: untyped) =
  block:
    echo "== ", title
    body

proc dropCaches(what: string) = writeFile("/proc/sys/vm/drop_caches", what)

# ---------------------------------------------------------------------------
# Tutorial
# ---------------------------------------------------------------------------

let
  hello = file("hello from erofs")
  tool = dir({"bin": dir({"run": hello}), "current": link("bin/run")})

proc basics() =
  section "Mount an ext4 image":
    # Without an EROFS directory extrofs is just ext4.
    mountExt()
    writeFile(Root / "note", "local")
    doAssert names(Root) == @["note"]
    doAssert readFile(Root / "note") == "local"

  section "Merge an EROFS directory into the root":
    # Open any directory of an EROFS mount and name the directory by nid.
    # The mount doesn't need a mount point.
    formatVolume()
    dir().write(at = FirstByte)
    next += 2 * Page
    check(mkdir("/volume", 0o700) == 0, "mkdir")
    check(mount(Volume, "/volume", "erofs", MS_RDONLY, "dax=always") == 0, "mount volume")
    erofs = openFile("/volume", ODirectory)
    check(umount2("/volume", MntDetach) == 0, "detach volume")

    doAssert not exists(Root / "tool")
    publish dir({"tool": tool, "hello": hello})
    doAssert names(Root) == @["hello", "note", "tool"]
    doAssert readFile(Root / "tool/bin/run") == "hello from erofs"
    doAssert readFile(Root / "tool/current") == "hello from erofs"
    doAssert readFile(Root / "note") == "local"

  section "One filesystem":
    # Both kinds of files share a device number. Inode numbers don't overlap
    # and hardlinks stay visible.
    let local = stat(Root / "note")
    let graft = stat(Root / "tool/bin/run")
    doAssert local.st_dev == graft.st_dev
    doAssert graft.st_ino.uint64 > uint32.high
    doAssert graft.st_nlink == 2
    doAssert graft.st_ino == stat(Root / "hello").st_ino
    doAssert graft.st_size == 16
    let bin = openFile(Root / "tool/bin", ODirectory)
    var st: Stat
    check(fstatat(bin, "../..", st, 0) == 0, "stat parent")
    doAssert st.st_ino == stat(Root).st_ino
    discard close(bin)

  section "Map a file":
    let fd = openFile(Root / "hello")
    let p = mmap(nil, Page, PROT_READ, MAP_SHARED, fd, 0)
    doAssert p != MAP_FAILED and $cast[cstring](p) == "hello from erofs"
    let private = mmap(nil, Page, PROT_READ or PROT_WRITE, MAP_PRIVATE, fd, 0)
    cast[ptr char](private)[] = 'J'
    doAssert $cast[cstring](private) == "Jello from erofs"
    doAssert $cast[cstring](p) == "hello from erofs"
    discard munmap(p, Page)
    discard munmap(private, Page)
    discard close(fd)

  section "Grafts are immutable":
    let f = (Root / "hello").cstring
    fails(EPERM): posix.open(f, O_RDWR)
    fails(EPERM): posix.open(f, O_WRONLY or O_TRUNC)
    fails(EPERM): chmod(f, 0o600)
    fails(EPERM): chown(f, 1, 1)
    fails(EPERM): unlink(f)
    fails(EPERM): rmdir(cstring(Root / "tool"))
    fails(EPERM): mkdir(cstring(Root / "tool/new"), 0o755)
    fails(EPERM): posix.link(f, cstring(Root / "other"))
    fails(EPERM): rename(f, cstring(Root / "other"))
    fails(EPERM): rename(cstring(Root / "note"), f)
    fails(EPERM): rename(cstring(Root / "note"), cstring(Root / "tool/note"))
    fails(EPERM): setxattr(f, "user.a", f, 1, 0)
    fails(EOPNOTSUPP): getxattr(f, "user.a", nil, 0)
    fails(EEXIST): mkdir(f, 0o755)
    doAssert readFile(Root / "hello") == "hello from erofs"

proc precedence() =
  section "ext4 wins":
    # A local name keeps its files when EROFS gains the same name.
    let shared = dir({"where": file("erofs")})
    let hidden = file("private to the volume")
    for name in ["a", "b", "c"]:
      createDir(Root / name)
      writeFile(Root / name / "where", "ext4")
    writeFile(Root / "f", "ext4")
    publish dir({"a": shared, "b": dir({"where": file("erofs")}), "c": dir({"where": file("erofs")}),
                 "f": file("erofs"), ".hidden": hidden})
    for cached in [true, false]:
      if not cached: dropCaches("3")
      for name in ["a", "b", "c"]: doAssert readFile(Root / name / "where") == "ext4"
      doAssert readFile(Root / "f") == "ext4"
      doAssert names(Root) == @["a", "b", "c", "f", "note"]

    # Names with a leading dot never leave the volume.
    doAssert not exists(Root / ".hidden")

  section "Moving or removing a local name reveals EROFS":
    createDir(Root / ".trash")
    moveDir(Root / "a", Root / ".trash/a")
    doAssert readFile(Root / "a/where") == "erofs"
    doAssert readFile(Root / ".trash/a/where") == "ext4"
    removeDir(Root / "b")
    doAssert readFile(Root / "b/where") == "erofs"
    check(unlink(cstring(Root / "f")) == 0, "unlink")
    doAssert readFile(Root / "f") == "erofs"
    removeDir(Root / ".trash")
    removeDir(Root / "c")
    doAssert names(Root) == @["a", "b", "c", "f", "note"]

proc updates() =
  let keep = dir({"file": file("kept")})
  let gone = dir({"file": file("gone"), "sub": dir({"deep": file("deep")}), "unread": file("unread")})
  let lone = file("lone")

  section "Reload the root":
    publish dir({"keep": keep, "gone": gone, "lone": lone, "swap": file("old")})
    let inode = stat(Root / "keep/file").st_ino
    let kept = openFile(Root / "keep", ODirectory)
    doAssert readFile(Root / "swap") == "old"
    doAssert not exists(Root / "added")

    let dirfd = openFile(Root / "gone", ODirectory)
    let sub = openFile(Root / "gone/sub", ODirectory)
    let fd = openFile(Root / "gone/file")
    let mapped = openFile(Root / "lone")
    let p = mmap(nil, Page, PROT_READ, MAP_SHARED, mapped, 0)
    discard close(mapped)
    publish dir({"keep": keep, "added": file("added"), "swap": file("new")})

    # Removed names are gone at once, and new ones show up even if somebody
    # looked for them before.
    doAssert not exists(Root / "gone") and not exists(Root / "gone/sub/deep")
    doAssert names(Root) == @["added", "keep", "note", "swap"]
    doAssert readFile(Root / "added") == "added"
    doAssert readFile(Root / "swap") == "new"

    # Entries with an unchanged nid don't notice.
    doAssert stat(Root / "keep/file").st_ino == inode
    let again = openat(kept, "file", O_RDONLY)
    check(again >= 0, "open below a kept directory")
    discard close(again)
    discard close(kept)

    # Open files and mappings survive. Directories act as after rmdir.
    var buf: array[4, char]
    doAssert read(fd, addr buf[0], 4) == 4 and buf == ['g', 'o', 'n', 'e']
    doAssert $cast[cstring](p) == "lone"
    for d in [dirfd, sub]:
      fails(ENOENT): openat(d, "unread", O_RDONLY)
      fails(ENOENT): openat(d, "deep", O_RDONLY)
      var page: array[Page, char]
      fails(ENOENT): syscall(SYS_getdents64, d, addr page[0], Page)

    # Find out which blocks of the removed objects must stay untouched.
    let nodes = @[gone, gone.children["file"], gone.children["unread"],
                  gone.children["sub"], gone.children["sub"].children["deep"], lone]
    let held = inUse(nodes)
    proc covered(n: Node): bool =
      held.anyIt(it.start <= n.extent.start and n.extent.start + n.extent.len <= it.start + it.len)
    doAssert covered(gone) and covered(gone.children["sub"])
    doAssert covered(gone.children["file"]) and covered(lone)
    doAssert not covered(gone.children["unread"])
    doAssert not covered(gone.children["sub"].children["deep"])

    discard close(fd)
    waitUnused gone.children["file"]
    for d in [dirfd, sub]: discard close(d)
    waitUnused gone, gone.children["sub"]
    doAssert inUse(lone) == @[lone.extent]

    # A pipe can hold a page after the last mapping is gone.
    var ends: array[2, cint]
    check(pipe(ends) == 0, "pipe")
    var iov = IOVec(iov_base: p, iov_len: 4)
    check(vmsplice(ends[1], addr iov, 1, 0) == 4, "vmsplice")
    discard munmap(p, Page)
    sleep 100
    doAssert inUse(lone) == @[Range(start: lone.extent.start + Page, len: Page)]
    doAssert read(ends[0], addr buf[0], 4) == 4 and buf == ['l', 'o', 'n', 'e']
    waitUnused lone
    for fd in ends: discard close(fd)

  section "Move a directory to another name":
    # Users of the old name lose it, even though the blocks are the same.
    let moved = dir({"sub": dir({"file": file("moved")})})
    publish dir({"before": moved})
    let old = openFile(Root / "before/sub", ODirectory)
    publish dir({"after": moved})
    doAssert not exists(Root / "before")
    fails(ENOENT): openat(old, "file", O_RDONLY)
    doAssert readFile(Root / "after/sub/file") == "moved"
    discard close(old)
    doAssert readFile(Root / "after/sub/file") == "moved"

  section "Reuse blocks":
    # Once unused, another machine can put something else in their place.
    let old = file("first")
    publish dir({"reused": old})
    doAssert readFile(Root / "reused") == "first"
    let fresh = dir({"inside": file("second")})
    publish dir({"other": keep})
    waitUnused old
    fresh.write(at = old.start)
    doAssert fresh.nid == old.nid
    publish dir({"reused": fresh})
    doAssert readFile(Root / "reused/inside") == "second"

  section "Failed calls change nothing":
    let target = dir({"file": file("x")})
    target.write()
    fails(EBADF): tryReload(-1, target.nid)
    fails(EINVAL): tryReload(root, target.nid)
    fails(ENOTDIR): tryReload(erofs, target.children["file"].nid)
    doAssert tryReload(erofs, uint64(VolumeSize div 32 - 1)) < 0
    doAssert readFile(Root / "reused/inside") == "second"
    var used = newSeq[Range](1)
    fails(EINVAL): query([Range(start: 1, len: Page)], used)
    fails(EINVAL): query([Range(start: Page, len: 0)], used)
    fails(EINVAL): query([Range(start: 2 * Page, len: Page), Range(start: Page, len: Page)], used)
    fails(EINVAL): query([Range(start: 0, len: VolumeSize + Page)], used)
    used.setLen(0)
    let everything = Range(start: 0, len: VolumeSize)
    fails(ENOSPC): query([everything], used)
    # Only root can use the ioctls.
    let child = fork()
    if child == 0:
      if setuid(1000) != 0: exitnow(1)
      if tryReload(erofs, target.nid) == 0 or errno != EPERM: exitnow(2)
      exitnow(0)
    var status: cint
    check(waitpid(child, status, 0) == child, "wait")
    doAssert status == 0

proc listing() =
  section "List a large root":
    # Every entry has the inode number that stat reports, and its offset
    # resumes the listing right after it.
    var children: seq[(string, Node)]
    for i in 0 ..< 600: children.add (&"shared-{i:04}", hello)
    children.add ("sub", dir({"one": hello, "two": link("one")}))
    for i in 0 ..< 300: writeFile(Root / &"local-{i:04}", "")
    for i in 0 ..< 5: writeFile(Root / &"shared-{i * 100:04}", "ext4")
    publish dir(children)
    for path in [Root, Root / "sub"]:
      let fd = openFile(path, ODirectory)
      let all = entries(fd)
      doAssert all.mapIt(it.name).toHashSet.len == all.len, "duplicate names"
      if path == Root: doAssert all.len == 2 + 1 + 1 + 600 + 1 + 300  # dots, lost+found, note
      for i, e in all:
        if e.name == "..": continue
        let st = stat(path / e.name)
        doAssert st.st_ino.uint64 == e.ino, e.name
        doAssert (st.st_mode.int shr 12) == e.kind.int
        if i mod 37 == 0 or i > all.len - 3:
          check(lseek(fd, e.offset.Off, SEEK_SET) >= 0, "seek")
          doAssert entries(fd, 4096) == all[i + 1 .. ^1], "resume after " & e.name
      # Offsets that no listing returned are harmless.
      for offset in [1, 7, 12345, 1 shl 31, (1 shl 31) + 13, 1 shl 40, int.high - 1, int.high]:
        if lseek(fd, offset.Off, SEEK_SET) >= 0: discard entries(fd)
      discard close(fd)
    for kind, path in walkDir(Root):
      if "local-" in path or "shared-" in path and readFile(path) == "ext4": removeFile(path)
    doAssert readFile(Root / "shared-0100") == "hello from erofs"

proc remounts() =
  section "Remount":
    # Grafts exist in memory only.
    check(mount("none", Root, nil, MS_REMOUNT or MS_RDONLY, nil) == 0, "remount read-only")
    fails(EROFS): mkdir(cstring(Root / "no"), 0o755)
    doAssert readFile(Root / "sub/one") == "hello from erofs"
    check(mount("none", Root, nil, MS_REMOUNT, nil) == 0, "remount writable")
    let fd = openFile(Root / "sub/one")
    fails(EBUSY): umount2(Root, 0)
    discard close(fd)
    unmountExt()
    mountExt()
    doAssert names(Root) == @["note"]
    let used = newSeq[Range](1)
    var none = used
    fails(ENODEV): query([], none)
    publish dir({"hello": hello})
    doAssert names(Root) == @["hello", "note"]

proc races() =
  section "Concurrent lookups never miss a name":
    # While local names disappear one by one, each lookup finds either the
    # local file or the EROFS object below it. At the same time the root
    # switches between two trees while others walk into them. The blocks in
    # use of a removed tree can only become fewer. A third tree moves between
    # the names "a" and "b".
    const Names = 40
    var children: seq[(string, Node)]
    for i in 0 ..< Names: children.add (&"both-{i:02}", dir({"where": file("erofs")}))
    proc walked(nodes: var seq[Node]): Node =
      var tops: seq[(string, Node)]
      for i in 0 ..< 8:
        let leaf = file("leaf")
        let sub = dir({"leaf": leaf})
        let top = dir({"sub": sub})
        nodes.add [leaf, sub, top]
        tops.add (&"{i}", top)
      result = dir(tops)
      nodes.add result
    var oddNodes, evenNodes, movedNodes: seq[Node]
    let moved = walked(movedNodes)
    let one = dir(children & @[("odd", walked(oddNodes)), ("a", moved)])
    let two = dir(children & @[("even", walked(evenNodes)), ("b", moved)])
    proc pages(nodes: seq[Node]): HashSet[uint64] =
      for r in inUse(nodes):
        for page in countup(r.start, r.start + r.len - 1, Page.uint64): result.incl page
    publish one
    two.write()
    let without = dir()
    var kids: seq[Pid]
    proc spawn(body: proc()) =
      let pid = fork()
      if pid == 0:
        try: body()
        except CatchableError, Defect:
          echo getCurrentExceptionMsg()
          exitnow(1)
        exitnow(0)
      kids.add pid
    proc running(): bool = not fileExists("/tmp/stop")
    for round in 0 ..< (if existsEnv("EXTROFS_ROUNDS"): getEnv("EXTROFS_ROUNDS").parseInt else: 20):
      publish without
      for i in 0 ..< Names:
        createDir(Root / &"both-{i:02}")
        writeFile(Root / &"both-{i:02}" / "where", "ext4")
      publish one
      kids.setLen(0)
      removeFile("/tmp/stop")
      for _ in 0 ..< 3:
        spawn proc() =
          while running():
            for i in 0 ..< Names:
              let d = openFile(Root / &"both-{i:02}", ODirectory)
              var st: Stat
              check(fstatat(d, "", st, AtEmptyPath) == 0, "stat")
              discard close(d)
      spawn proc() =
        while running():
          let seen = names(Root).filterIt(it.startsWith("both-"))
          doAssert seen.len == seen.toHashSet.len, "duplicate name"
      spawn proc() =
        while running():
          dropCaches("2")
          sleep 1
      spawn proc() =
        while running():
          for (tree, has, lacks, at, removed) in [(two, "even", "odd", "b", oddNodes),
                                                  (one, "odd", "even", "a", evenNodes)]:
            check(tryReload(erofs, tree.nid) == 0, "reload")
            doAssert exists(Root / has) and not exists(Root / lacks)
            for i in 0 ..< 8: doAssert readFile(Root / at / $i / "sub/leaf") == "leaf"
            let before = pages(removed)
            sleep 1
            doAssert pages(removed) <= before, "blocks came back into use"
      for _ in 0 ..< 2:
        spawn proc() =
          while running():
            for tree in ["odd", "even", "a", "b"]:
              for i in 0 ..< 8:
                let d = posix.open(cstring(Root / tree / $i), O_RDONLY)
                if d < 0:
                  check(errno == ENOENT, "open tree")
                  continue
                let f = openat(d, "sub/leaf", O_RDONLY)
                if f < 0: check(errno == ENOENT, "open leaf")
                else:
                  var buf: array[4, char]
                  doAssert read(f, addr buf[0], 4) == 4 and buf == ['l', 'e', 'a', 'f']
                  discard close(f)
                discard close(d)
      createDir(Root / ".trash")
      for i in 0 ..< Names:
        let name = &"both-{i:02}"
        if i mod 2 == 0:
          moveDir(Root / name, Root / ".trash" / name)
        else:
          check(unlink(cstring(Root / name / "where")) == 0, "unlink")
          check(rmdir(cstring(Root / name)) == 0, "rmdir")
        doAssert readFile(Root / name / "where") == "erofs"
      sleep 20
      writeFile("/tmp/stop", "")
      for pid in kids:
        var status: cint
        check(waitpid(pid, status, 0) == pid, "wait")
        doAssert status == 0, "racing process failed"
      removeDir(Root / ".trash")
    publish without
    waitUnused oddNodes
    waitUnused evenNodes
    waitUnused movedNodes
    unmountExt()

basics()
precedence()
updates()
listing()
remounts()
races()
echo "extrofs tests passed"

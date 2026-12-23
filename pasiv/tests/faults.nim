import std/[os, osproc, sets, strutils]
from std/posix import nil
from std/nativesockets import selectRead, SocketHandle
import support

# Keep inventory independent of the scenarios. A new hook outside all
# exercised paths must fail coverage rather than silently disappear.
proc inventory(project, hook: string): seq[string] {.compileTime.} =
  for path in walkDirRec(currentSourcePath.parentDir.parentDir / project / "src"):
    if not path.endsWith(".rs"): continue
    let code = readFile(path)
    for call in code.split(hook & "!(")[1 .. ^1]:
      let name = call.split('"', 2)[1]
      if name notin result: result.add name
  doAssert result.len > 0

const serverPoints = inventory("server", "fault_point")
const guestPoints = inventory("guest", "guest_lock")
var covered: array[bool, HashSet[string]]

template inject(point: string, body: untyped) =
  block:
    let fault = store / "fault"
    echo point
    writeFile(fault, point)
    try:
      body
      doAssert not fileExists(fault), "checkpoint not reached: " & point
      if not (point).startsWith("cold:"):
        covered[(point).startsWith("crash:")].incl (point).replace("crash:", "")
    finally:
      if fileExists(fault): removeFile(fault)

proc listening(path: string): bool =
  let s = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_IP)
  defer: s.close()
  try:
    s.connectUnix(path)
    return true
  except OSError: discard

proc restarts(unit: string): int =
  let (count, code) = execCmdEx("systemctl show -p NRestarts --value " & quoteShell(unit))
  doAssert code == 0, count
  parseInt(count.strip())

proc lockTests() =
  inject "lock.catalog.stage":
    expectError("create", %*{"kind": "vm", "spec": {}})
  let target = createVm()
  let source = createVm()
  let baseline = api("hash", %*{"vm": target})
  inject "lock.vm.command":
    expectError("hash", %*{"vm": target})
  doAssert api("hash", %*{"vm": target}) == baseline
  inject "lock.serial.read":
    expectError("serial", %*{"vm": target})
  discard api("serial", %*{"vm": target})
  for point in ["lock.replace.source", "lock.catalog.replace"]:
    inject point:
      expectError("replace", %*{"vm": target, "from": source, "if_hash": baseline["hash"]})
    doAssert api("hash", %*{"vm": target}) == baseline
  deleteVm(source)
  inject "lock.catalog.delete":
    expectError("delete", %*{"kind": "vm", "id": target})
  deleteVm(target)

proc shrinkRequest(id: string): JsonNode =
  let current = vm(id)
  let spec = current["spec"].copy()
  spec["memory_mib"] = %512
  %*{"kind": "vm", "id": id, "generation": current["generation"], "spec": spec}

let brokerUnit = getEnv("PASIV_TEST_UNIT", "pasiv.service")

proc invariants(): JsonNode {.discardable.} =
  let (output, code) = execCmdEx(quoteShell(getEnv("PASIV_TEST_BIN")) & " check-invariants")
  doAssert code == 0, output
  result = parseJson(output)
  for resource in result:
    let live = vm(resource["vm"].str)
    doAssert live == resource

proc exerciseRecovered(resources: JsonNode) =
  for resource in resources:
    let id = resource["vm"].str
    if resource["status"]["state"].str == "stopped":
      api("start", %*{"vm": id, "initrd": true})
    doAssert state(id) == "running"
    exec(id, "true")
    killAndWait(id)
    doAssert state(id) == "stopped"
    doAssert status(id)["running"] == %false
  invariants()

proc independentCrash() =
  let a = createVm()
  let b = createVm()
  for id in [a,b]:
    api("start", %*{"vm":id,"initrd":true})
  let boot = exec(a,"cat /proc/sys/kernel/random/boot_id")
  doAssert execCmd("systemctl kill -s KILL pasiv-" & runtimeId(b) & ".service") == 0
  eventually state(b) == "stopped"
  doAssert exec(a,"cat /proc/sys/kernel/random/boot_id") == boot
  exerciseRecovered(invariants())
  deleteVm(a)
  deleteVm(b)

proc clearFixtures() =
  for p in api("get", %*{"kind": "namespace", "id": ""})["vms"]:
    let id = p["vm"].str
    if state(id) == "running": destroy(id)
    else: deleteVm(id)

proc restartBroker() =
  doAssert execCmd("systemctl restart " & quoteShell(brokerUnit)) == 0
  eventually listening(brokerSocket)

proc inactive(unit: string): bool =
  let (state, code) = execCmdEx("systemctl show -p ActiveState --value " & quoteShell(unit))
  doAssert code == 0, state
  state.strip() == "inactive"

proc vmHash(id: string): JsonNode =
  api("hash", %*{"vm": id})["hash"]

proc setVm(id: string, frozen: bool, links = newJObject()) =
  let current = vm(id)
  let spec = current["spec"]
  spec["frozen"] = %frozen
  spec["links"] = links
  updateVm(id, current["generation"].getInt, spec)

proc checkIndependent(path, source, target: string, expected: JsonNode) =
  # Change one byte without materializing a sparse disk or touching shared RAM.
  let f = open(path, fmReadWriteExisting)
  defer: f.close()
  let original = f.readChar()
  proc put(value: char) =
    f.setFilePos(0)
    f.write(value)
    f.flushFile()
  defer: put(original)
  put(char(ord(original) xor 1))
  doAssert vmHash(source) != expected, path
  doAssert vmHash(target) == expected, path

proc flock(fd, operation: cint): cint {.importc, header: "<sys/file.h>".}
var exclusive {.importc: "LOCK_EX", header: "<sys/file.h>".}: cint

proc storageAdmission() =
  # Hold the only worker after materializing a resize. The fifth waiting
  # request must fail before reserving an ID or publishing any catalog state.
  let id = createVm(%*{"volumes":{"root":{"size_bytes":4096}}})
  let dir = storage / runtimeId(id)
  let gate = open(dir / "hold-edit", fmWrite)
  doAssert flock(gate.getFileHandle(), exclusive) == 0
  let resize = request("update", %*{"kind":"vm","id":id,"generation":1,
    "spec":{"volumes":{"root":{"size_bytes":8192}}}})
  defer: resize.close()
  var requests: seq[Socket]
  var ready: seq[SocketHandle]
  try:
    eventually getFileSize(dir / "disk") == 8192
    for i in 0..4:
      let s = request("create", %*{"kind":"vm","spec":{}})
      requests.add s
      ready.add s.getFd()
    doAssert selectRead(ready, 5000) == 1
    for s in requests:
      if s.getFd() == ready[0]:
        doAssert s.receive()["error"] == %"storage busy"
    doAssert api("get", %*{"kind":"namespace","id":""})["vms"].len == 1
    doAssert raw("copy", %*{"vm":id})["error"] == %"storage busy"
    doAssert raw("metrics")["error"] == %"storage busy"
    doAssert raw("delete", %*{"kind":"vm","id":id})["error"] == %"storage busy"
    # A non-storage update can publish while the edit waits. Its generation
    # wins, so the resize must roll back before releasing its permit.
    let spec = vm(id)["spec"]
    spec["cpu_weight"] = %250
    updateVm(id, 1, spec)
  finally:
    gate.close()
    removeFile(dir / "hold-edit")
  doAssert "expected generation" in resize.receive()["error"].str
  for s in requests:
    if s.getFd() != ready[0]:
      deleteVm(s.receive().check()["vm"].str)
    s.close()
  doAssert vm(id)["spec"]["cpu_weight"] == %250
  doAssert getFileSize(dir / "disk") == 4096
  deleteVm(id)

proc storageConcurrency(point = "") =
  # Competing intent can commit while a file edit is staged. A stale
  # publisher must restore the tail without overwriting the newer spec.
  let id = createVm(%*{"volumes":{"root":{"size_bytes":8192}}})
  let dir = storage / runtimeId(id)
  let data = repeat('a', 4096) & repeat('b', 4096)
  writeFile(dir / "disk", data)
  let current = vm(id)
  let smaller = current["spec"].copy()
  smaller["volumes"]["root"]["size_bytes"] = %4096
  let gate = open(dir / "hold-edit", fmWrite)
  doAssert flock(gate.getFileHandle(), exclusive) == 0
  let stream = request("update", %*{"kind":"vm","id":id,
    "generation":current["generation"],"spec":smaller})
  defer: stream.close()
  template stageConflict() =
    try:
      eventually getFileSize(dir / "disk") == 4096
      let changed = current["spec"].copy()
      changed["guest_checkpoint"] = %true
      updateVm(id, current["generation"].getInt, changed)
    finally:
      gate.close()
      removeFile(dir / "hold-edit")
  if point == "":
    stageConflict()
    doAssert "expected generation" in stream.receive()["error"].str
  else:
    # Interrupt rollback after re-extending the disk, before copying the tail.
    let previous = restarts(brokerUnit)
    inject point:
      stageConflict()
      eventually not fileExists(store / "fault")
    if point.startsWith("crash:"):
      eventually restarts(brokerUnit) > previous and listening(brokerSocket)
    else:
      doAssert "rollback.extended" in stream.receive()["error"].str
      restartBroker()
  let after = vm(id)
  doAssert after["generation"].getInt == current["generation"].getInt + 1
  doAssert after["spec"]["guest_checkpoint"].bval
  doAssert after["spec"]["volumes"] == current["spec"]["volumes"]
  doAssert readFile(dir / "disk") == data
  doAssert not dirExists(dir / "changes")
  deleteVm(id)

proc checkpointConcurrency() =
  # Hold the worker at sparse file processing to test the command loop
  # without relying on the relative speed of the client and host storage.
  let id = createVm(%*{"memory_mib":512})
  defer: clearFixtures()
  api("start", %*{"vm":id,"initrd":true})
  api("checkpoint", %*{"vm":id})
  let slot = status(id)["checkpoints"].elems[^1]["id"]
  api("pause", %*{"vm":id})
  let path = storage / runtimeId(id) / "hold-sparse"
  let gate = open(path, fmWrite)
  var locked = true
  defer:
    if locked: gate.close()
    removeFile(path)
  doAssert flock(gate.getFileHandle(), exclusive) == 0
  let stream = request("checkpoint", %*{"vm":id})
  defer: stream.close()
  doAssert stream.receive().check() == %*{"type":"captured"}
  doAssert state(id) == "paused"
  for op in ["checkpoint","discard","restart","stop"]:
    expectError(op, %*{"vm":id})
  # An in-progress capture is invisible to a concurrent broker copy.
  let clone = api("copy", %*{"vm":id})
  doAssert clone["status"]["checkpoints"].len == 1
  doAssert clone["status"]["checkpoints"].elems[^1]["id"] == slot
  deleteVm(clone["vm"].str)
  expectError("update", %*{"kind":"vm","id":id,"generation":1,"spec":{"checkpoint":"none"}})
  api("resume", %*{"vm":id})
  updateVm(id, 1, %*{"memory_mib":0})
  doAssert status(id)["checkpoints"].elems[^1]["id"] == slot
  exec(id, "true")
  gate.close()
  locked = false
  let done = stream.receive().check()
  doAssert done["type"] == %"done"
  doAssert done["vm"]["status"]["checkpoints"].elems[^1]["id"] != slot
  doAssert done["vm"]["generation"] == %2
  doAssert done["vm"]["spec"]["memory_mib"] == %0
  doAssert done["vm"]["status"]["state"] == %"running"

proc atomicReplace() =
  defer: clearFixtures()
  let target = createVm(%*{"uplink": "shared", "interfaces": 2})
  let network = status(target)["network"]
  setVm(target, true)
  let before = vmHash(target)
  let source = api("copy", %*{"vm": target})["vm"].str
  doAssert vmHash(source) == before
  let links = %*{"1":{"vm":"unmatched","interface":1}}
  setVm(source, false, links)
  api("start", %*{"vm": source, "initrd": true})
  # Replacement preserves the complete set of committed checkpoint IDs.
  for i in 1..2: api("checkpoint", %*{"vm": source})
  killAndWait(source)
  let saved = status(source)["checkpoints"]
  doAssert saved.len == 2
  let checkpoint = "checkpoint-" & saved[1]["id"].str
  writeFile(storage / runtimeId(source) / "tpm-state", "tpm")
  let after = vmHash(source)
  doAssert before != after
  let replace = %*{"vm": target, "from": source, "if_hash": before}
  let initial = invariants()
  inject "cold:replace.staged":
    try:
      expectError("replace", replace)
    except IOError, OSError: discard
  eventually inactive(brokerUnit)
  restartBroker()
  doAssert invariants() == initial
  doAssert vmHash(target) == before and vmHash(source) == after
  expectError("replace", %*{"vm": target, "from": source, "if_hash": after})
  block:
    let fd = posix.open((storage / runtimeId(source)).cstring, posix.O_RDONLY)
    doAssert fd >= 0
    defer: discard posix.close(fd)
    doAssert flock(fd, exclusive) == 0
    doAssert "source VM busy" in raw("replace", replace)["error"].str

  let replaced = api("replace", replace)
  doAssert replaced == vm(target) and replaced["spec"]["frozen"].bval
  doAssert replaced["vm"] == %target and status(target)["network"] == network
  doAssert not dirExists(storage / runtimeId(target))
  doAssert replaced["status"]["checkpoints"] == saved
  doAssert vmHash(target) == after and vmHash(source) == after
  expectError("replace", replace)
  for name in ["disk", "tpm-state", checkpoint / "disk", checkpoint / "state/pmem"]:
    checkIndependent(storage / runtimeId(source) / name, source, target, after)
  setVm(source, false)
  doAssert vmHash(source) != after
  setVm(source, false, links)
  doAssert vmHash(source) == after
  let machine = vm(source)
  let spec = machine["spec"].copy()
  spec["guest_checkpoint"] = %true
  updateVm(source, machine["generation"].getInt(), spec)
  doAssert vmHash(source) != after and vmHash(target) == after

  let smaller = createVm()
  let shrink = %*{"vm": target, "from": smaller, "if_hash": after}
  let owner = replaced["vm"]
  let owned = api("create", %*{"kind": "metadata", "allowed_extensions": ["fault"], "spec": {
    "owner": {"vm": owner}, "extension": "fault", "data": 0}})
  api("replace", shrink)
  doAssert api("get", %*{"kind":"metadata","id":owned["metadata"]}) == owned
  doAssert status(target)["network"].kind == JNull
  doAssert vmHash(target) == vmHash(smaller)
  invariants()
  setVm(target, false)
  exerciseRecovered(invariants())

type FaultMode = enum discover, error, crash, cold

proc scenario(op: string, point = "", mode = discover): seq[string] =
  let config = %*{"uplink": "shared"}
  var action = op
  var fields = %*{"kind": "vm", "spec": config}
  var source, incoming: string
  var unit = brokerUnit
  var socket = brokerSocket
  defer: clearFixtures()
  if op == "metadata":
    action = "create"
    fields = %*{"kind": "metadata", "allowed_extensions": ["fault"], "spec": {"extension": "fault", "owner": "global", "data": 0}}
  elif op == "get":
    fields = %*{"kind": "namespace", "id": ""}
  elif op != "create":
    source = createVm(config)
    unit = "pasiv-supervisor-" & runtimeId(source) & ".service"
    socket = store / "run" / (runtimeId(source) & ".sock")
    fields = %*{"vm": source}
    if op == "resize":
      prepare(source)
      api("start", %*{"vm": source})
    elif op in ["kill", "checkpoint", "restore"]:
      api("start", %*{"vm": source, "initrd": true})
    else:
      # Warm the supervisor so discovery and replay both begin at the command.
      discard api("hash", fields)
    case op
    of "resize":
      awaitOnline(source)
      action = "update"
      fields = shrinkRequest(source)
    of "restore":
      api("checkpoint", %*{"vm": source})
      killAndWait(source)
    of "start": fields["initrd"] = %true
    of "replace":
      incoming = createVm()
      fields["from"] = %incoming
      fields["if_hash"] = api("hash", %*{"vm": source})["hash"]
    of "delete": fields = %*{"kind": "vm", "id": source}
    of "serial": fields = %*{"vm": source}
    else: discard

  if mode == discover:
    let trace = store / "trace"
    writeFile(trace, "")
    defer: removeFile(trace)
    let reply = api(action, fields)
    if op == "kill": eventually state(source) == "stopped"
    if op == "resize": eventually status(source)["applied_generation"] == reply["generation"]
    for name in lines(trace):
      # The GETs waiting for asynchronous cleanup belong to the test.
      if op in ["kill","resize"] and name == "lock.catalog.observe": continue
      if name notin result: result.add name
    doAssert result.len > 0, "empty trace for " & op
    echo "discovered ", op, " ", result
    if op == "metadata":
      api("delete", %*{"kind": "metadata", "allowed_extensions": ["fault"], "id": reply["metadata"]})
    return

  let brokerFault = op in ["copy","replace","delete"] or point.startsWith("lock.catalog.") or point in ["delete.committed", "replace.staged", "lock.replace.source", "storage.ready"]
  if brokerFault:
    unit = brokerUnit
    socket = brokerSocket
  let before = invariants()
  let previous = restarts(unit)
  let crashed = mode in {crash, cold}
  let deleted = op == "delete" and point in ["delete.committed", "lock.catalog.rollback"]
  let committed = deleted or point == "lock.catalog.rollback"
  let prefix = if crashed: $mode & ":" else: ""
  echo "checking ", op, "/", point, " ", mode
  inject prefix & point:
    try:
      let reply = raw(action, fields)
      # Deletion propagates cleanup errors. Replacements
      # acknowledge the commit and defer failed cleanup to startup.
      if op == "kill" or (op == "resize" and point != "lock.catalog.publish"):
        discard check(reply)
        eventually not fileExists(store / "fault")
      else:
        doAssert reply.hasKey("error") == (crashed or deleted or not committed), $reply
    except IOError, OSError:
      if not crashed: raise
  if (deleted and not crashed) or mode == cold:
    # A deleted VM has no supervisor to reconnect to. Its retired disks
    # belong to the broker. For cold faults the supervisor stayed down.
    if mode == cold: eventually inactive(unit)
    restartBroker()
  elif mode == crash:
    eventually restarts(unit) > previous and listening(socket)
  elif committed:
    doAssert execCmd("systemctl restart " & quoteShell(unit)) == 0
    eventually listening(socket)
  if op == "kill": eventually state(source) == "stopped"
  let appliedResize = op == "resize" and point != "lock.catalog.publish"
  if appliedResize:
    eventually status(source)["applied_generation"] == vm(source)["generation"]
    doAssert vm(source)["spec"]["memory_mib"] == %512
  if op in ["start","restore"]: eventually state(source) == "stopped"
  let after = invariants()
  if op == "metadata":
    doAssert api("get", %*{"kind": "namespace", "id": ""})["metadata"].len == 0
  if appliedResize: discard
  elif not committed:
    doAssert after.len == before.len
    for i in 0 ..< before.len:
      let p = before[i]
      let q = after[i]
      for key in ["vm", "generation", "spec"]:
        doAssert p[key] == q[key], key
      if op == "kill":
        doAssert state(source) == "stopped"
      else:
        doAssert p["status"] == q["status"], $q
  elif deleted:
    doAssert after.len == 0
    expectError("get", %*{"kind": "vm", "id": source})
  else:
    doAssert after.len == 2 and vm(source)["generation"] == %2
  if op == "restore":
    doAssert not fileExists(storage / runtimeId(source) / "disk.before")
  if op == "resize" and not appliedResize:
    awaitOnline(source)
  if op == "checkpoint":
    doAssert status(source)["checkpoints"].len == 0
    for path in walkPattern(storage / runtimeId(source) / "checkpoint-*"):
      doAssert false, "orphaned checkpoint: " & path
    for path in walkPattern(storage / runtimeId(source) / "jail/save/*"):
      doAssert false, "orphaned snapshot file: " & path
  if crashed:
    exerciseRecovered(after)
    if op == "restore":
      # An ordinary start must also leave the saved checkpoint usable.
      api("restore", %*{"vm": source})
      exec(source, "true")
      killAndWait(source)
      invariants()
  else:
    for resource in after:
      if resource["status"]["state"].str == "running":
        exec(resource["vm"].str,"true")

proc background(point: string, crash: bool) =
  let id = createVm()
  let unit = "pasiv-supervisor-" & runtimeId(id) & ".service"
  defer: clearFixtures()
  if point != "lock.vm.startup":
    api("start", %*{"vm": id, "initrd": true})
  let previous = if point == "lock.vm.startup": 0 else: restarts(unit)
  inject (if crash: "crash:" else: "") & point:
    case point
    of "lock.vm.startup":
      # Follow systemd through a failed startup.
      discard api("hash", %*{"vm": id})
    of "lock.serial.write":
      try: exec(id, "echo test >/dev/ttyS0")
      except IOError, OSError:
        if not crash: raise
    of "exit.received":
      # Lose the first report before commit. The guest must reconnect even
      # when the supervisor itself restarts and rebinds the listener.
      let job = session(id, %*{"Main":{"tty":false,"args":["sh","-c","exit 23"]}})
      defer: job.close()
      doAssert job.receive().hasKey("Attached")
      doAssert job.receive()["Exit"] == %23
    else: raiseAssert "unexpected background fault"
    eventually not fileExists(store / "fault")
  if crash or point == "lock.vm.startup":
    eventually restarts(unit) > previous and listening(store / "run" / (runtimeId(id) & ".sock"))
  if point == "exit.received":
    eventually state(id) == "stopped"
    doAssert status(id)["exit"][0] == %23
  let recovered = invariants()
  if crash: exerciseRecovered(recovered)

proc guestLock(point: string, crash: bool) =
  let id = createVm()
  defer: clearFixtures()
  api("start", %*{"vm": id, "initrd": true})
  let marker = (if crash: "crash:" else: "") & point
  echo "guest ", marker
  let boot = exec(id, "cat /proc/sys/kernel/random/boot_id")
  try:
    exec(id, "echo " & quoteShell(marker) & " >/run/pasiv-fault")
    if point == "lock.main.attach":
      let s = session(id, %"Attach")
      s.close()
    elif point == "lock.exec.output":
      exec(id, "echo output")
    else:
      # Send all frames together. Even a dropped EOF must not strand the
      # test waiting for a response on the affected connection.
      let s = connect()
      defer: s.close()
      let interactive = point.startsWith("lock.input.") or point == "lock.console.disconnect"
      let script = if interactive: "echo ready; sleep 60" else: "echo ready"
      var buf: string
      buf.encodeSession(id, %*{"Main":{"tty":interactive,"args":["sh", "-c", script]}})
      if interactive:
        buf.encode(%*{"Size": [24, 80]})
        buf.encodeDataFrame("input\n")
        buf.encode(%"Eof")
        buf.encode(%"Detach")
      s.send(buf)
      discard s.receive()
      if point == "lock.exit.delivered":
        while not s.receive().hasKey("Exit"): discard
  except IOError, OSError:
    if not crash: raise
  proc receipt(): bool =
    try:
      let log = bytes(api("serial", %*{"vm": id})["data"])
      # The panic can interleave with the last UART write. PID 1's wait
      # status independently identifies the injector's exit(86).
      result = ("pasiv-fault: " & marker) in log or
               (crash and "Attempted to kill init! exitcode=0x00005600" in log)
    except IOError, OSError: discard
  eventually receipt()
  if crash:
    proc rebooted(): bool =
      try: result = state(id) == "running" and exec(id, "cat /proc/sys/kernel/random/boot_id") != boot
      except IOError, OSError: discard
    eventually state(id) == "stopped" or rebooted()
    exerciseRecovered(invariants())
  else:
    if point in ["lock.console.output", "lock.console.subscribe", "lock.exit.delivered"]:
      eventually state(id) == "stopped"
    invariants()

proc sweep() =
  var failures: seq[string]
  template attempt(label: string, body: untyped) =
    try:
      body
    except CatchableError, AssertionDefect:
      failures.add label & ": " & getCurrentExceptionMsg()
      echo "FAILED ", failures[^1]
      # Do not let a failed fixture contaminate the next measurement.
      doAssert invariants().len == 0
  for prefix in ["crash:", ""]:
    if prefix == "" and existsEnv("PASIV_CRASHES_ONLY"): continue
    storageConcurrency(prefix & "rollback.extended")
    let running = createVm()
    let stopped = createVm()
    api("start", %*{"vm": running, "initrd": true})
    let boot = exec(running, "cat /proc/sys/kernel/random/boot_id")
    inject prefix & "lock.daemon":
      doAssert execCmd("systemctl restart " & quoteShell(brokerUnit)) == 0
      eventually not fileExists(store / "fault") and listening(brokerSocket)
    let recovered = invariants()
    doAssert recovered.len == 2 and state(stopped) == "stopped" and state(running) == "running"
    doAssert exec(running, "cat /proc/sys/kernel/random/boot_id") == boot
    exerciseRecovered(recovered)
    clearFixtures()
  independentCrash()
  attempt "atomic replacement": atomicReplace()
  for crash in [true, false]:
    if not crash and existsEnv("PASIV_CRASHES_ONLY"): continue
    for point in ["lock.vm.startup", "lock.serial.write", "exit.received"]:
      attempt point & " crash=" & $crash: background(point, crash)
    for point in guestPoints:
      attempt point & " crash=" & $crash: guestLock(point, crash)
  var count = 0
  var points: HashSet[string]
  for op in ["create", "get", "metadata", "copy", "replace", "delete", "serial",
             "start", "kill", "resize", "checkpoint", "restore"]:
    if op == "resize" and hostMiB() < 2048: continue
    for point in scenario(op):
      points.incl point
      for mode in [crash, cold, error]:
        if mode == error and existsEnv("PASIV_CRASHES_ONLY"): continue
        # Broker crashes already go through full daemon startup.
        if mode == cold and op in ["create", "get", "metadata"]: continue
        attempt op & "/" & point & " " & $mode:
          discard scenario(op, point, mode)
          inc count
  doAssert failures.len == 0, failures.join("\n")
  for crash in [true, false]:
    if not crash and existsEnv("PASIV_CRASHES_ONLY"): continue
    var missing = serverPoints.toHashSet - covered[crash]
    if hostMiB() < 2048:
      missing.excl "resize.offline"
      missing.excl "lock.catalog.publish"
    doAssert missing.len == 0, "unreached server fault points: " & $missing
    echo "crash=", crash, " covered ", covered[crash].len, "/", serverPoints.len,
         " server and ", guestPoints.len, " guest points"
  echo "replayed ", count, " cases across ", points.len, " distinct request fault points"

proc guestCheckpoints(backend: string) =
  echo "guest checkpoints on ", backend
  let id = createVm(%*{"backend": backend})
  defer:
    if state(id) == "running": destroy(id)
    else: deleteVm(id)
  proc enable(value: bool) =
    let current = vm(id)
    let spec = current["spec"].copy()
    spec["guest_checkpoint"] = %value
    updateVm(id, current["generation"].getInt, spec)

  var round = 0
  proc resultByte(): string =
    try: result = exec(id, "cat /tmp/gate 2>/dev/null || true").strip
    except IOError: discard
  proc trigger(expected: string) =
    # Keep the result in guest RAM so we can inspect the restored branch
    # without relying on the original exec stream surviving a restore.
    let script = """
      set -e
      base=$(cat /sys/bus/nd/devices/region0/resource)
      addr=$((base + 2097152 - 8192 + PAGE * 4096))
      for i in $(seq 1 3000); do
        value=$(busybox devmem "$addr" 8)
        if [ "$value" != 0x00 ]; then
          echo "$value" >/tmp/gate
          exit 0
        fi
        sleep 0.02
      done
      exit 1
    """.replace("PAGE", $(round mod 2))
    # A snapshot can disconnect vsock. Make relaunch idempotent.
    let launch = "mkdir /tmp/request-" & $round & " 2>/dev/null || exit 0; " &
      "rm -f /tmp/gate; setsid sh -c " & quoteShell("sleep 0.3; " & script) &
      " </dev/null >/tmp/gate.log 2>&1 &"
    for attempt in 0 .. 10:
      try:
        exec(id, launch)
        break
      except IOError:
        if attempt == 10: raise
        sleep(200)
    inc round
    eventually resultByte() == expected

  api("start", %*{"vm": id, "initrd": true})
  trigger("0x45")
  doAssert status(id)["checkpoints"].len == 0
  enable(true)
  trigger("0x41")
  eventually status(id)["checkpoints"].len == 1
  doAssert status(id)["checkpoints"].elems[^1]["kind"] == %"full"
  enable(false)
  trigger("0x45")
  enable(true)
  if backend == "firecracker":
    for prefix in ["", "crash:"]:
      if prefix == "" and existsEnv("PASIV_CRASHES_ONLY"): continue
      for point in ["pmem.request", "snapshot.paused", "pmem.captured", "pmem.completed"]:
        inject prefix & point:
          trigger(if point == "pmem.completed": "0x41" else: "0x45")
        doAssert state(id) == "running"
        if prefix == "crash:":
          exerciseRecovered(invariants())
          api("start", %*{"vm": id, "initrd": true})
          round = 0
  killAndWait(id)
  api("restore", %*{"vm": id})
  eventually resultByte() == "0x42"
  round = 2
  let slot = status(id)["checkpoints"].elems[^1]["id"]
  trigger("0x41")
  eventually status(id)["checkpoints"].elems[^1]["id"] != slot

doAssert existsEnv("PASIV_TEST_ROOT") and existsEnv("PASIV_TEST_BIN"), "use the fault test runner"
namespace = "faults"
doAssert api("get", %*{"kind": "namespace", "id": ""})["vms"].len == 0
expectError("create", %*{"kind": "vm", "spec": {"checkpoint": "disk", "guest_checkpoint": true}})
for backend in ["firecracker", "cloud-hypervisor"]:
  guestCheckpoints(backend)
if existsEnv("PASIV_PMEM_ONLY"): quit(0)

if existsEnv("PASIV_CRASHES_ONLY"):
  sweep()
  quit(0)

lockTests()
inNamespace "admission": storageAdmission()
storageConcurrency()
checkpointConcurrency()

block:
  let config = %*{"uplink": "shared"}
  inject "storage.ready":
    expectError("create", %*{"kind": "vm", "spec": config})
  let source = createVm(config)
  proc failure(op, point: string) =
    inject point:
      if op == "start": expectError(op, %*{"vm":source,"initrd":true})
      else: expectError(op, %*{"vm": source})

  prepare(source)
  api("start", %*{"vm": source, "exec": true})
  let guest = source
  exec(guest, "echo lock.main.launch > /run/pasiv-fault")
  let job = session(guest, %*{"Main":{"args":["true"],"tty":false}})
  let reply = job.receive()
  job.close()
  doAssert "injected lock.main.launch" in bytes(reply["Error"])
  exec(guest, "test ! -e /run/pasiv-fault")
  exec(source, "true")
  if hostMiB() >= 2048:
    awaitOnline(guest)
    let request = shrinkRequest(guest)
    inject "lock.catalog.publish":
      expectError("update", request)
    doAssert vm(guest)["spec"]["memory_mib"] == %0
    inject "resize.offline":
      api("update", request)
      eventually status(guest)["errors"].hasKey("memory")
    doAssert vm(guest)["spec"]["memory_mib"] == %512
    eventually status(guest)["applied_generation"] == vm(guest)["generation"]
    updateVm(guest, vm(guest)["generation"].getInt, config)
    awaitOnline(guest)
  exec(source, "touch /tmp/original")
  api("checkpoint", %*{"vm": source})
  inject "lock.catalog.save":
    expectError("discard", %*{"vm":source,"kind":"ram"})
  doAssert status(source)["checkpoints"].elems[^1]["kind"] == %"full"
  exec(source, "rm /tmp/original")
  for point in ["snapshot.paused", "disk.cloned", "snapshot.disk", "snapshot.memory", "snapshot.sparse"]:
    failure("checkpoint", point)
    doAssert state(source) == "running"
    exec(source, "true")
  killAndWait(source)
  failure("restore", "unit.started")
  doAssert state(source) == "stopped"
  api("restore", %*{"vm": source})
  exec(source, "test -e /tmp/original")
  destroy(source)

sweep()
echo "fault tests passed"

import std/[os, osproc, sets, strutils]
from std/posix import nil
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
  let target = createPod()
  let primary = mainVm(target)
  let source = createPod()
  let incoming = vm(mainVm(source))
  let baseline = api("hash", %*{"pod": target})
  inject "lock.pod.command":
    expectError("hash", %*{"pod": target})
  doAssert api("hash", %*{"pod": target}) == baseline
  inject "lock.serial.read":
    expectError("serial", %*{"vm": primary})
  discard api("serial", %*{"vm": primary})
  for point in ["lock.replace.source", "lock.catalog.replace"]:
    inject point:
      expectError("replace", %*{"pod": target, "from": source, "if_hash": baseline["hash"]})
    doAssert api("hash", %*{"pod": target}) == baseline
  let spec = incoming["spec"].copy()
  spec["pod"] = %target
  let move = %*{"kind": "vm", "id": incoming["vm"], "generation": incoming["generation"], "spec": spec}
  for point in ["lock.move.source", "lock.catalog.move"]:
    inject point:
      expectError("update", move)
    doAssert vm(incoming["vm"].str) == incoming
    doAssert vmIds(target) == @[primary]
  api("update", move)
  let side = %*{"kind": "vm", "id": incoming["vm"]}
  inject "lock.catalog.remove_sidecar":
    expectError("delete", side)
  doAssert vmIds(target).len == 2
  api("delete", side)
  inject "lock.catalog.delete":
    expectError("delete", %*{"kind": "pod", "id": target})
  deletePod(target)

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
    let live = pod(resource["pod"].str)
    doAssert live["status"] == resource["status"]
    doAssert live["vms"].len == resource["vms"].len
    for i in 0 ..< live["vms"].len:
      doAssert live["vms"][i]["vm"] == resource["vms"][i]["vm"]

proc exerciseRecovered(resources: JsonNode) =
  # Start and kill operate on a whole pod. Probe each member, including
  # previously stopped sources of failed moves and replacements.
  for resource in resources:
    let id = resource["pod"].str
    if resource["status"]["state"].str == "stopped":
      api("start", %*{"pod": id, "initrd": true})
    doAssert state(id) == "running"
    for member in resource["vms"]:
      exec(member["vm"].str, "true")
    api("kill", %*{"pod": id})
    doAssert state(id) == "stopped"
    for member in resource["vms"]:
      doAssert status(member["vm"].str)["running"] == %false
  invariants()

proc sidecarCrash() =
  let id = createPod()
  let primary = mainVm(id)
  let side = preparedSidecar()
  let spec = side["spec"].copy()
  spec["pod"] = %id
  updateVm(side["vm"].str, 1, spec)
  api("start", %*{"pod": id, "initrd": true})
  proc boot(vm: string): string = exec(vm, "cat /proc/sys/kernel/random/boot_id")
  let before = boot(primary)
  let old = boot(side["vm"].str)
  proc recovered(): bool =
    try: result = state(id) == "running" and old != boot(side["vm"].str)
    except IOError: return false
  doAssert execCmd("systemctl kill -s KILL pasiv-" & side["vm"].str & ".service") == 0
  eventually recovered()
  doAssert boot(primary) == before
  exerciseRecovered(invariants())
  deletePod(id)

proc clearFixtures() =
  for p in api("get", %*{"kind": "namespace", "id": ""})["pods"]:
    let id = p["pod"].str
    if state(id) == "running": destroy(id)
    else: deletePod(id)

proc restartBroker() =
  doAssert execCmd("systemctl restart " & quoteShell(brokerUnit)) == 0
  eventually listening(brokerSocket)

proc inactive(unit: string): bool =
  let (state, code) = execCmdEx("systemctl show -p ActiveState --value " & quoteShell(unit))
  doAssert code == 0, state
  state.strip() == "inactive"

proc addSidecar(id: string): string =
  let side = preparedSidecar()
  let spec = side["spec"].copy()
  spec["pod"] = %id
  result = side["vm"].str
  updateVm(result, 1, spec)

proc podHash(id: string): JsonNode =
  api("hash", %*{"pod": id})["hash"]

proc setPod(id: string, frozen: bool, links = newJArray()) =
  api("update", %*{"kind": "pod", "id": id, "generation": pod(id)["generation"],
                   "spec": {"frozen": frozen, "links": links}})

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
  doAssert podHash(source) != expected, path
  doAssert podHash(target) == expected, path

proc flock(fd, operation: cint): cint {.importc, header: "<sys/file.h>".}
var exclusive {.importc: "LOCK_EX", header: "<sys/file.h>".}: cint

proc atomicReplace() =
  defer: clearFixtures()
  let target = createPod(%*{"uplink": true, "interfaces": 2})
  let original = mainVm(target)
  let network = status(original)["network"]
  setPod(target, true)
  let before = podHash(target)
  let source = api("copy", %*{"pod": target})["pod"].str
  doAssert podHash(source) == before
  let primary = mainVm(source)
  let side = addSidecar(source)
  let links = %*[[[primary, 1], [side, 1]]]
  setPod(source, false, links)
  api("start", %*{"pod": source, "initrd": true})
  # Publish slot B on the source. Replacement must use the target's slot A.
  for i in 1..2: api("checkpoint", %*{"pod": source})
  api("kill", %*{"pod": source})
  doAssert status(primary)["checkpoint_slot"] == %"b"
  writeFile(store / primary / "tpm-state", "tpm")
  let after = podHash(source)
  doAssert before != after
  let replace = %*{"pod": target, "from": source, "if_hash": before}
  let initial = invariants()
  inject "cold:replace.staged":
    try:
      expectError("replace", replace)
    except IOError, OSError: discard
  eventually inactive("pasiv-pod-" & target & ".service")
  restartBroker()
  doAssert invariants() == initial
  doAssert podHash(target) == before and podHash(source) == after
  expectError("replace", %*{"pod": target, "from": source, "if_hash": after})
  block:
    let fd = posix.open((store / primary).cstring, posix.O_RDONLY)
    doAssert fd >= 0
    defer: discard posix.close(fd)
    doAssert flock(fd, exclusive) == 0
    doAssert "source pod busy" in raw("replace", replace)["error"].str

  let replaced = api("replace", replace)
  doAssert replaced == pod(target) and replaced["spec"]["frozen"].bval
  doAssert mainVm(target) == original and status(original)["network"] == network
  doAssert not dirExists(store / original)
  for member in replaced["vms"]:
    doAssert member["status"]["checkpoint_slot"] == %"a"
  doAssert podHash(target) == after and podHash(source) == after
  expectError("replace", replace)
  for name in ["disk", "tpm-state", "checkpoint-b/disk", "checkpoint-b/state/pmem"]:
    checkIndependent(store / primary / name, source, target, after)
  setPod(source, false)
  doAssert podHash(source) != after
  setPod(source, false, links)
  doAssert podHash(source) == after
  let machine = vm(side)
  let spec = machine["spec"].copy()
  spec["guest_checkpoint"] = %true
  updateVm(side, machine["generation"].getInt(), spec)
  doAssert podHash(source) != after and podHash(target) == after

  let smaller = createPod()
  let shrink = %*{"pod": target, "from": smaller, "if_hash": after}
  let owner = replaced["vms"][1]["vm"]
  let owned = api("create", %*{"kind": "metadata", "allowed_extensions": ["fault"], "spec": {
    "owner": {"vm": owner}, "extension": "fault", "data": 0}})
  expectError("replace", shrink)
  doAssert podHash(target) == after
  api("delete", %*{"kind": "metadata", "allowed_extensions": ["fault"], "id": owned["metadata"]})
  api("replace", shrink)
  doAssert vmIds(target) == @[original] and status(original)["network"].kind == JNull
  doAssert podHash(target) == podHash(smaller)
  invariants()
  setPod(target, false)
  exerciseRecovered(invariants())

type FaultMode = enum discover, error, crash, cold

proc scenario(op: string, point = "", mode = discover): seq[string] =
  let config = %*{"uplink": true}
  var action = op
  var fields = %*{"kind": "vm", "spec": config}
  var source, primary, incoming: string
  var unit = brokerUnit
  var socket = brokerSocket
  defer: clearFixtures()
  if op == "metadata":
    action = "create"
    fields = %*{"kind": "metadata", "allowed_extensions": ["fault"], "spec": {"extension": "fault", "owner": "global", "data": 0}}
  elif op == "get":
    fields = %*{"kind": "namespace", "id": ""}
  elif op != "create":
    source = createPod(config)
    primary = mainVm(source)
    unit = "pasiv-pod-" & source & ".service"
    socket = store / (source & ".sock")
    fields = %*{"pod": source}
    if op in ["add", "kill", "checkpoint", "restore", "resize"]:
      api("start", %*{"pod": source, "initrd": true})
    else:
      # Warm the supervisor so discovery and replay both begin at the command.
      discard api("hash", fields)
    case op
    of "resize":
      awaitOnline(primary)
      action = "update"
      fields = shrinkRequest(primary)
    of "restore":
      api("checkpoint", %*{"pod": source})
      api("kill", %*{"pod": source})
    of "start": fields["initrd"] = %true
    of "add":
      let side = preparedSidecar()
      incoming = side["pod"].str
      action = "update"
      fields = %*{"kind": "vm", "id": side["vm"], "generation": 1, "spec": side["spec"]}
      fields["spec"]["pod"] = %source
    of "replace":
      incoming = createPod()
      fields["from"] = %incoming
      fields["if_hash"] = api("hash", %*{"pod": source})["hash"]
    of "copy":
      # Interrupt the first clone before the second member has a directory.
      discard addSidecar(source)
    of "remove":
      action = "delete"
      fields = %*{"kind": "vm", "id": addSidecar(source)}
    of "delete": fields = %*{"kind": "pod", "id": source}
    of "serial": fields = %*{"vm": primary}
    else: discard

  if mode == discover:
    let trace = store / "trace"
    writeFile(trace, "")
    defer: removeFile(trace)
    let reply = api(action, fields)
    for name in lines(trace):
      if name notin result: result.add name
    doAssert result.len > 0, "empty trace for " & op
    echo "discovered ", op, " ", result
    if op == "metadata":
      api("delete", %*{"kind": "metadata", "allowed_extensions": ["fault"], "id": reply["metadata"]})
    return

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
      # Deletion propagates cleanup errors. Move, replace and remove
      # acknowledge the commit and defer failed cleanup to startup.
      doAssert reply.hasKey("error") == (crashed or deleted or not committed), $reply
    except IOError, OSError:
      if not crashed: raise
  if deleted or mode == cold:
    # A deleted Pod has no supervisor to reconnect to. Its retired disks
    # belong to the broker. For cold faults the supervisor stayed down.
    eventually inactive(unit)
    restartBroker()
  elif mode == crash:
    eventually restarts(unit) > previous and listening(socket)
  elif committed:
    doAssert execCmd("systemctl restart " & quoteShell(unit)) == 0
    eventually listening(socket)
  let after = invariants()
  if op == "metadata":
    doAssert api("get", %*{"kind": "namespace", "id": ""})["metadata"].len == 0
  if not committed:
    doAssert after.len == before.len
    for i in 0 ..< before.len:
      let p = before[i]
      let q = after[i]
      for key in ["pod", "generation", "spec"]:
        doAssert p[key] == q[key], key
      doAssert p["vms"].len == q["vms"].len
      for j in 0 ..< p["vms"].len:
        for key in ["vm", "generation", "spec"]:
          doAssert p["vms"][j][key] == q["vms"][j][key], key
      if op == "kill" and (point != "lock.catalog.save" or not crashed):
        doAssert state(source) == "stopped"
      else:
        doAssert p["status"] == q["status"], $q
  elif deleted:
    doAssert after.len == 0
    expectError("get", %*{"kind": "pod", "id": source})
    expectError("get", %*{"kind": "vm", "id": primary})
  elif op == "remove":
    doAssert after.len == 1 and vmIds(source) == @[primary]
  elif op == "add":
    doAssert after.len == 1 and vmIds(source).len == 2
  else:
    doAssert after.len == 2 and pod(source)["generation"] == %2
  if op == "restore":
    doAssert not fileExists(store / primary / "disk.before")
  if op == "resize":
    awaitOnline(primary)
  if op == "checkpoint":
    doAssert status(primary)["checkpoint"] == %"none"
    for slot in ["checkpoint-a", "checkpoint-b"]:
      doAssert not dirExists(store / primary / slot)
    for path in walkPattern(store / primary / "jail/save/*"):
      doAssert false, "orphaned snapshot file: " & path
  if crashed:
    exerciseRecovered(after)
    if op == "restore":
      # An ordinary start must also leave the saved checkpoint usable.
      api("restore", %*{"pod": source})
      exec(primary, "true")
      api("kill", %*{"pod": source})
      invariants()
  else:
    for resource in after:
      if resource["status"]["state"].str == "running":
        for member in resource["vms"]: exec(member["vm"].str, "true")

proc background(point: string, crash: bool) =
  let id = createPod()
  let primary = mainVm(id)
  let unit = "pasiv-pod-" & id & ".service"
  defer: clearFixtures()
  if point != "lock.pod.startup":
    api("start", %*{"pod": id, "initrd": true})
  let previous = if point == "lock.pod.startup": 0 else: restarts(unit)
  inject (if crash: "crash:" else: "") & point:
    case point
    of "lock.pod.startup":
      # connect_supervisor waits through a failed startup.
      discard api("hash", %*{"pod": id})
    of "lock.serial.write":
      try: exec(primary, "echo test >/dev/ttyS0")
      except IOError, OSError:
        if not crash: raise
    of "lock.report.write":
      let job = request("exec", %*{"vm": primary, "main": true, "args": ["true"]})
      defer: job.close()
      doAssert job.receive().hasKey("Attached")
      doAssert job.receive()["Exit"] == %0
    else: discard # report.read is polled by the supervisor
    eventually not fileExists(store / "fault")
  if crash or point == "lock.pod.startup":
    eventually restarts(unit) > previous and listening(store / (id & ".sock"))
  if point == "lock.report.write": eventually state(id) == "stopped"
  let recovered = invariants()
  if crash: exerciseRecovered(recovered)

proc guestLock(point: string, crash: bool) =
  let id = createPod()
  let primary = mainVm(id)
  defer: clearFixtures()
  api("start", %*{"pod": id, "initrd": true})
  let marker = (if crash: "crash:" else: "") & point
  echo "guest ", marker
  let boot = exec(primary, "cat /proc/sys/kernel/random/boot_id")
  try:
    exec(primary, "echo " & quoteShell(marker) & " >/run/pasiv-fault")
    if point == "lock.main.attach":
      let s = request("attach", %*{"vm": primary})
      s.close()
    elif point == "lock.exec.output":
      exec(primary, "echo output")
    elif point != "lock.exit.status":
      # Send all frames together. Even a dropped EOF must not strand the
      # test waiting for a response on the affected connection.
      let s = connect()
      defer: s.close()
      let interactive = point.startsWith("lock.input.") or point == "lock.console.disconnect"
      let script = if interactive: "echo ready; sleep 60" else: "echo ready"
      var buf: string
      buf.encode(message("exec", %*{"vm": primary, "main": true, "tty": interactive,
                                    "args": ["sh", "-c", script]}))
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
      let log = bytes(api("serial", %*{"vm": primary})["data"])
      # The panic can interleave with the last UART write. PID 1's wait
      # status independently identifies the injector's exit(86).
      result = ("pasiv-fault: " & marker) in log or
               (crash and "Attempted to kill init! exitcode=0x00005600" in log)
    except IOError, OSError: discard
  eventually receipt()
  if crash:
    proc rebooted(): bool =
      try: result = state(id) == "running" and exec(primary, "cat /proc/sys/kernel/random/boot_id") != boot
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
    let running = createPod()
    let stopped = createPod()
    api("start", %*{"pod": running, "initrd": true})
    let boot = exec(mainVm(running), "cat /proc/sys/kernel/random/boot_id")
    inject prefix & "lock.daemon":
      doAssert execCmd("systemctl restart " & quoteShell(brokerUnit)) == 0
      eventually not fileExists(store / "fault") and listening(brokerSocket)
    let recovered = invariants()
    doAssert recovered.len == 2 and state(stopped) == "stopped" and state(running) == "running"
    doAssert exec(mainVm(running), "cat /proc/sys/kernel/random/boot_id") == boot
    exerciseRecovered(recovered)
    clearFixtures()
  sidecarCrash()
  attempt "atomic replacement": atomicReplace()
  for crash in [true, false]:
    if not crash and existsEnv("PASIV_CRASHES_ONLY"): continue
    for point in ["lock.pod.startup", "lock.serial.write", "lock.report.read", "lock.report.write"]:
      attempt point & " crash=" & $crash: background(point, crash)
    for point in guestPoints:
      attempt point & " crash=" & $crash: guestLock(point, crash)
  var count = 0
  var points: HashSet[string]
  for op in ["create", "get", "metadata", "copy", "replace", "delete", "serial", "remove",
             "start", "kill", "add", "resize", "checkpoint", "restore"]:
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
  let id = createPod(%*{"backend": backend})
  defer:
    if state(id) == "running": destroy(id)
    else: deletePod(id)
  let primary = mainVm(id)
  proc enable(value: bool) =
    let current = vm(primary)
    let spec = current["spec"].copy()
    spec["guest_checkpoint"] = %value
    updateVm(primary, current["generation"].getInt, spec)

  var round = 0
  proc resultByte(): string =
    try: result = exec(primary, "cat /tmp/gate 2>/dev/null || true").strip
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
        exec(primary, launch)
        break
      except IOError:
        if attempt == 10: raise
        sleep(200)
    inc round
    eventually resultByte() == expected

  api("start", %*{"pod": id, "initrd": true})
  trigger("0x45")
  doAssert status(primary)["checkpoint"] == %"none"
  enable(true)
  trigger("0x41")
  eventually status(primary)["checkpoint"] == %"full"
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
          api("start", %*{"pod": id, "initrd": true})
          round = 0
  api("kill", %*{"pod": id})
  api("restore", %*{"pod": id})
  eventually resultByte() == "0x42"
  round = 2
  trigger("0x41")

doAssert existsEnv("PASIV_TEST_ROOT") and existsEnv("PASIV_TEST_BIN"), "use the fault test runner"
namespace = "faults"
doAssert api("get", %*{"kind": "namespace", "id": ""})["pods"].len == 0
expectError("create", %*{"kind": "vm", "spec": {"checkpoint": "disk", "guest_checkpoint": true}})
for backend in ["firecracker", "cloud-hypervisor"]:
  guestCheckpoints(backend)
if existsEnv("PASIV_PMEM_ONLY"): quit(0)

if existsEnv("PASIV_CRASHES_ONLY"):
  sweep()
  quit(0)

lockTests()

block:
  let config = %*{"uplink": true}
  inject "storage.ready":
    expectError("create", %*{"kind": "vm", "spec": config})
  let source = createPod(config)
  proc failure(op, point: string) =
    inject point:
      if op == "start": expectError(op, %*{"pod":source,"initrd":true})
      else: expectError(op, %*{"pod": source})

  api("start", %*{"pod": source, "initrd": true})
  let guest = mainVm(source)
  exec(guest, "echo lock.main.launch > /run/pasiv-fault")
  let reply = raw("exec", %*{"vm": guest, "main": true, "args": ["true"]})
  doAssert "injected lock.main.launch" in bytes(reply["Error"])
  exec(guest, "test ! -e /run/pasiv-fault")
  let incoming = preparedSidecar()
  let spec = incoming["spec"].copy()
  spec["pod"] = %source
  for point in ["lock.catalog.stage_move", "unit.started"]:
    inject point:
      expectError("update", %*{"kind": "vm", "id": incoming["vm"], "generation": 1, "spec": spec})
    doAssert vm(incoming["vm"].str) == incoming
  deletePod(incoming["pod"].str)
  doAssert pod(source)["vms"].len == 1
  exec(mainVm(source), "true")
  if hostMiB() >= 2048:
    awaitOnline(guest)
    let request = shrinkRequest(guest)
    for point in ["resize.offline", "lock.catalog.publish"]:
      inject point:
        expectError("update", request)
      doAssert vm(guest)["spec"]["memory_mib"] == %0
      awaitOnline(guest)
  exec(mainVm(source), "touch /tmp/original")
  api("checkpoint", %*{"pod": source})
  inject "disk.cloned":
    expectError("update", %*{"kind": "vm", "id": mainVm(source), "generation": 1,
      "spec": {"uplink": true, "checkpoint": "disk"}})
  doAssert status(mainVm(source))["checkpoint"] == %"full"
  exec(mainVm(source), "rm /tmp/original")
  for point in ["snapshot.paused", "disk.cloned", "snapshot.disk", "snapshot.memory", "snapshot.sparse"]:
    failure("checkpoint", point)
    doAssert state(source) == "running"
    exec(mainVm(source), "true")
  api("kill", %*{"pod": source})
  failure("restore", "unit.started")
  doAssert state(source) == "stopped"
  api("restore", %*{"pod": source})
  exec(mainVm(source), "test -e /tmp/original")
  destroy(source)

sweep()
echo "fault tests passed"

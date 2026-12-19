import std/[os, osproc, sets, strutils]
import support

const
  startPoints = ["runtime.units.released", "network.removed", "network.namespace", "network.veth",
                 "network.firewall", "unit.start", "unit.started", "vm.vmm.ready", "vm.network.ready",
                 "vmm.sent", "guest.sent"]
  stopPoints = ["unit.stop", "unit.stopped", "network.unlinked", "network.namespace.removed"]

template inject(point: string, body: untyped) =
  block:
    let fault = store / "fault"
    echo point
    writeFile(fault, point)
    try:
      body
      doAssert not fileExists(fault), "checkpoint not reached: " & point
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

proc storageDirs(): HashSet[string] =
  for kind, path in walkDir(store):
    if kind == pcDir: result.incl path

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
  destroy(id)

proc crashTests() =
  inject "crash:lock.daemon":
    doAssert execCmd("systemctl restart pasiv.service") == 0
    eventually not fileExists(store / "fault") and listening("/run/pasiv.sock")
  sidecarCrash()
  var failures: seq[string]
  let config = %*{"uplink": true}
  proc checkCrash(op, point: string) =
    let label = op & "/" & point
    echo "checking ", label
    var source = ""
    var incoming = ""
    try:
      var fields = %*{"kind": "vm", "spec": config}
      var action = op
      var socket = "/run/pasiv.sock"
      var primary = ""
      if op != "create":
        source = createPod(config)
        primary = mainVm(source)
        socket = store / (source & ".sock")
        fields = %*{"pod": source}
        if op in ["add", "kill", "checkpoint", "restore"]:
          api("start", %*{"pod": source, "initrd": true})
          if point == "snapshot.offline": awaitOnline(primary)
        if op == "restore":
          api("checkpoint", %*{"pod": source})
          api("kill", %*{"pod": source})
        if op == "start": fields["initrd"] = %true
        if op == "add":
          let side = preparedSidecar()
          incoming = side["pod"].str
          action = "update"
          fields = %*{"kind": "vm", "id": side["vm"], "generation": 1, "spec": side["spec"]}
          fields["spec"]["pod"] = %source
      let unit = if source == "": "pasiv.service" else: "pasiv-pod-" & source & ".service"
      let previous = restarts(unit)
      let before = storageDirs()
      inject "crash:" & point:
        try:
          let reply = raw(action, fields)
          doAssert reply.hasKey("error"), "operation unexpectedly succeeded"
        except IOError, OSError:
          discard # The broker itself can exit before sending a reply.
      # The replacement listener binds only after startup recovery.
      eventually restarts(unit) > previous and listening(socket)
      if source != "":
        doAssert vmIds(source) == @[primary]
        if op in ["add", "checkpoint"]:
          doAssert state(source) == "running"
          exec(primary, "true")
        else:
          doAssert state(source) == "stopped"
          if op == "restore":
            doAssert not fileExists(store / primary / "disk.before")
            api("restore", %*{"pod": source})
          else:
            api("start", %*{"pod": source, "initrd": true})
          exec(primary, "true")
        if op == "checkpoint":
          doAssert status(primary)["checkpoint"] == %"none"
          for slot in ["checkpoint-a", "checkpoint-b"]:
            doAssert not dirExists(store / primary / slot)
          for path in walkPattern(store / primary / "jail/save/*"):
            doAssert false, "orphaned snapshot file: " & path
      let after = storageDirs()
      doAssert after == before, "orphaned storage: " & $(after - before)
    except CatchableError, AssertionDefect:
      failures.add label & ": " & getCurrentExceptionMsg()
      echo failures[^1]
    finally:
      if incoming != "": deletePod(incoming)
      if source != "":
        try: destroy(source)
        except CatchableError:
          failures.add label & " cleanup: " & getCurrentExceptionMsg()

  checkCrash("create", "lock.catalog.stage")
  checkCrash("copy", "lock.pod.command")
  checkCrash("add", "lock.move.source")
  checkCrash("create", "storage.ready")
  for point in ["clone.created", "disk.cloned", "storage.ready"]:
    checkCrash("copy", point)
  checkCrash("add", "disk.cloned")
  checkCrash("add", "unit.started")
  checkCrash("restore", "unit.started")
  for point in startPoints:
    checkCrash("start", point)
  for point in stopPoints:
    checkCrash("kill", point)
  for point in ["snapshot.offline", "snapshot.paused", "clone.created", "disk.cloned",
                "snapshot.disk", "snapshot.memory", "snapshot.sparse"]:
    checkCrash("checkpoint", point)
  doAssert failures.len == 0, failures.join("\n")

if existsEnv("PASIV_CRASHES_ONLY"):
  crashTests()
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

  for point in startPoints:
    failure("start", point)
    doAssert state(source) == "stopped"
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
    awaitOnline(mainVm(source))
    failure("checkpoint", "snapshot.offline")
    awaitOnline(mainVm(source))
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
  for point in stopPoints:
    failure("kill", point)
    doAssert state(source) == "stopped"
    api("start", %*{"pod": source, "initrd": true})
  destroy(source)

crashTests()
echo "fault tests passed"

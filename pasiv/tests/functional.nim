import std/[os, osproc, sets, strutils]
import client

if not existsEnv("PASIV_CRASHES_ONLY"):
  echo "Create a VM, start its pod, and run a command"
  let machine = api("create", %*{"kind": "vm", "spec": {}})
  let vmId = machine["vm"]
  let podId = machine["pod"]
  doAssert machine["spec"]["pod"] == podId
  doAssert machine["generation"] == %1
  doAssert not machine["status"]["running"].bval

  let pod = api("get", %*{"kind": "pod", "id": podId})
  doAssert pod["vms"] == %*[machine]

  api("start", %*{"pod": podId})
  doAssert exec(vmId.str, "printf hello") == "hello"
  api("stop", %*{"pod": podId})
  api("delete", %*{"kind": "pod", "id": podId})

if not existsEnv("PASIV_CRASHES_ONLY"):
  echo "Watch a pod while updating its VM"
  let machine = api("create", %*{"kind": "vm", "spec": {}})
  let vmId = machine["vm"]
  let podId = machine["pod"]
  let watch = request("get", %*{"kind": "pod", "id": podId, "watch": true})
  let snapshot = watch.receive()
  doAssert snapshot["pod"] == podId
  doAssert snapshot["vms"] == %*[machine]

  let spec = machine["spec"].copy()
  spec["interfaces"] = %4
  let updated = api("update", %*{
    "kind": "vm", "id": vmId, "generation": machine["generation"], "spec": spec
  })
  doAssert updated["vm"] == vmId
  doAssert updated["generation"] == %2
  doAssert updated["spec"]["interfaces"] == %4
  doAssert watch.receive() == updated
  watch.close()
  let current = api("get", %*{"kind": "pod", "id": podId})
  doAssert current["generation"] == snapshot["generation"]
  doAssert current["vms"] == %*[updated]

  api("delete", %*{"kind": "pod", "id": podId})

if not existsEnv("PASIV_CRASHES_ONLY"):
  echo "Add a second VM and link their interfaces"
  let primary = api("create", %*{"kind": "vm", "spec": {}})
  let podId = primary["pod"]
  let sidecar = api("create", %*{"kind": "vm", "spec": {"pod": podId}})
  let pod = api("get", %*{"kind": "pod", "id": podId})
  doAssert pod["vms"] == %*[primary, sidecar]

  let links = %*[[[primary["vm"], 1], [sidecar["vm"], 0]]]
  let linked = api("update", %*{
    "kind": "pod", "id": podId, "generation": pod["generation"],
    "spec": {"frozen": false, "links": links}
  })
  doAssert linked["spec"]["links"] == links

  echo "Copy a pod and check that links use the new VM IDs"
  let clone = api("copy", %*{"pod": podId})
  doAssert api("get", %*{"kind": "pod", "id": clone["pod"]}) == clone
  let vms = clone["vms"]
  doAssert clone["spec"]["links"] == %*[[[vms[0]["vm"], 1], [vms[1]["vm"], 0]]]
  doAssert clone["spec"]["links"] != links
  api("delete", %*{"kind": "pod", "id": clone["pod"]})
  api("delete", %*{"kind": "pod", "id": podId})

if not existsEnv("PASIV_CRASHES_ONLY"):
  echo "Look up metadata by extension and name"
  let record = api("create", %*{
    "kind": "metadata",
    "spec": {"extension": "app/v1", "name": "theme", "owner": "global", "data": "dark"}
  })
  let found = api("get_by_name", %*{"extension": "app/v1", "name": "theme"})
  doAssert found == record
  api("delete", %*{"kind": "metadata", "id": record["metadata"]})

# Guest processes, disks, and terminals

template eventually(condition: bool) =
  block:
    var retries = 150
    while not condition:
      doAssert retries > 0, "timed out waiting for " & astToStr(condition)
      sleep(200)
      dec retries

proc createPod(spec = newJObject()): string =
  let machine = api("create", %*{"kind": "vm", "spec": spec})
  doAssert machine["vm"].kind == JString
  machine["pod"].str

proc deletePod(id: string) =
  api("delete", %*{"kind": "pod", "id": id})

proc pod(id: string): JsonNode = api("get", %*{"kind": "pod", "id": id})
proc state(id: string): string = pod(id)["status"]["state"].str
proc vmIds(id: string): seq[string] =
  for v in pod(id)["vms"]: result.add v["vm"].str
proc mainVm(id: string): string = vmIds(id)[0]
proc sideVm(id: string): string = vmIds(id)[1]
proc vm(id: string): JsonNode = api("get", %*{"kind": "vm", "id": id})
proc status(id: string): JsonNode = vm(id)["status"]
proc network(id: string): JsonNode = status(mainVm(id))["network"]
proc bootId(id: string): string = exec(id, "cat /proc/sys/kernel/random/boot_id")
proc updatePod(id: string, frozen: bool, links = newJArray()) =
  api("update", %*{"kind": "pod", "id": id, "generation": 1, "spec": {"frozen": frozen, "links": links}})
proc updateVm(id: string, generation: int, spec: JsonNode): JsonNode {.discardable.} =
  api("update", %*{"kind": "vm", "id": id, "generation": generation, "spec": spec})
proc destroy(id: string) =
  api("kill", %*{"pod": id})
  deletePod(id)

let hostMiB = api("get", %*{"kind": "namespace", "id": ""})["global"]["memory_mib"].getBiggestInt
proc awaitMemory(id: string) =
  eventually api("metrics", %*{"vm": id})["actual_bytes"] == %(hostMiB * 1048576)

# A plugged block can still be offline after an interrupted resize.
proc awaitOnline(id: string) =
  awaitMemory(id)
  eventually exec(id, "grep -l '^offline$' /sys/devices/system/memory/memory*/state || true") == ""

let store = getEnv("PASIV_TEST_ROOT", "/var/lib/pasiv")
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

proc crashTests() =
  var failures: seq[string]
  let config = %*{"uplink": true, "args": ["sleep", "3600"]}
  proc checkCrash(op, point: string) =
    let label = op & "/" & point
    echo "checking ", label
    var source = ""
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
          api("start", %*{"pod": source})
          if point == "snapshot.offline": awaitOnline(primary)
        if op == "restore":
          api("checkpoint", %*{"pod": source})
          api("kill", %*{"pod": source})
        if op == "add":
          action = "create"
          fields = %*{"kind": "vm", "spec": {"pod": source}}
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
            api("start", %*{"pod": source})
          exec(primary, "true")
        if op == "checkpoint":
          doAssert not status(primary)["checkpoint"].bval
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
      if source != "":
        try: destroy(source)
        except CatchableError:
          failures.add label & " cleanup: " & getCurrentExceptionMsg()

  checkCrash("create", "storage.ready")
  for point in ["clone.created", "disk.cloned", "storage.ready"]:
    checkCrash("copy", point)
  checkCrash("add", "storage.ready")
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

echo "Read the main process exit code, serial output, and disk usage"
block:
  let id = createPod()
  let main = mainVm(id)
  updateVm(main, 1, %*{"args": ["sh", "-c", "echo started; exit 23"]})
  api("start", %*{"pod": id})
  eventually status(main)["exit"].kind == JArray
  doAssert status(main)["exit"][0] == %23
  doAssert "started" in bytes(api("serial", %*{"vm": main})["data"])
  doAssert api("metrics", %*{"vm": main})["disk_bytes"] == %0

  echo "Prepare a container root and stop the pod on exit"
  exec(main, "set -e; mkfs.ext4 -q -F /dev/vda 128M; mount /dev/vda /mnt; mkdir /mnt/bin /mnt/run; cp /bin/busybox /mnt/bin/; ln -s busybox /mnt/bin/sh; umount /mnt")
  api("stop", %*{"pod": id})
  updateVm(main, 2, %*{"mode": "container", "args": ["/bin/sh", "-c", "echo container; exit 13"], "stop_on_exit": true})
  api("start", %*{"pod": id})
  eventually state(id) == "stopped"
  doAssert status(main)["exit"][0] == %13

  echo "Freeze a pod and start a writable copy"
  updatePod(id, true)
  let clone = api("copy", %*{"pod": id})["pod"].str
  deletePod(id)
  doAssert not pod(clone)["spec"]["frozen"].bval
  api("start", %*{"pod": clone})
  eventually state(clone) == "stopped"
  deletePod(clone)

echo "Stream an empty sparse disk"
block:
  let id = createPod()
  let machine = vm(mainVm(id))
  let stream = request("export", %*{"vm": machine["vm"]})
  doAssert stream.receive() == %*{"type": "begin", "vm": machine}
  let disk = stream.receive()
  doAssert disk["type"].str == "file" and disk["path"].str == "disk"
  doAssert disk["size"].getBiggestInt > 0
  doAssert stream.receive() == %*{"type": "end_file"}
  doAssert stream.receive() == %*{"type": "done"}
  stream.close()
  deletePod(id)

echo "Attach to the main TTY, detach, and reattach"
block:
  let tty = createPod(%*{"args": ["sh"], "tty": true})
  proc attach() =
    let s = request("attach", %*{"vm": mainVm(tty)})
    defer: s.close()
    doAssert s.receive()["Attached"].bval
    let data = newJArray()
    for c in "echo tty-ok\n": data.add %ord(c)
    s.send(%*{"Data": data})
    while not s.receive().hasKey("Data"): discard
    s.send(%"Detach")
    while s.receive() != %"Detached": discard
  api("start", %*{"pod": tty})
  attach()
  if existsEnv("PASIV_RESTART"):
    doAssert execCmd("systemctl restart pasiv.service") == 0
    sleep(1000)
  attach()
  destroy(tty)

# Invalid requests and resource ownership

echo "Reject missing namespaces and invalid resource selectors"
block:
  let s = connect()
  s.send(%*{"version": 1, "op": "get", "kind": "namespace", "id": ""})
  doAssert s.receive().hasKey("error")
  s.close()
inNamespace "":
  expectError("get", %*{"kind": "namespace", "id": ""})
expectError("watch")
expectError("get", %*{"kind": "namespace"})
expectError("get", %*{"kind": "namespace", "id": "p"})
expectError("get", %*{"kind": "vm", "id": ""})
expectError("create", %*{"kind": "pod", "spec": {}})
expectError("create", %*{"kind": "vm", "watch": true, "spec": {}})

echo "Updates require the current generation and cannot move a VM"
block:
  let machine = api("create", %*{"kind": "vm", "spec": {}})
  let podId = machine["pod"]
  let frozen = %*{"frozen": true, "links": []}
  expectError("update", %*{"kind": "pod", "id": podId, "spec": frozen})
  expectError("update", %*{"kind": "pod", "id": podId, "generation": 2, "spec": frozen})
  let spec = machine["spec"]
  spec["pod"] = %"other"
  expectError("update", %*{"kind": "vm", "id": machine["vm"], "generation": 1, "spec": spec})
  expectError("get", %*{"kind": "pod", "id": podId, "fresh": true})
  expectError("copy", %*{"pod": podId, "frozen": true})
  expectError("copy", %*{"pod": podId, "fresh": true})
  api("update", %*{"kind": "pod", "id": podId, "generation": 1, "spec": frozen})
  expectError("start", %*{"pod": podId})
  api("delete", %*{"kind": "pod", "id": podId})
  expectError("get", %*{"kind": "vm", "id": machine["vm"]})

proc pairLinks(p: string): JsonNode = %*[[[mainVm(p), 1], [sideVm(p), 0]]]

echo "Links require VM IDs from the same pod"
block:
  let p = createPod()
  api("create", %*{"kind": "vm", "spec": {"pod": p}})
  let links = pairLinks(p)
  expectError("get", %*{"kind": "pod", "id": p, "vm": 0})
  expectError("get", %*{"kind": "pod", "id": p, "vm": mainVm(p)})
  expectError("get", %*{"kind": "vm", "id": 0})
  doAssert vm(sideVm(p))["pod"] == %p
  expectError("update", %*{"kind": "pod", "id": p, "generation": 1, "spec": {"links": []}})
  expectError("update", %*{"kind": "pod", "id": p, "generation": 1, "spec": {"frozen": false, "links": [[[0, 1], [1, 0]]]}})
  updatePod(p, false, links)
  let copy = api("copy", %*{"pod": p})["pod"].str
  expectError("update", %*{"kind": "pod", "id": copy, "generation": 1, "spec": {"frozen": false, "links": links}})
  deletePod(copy)

  echo "A VM watch filters sibling updates and ends on deletion"
  let side = sideVm(p)
  let w = request("get", %*{"watch": true, "kind": "vm", "id": side})
  doAssert vm(side) == w.receive()
  updateVm(mainVm(p), 1, %*{"interfaces": 3})
  let updated = updateVm(side, 1, %*{"interfaces": 2})
  doAssert updated == w.receive()
  deletePod(p)
  doAssert w.receive()["deleted"].bval
  w.close()
  expectError("get", %*{"kind": "vm", "id": side})

echo "Watch metadata by name across ownership changes"
block:
  let id = createPod()
  let
    ext = "app/v1"
    name = "test/" & id
    p = createPod()
    owner = %*{"pod": p}
    vmOwner = %*{"vm": mainVm(p)}
    global = %*{"extension": ext, "name": name, "owner": "global", "data": 0}
    lookup = %*{"extension": ext, "name": name}
    create = %*{"kind": "metadata", "spec": global}
    a = api("create", create)
    key = a["metadata"]
    b = api("create", %*{"kind": "metadata", "spec": {"extension": "other", "name": name, "owner": owner, "data": 0}})
    other = b["metadata"]
    stream = request("get_by_name", %*{"watch": true, "extension": ext, "name": name})
  doAssert a == stream.receive()
  doAssert a["spec"]["owner"] == %"global"
  doAssert a == api("get_by_name", lookup)
  doAssert b == api("get_by_name", %*{"extension": "other", "name": name})

  echo "Metadata names are unique within an extension and namespace"
  expectError("get_by_name", %*{"name": name})
  expectError("create", %*{"kind": "metadata", "spec": {"owner": "global", "data": 0}})
  expectError("create", %*{"kind": "metadata", "spec": {"extension": "", "owner": "global", "data": 0}})
  expectError("create", %*{"kind": "metadata", "spec": {"extension": ext, "name": name, "owner": vmOwner, "data": 0}})
  expectError("create", %*{"kind": "metadata", "spec": {"extension": ext, "owner": {"vm": "missing"}, "data": 0}})
  inNamespace "other-" & id:
    expectError("get_by_name", lookup)
    expectError("get", %*{"watch": true, "kind": "metadata", "id": key})
    expectError("delete", %*{"kind": "metadata", "id": key})
    expectError("update", %*{"kind": "metadata", "id": key, "generation": 1, "spec": global})
    for target in [owner, vmOwner]:
      expectError("create", %*{"kind": "metadata", "spec": {"extension": ext, "owner": target, "data": 0}})
    doAssert api("get", %*{"kind": "namespace", "id": ""})["metadata"] == newJArray()
    let local = api("create", create)
    doAssert local == api("get_by_name", lookup)
    api("delete", %*{"kind": "metadata", "id": local["metadata"]})

  echo "Transfer ownership with the current generation"
  api("update", %*{"kind": "metadata", "id": other, "generation": 1, "spec": {"extension": "other", "name": name, "owner": owner, "data": 8}})
  api("update", %*{"kind": "metadata", "id": key, "generation": 1, "spec": {"extension": ext, "name": name, "owner": vmOwner, "data": 9}})
  doAssert api("get", %*{"kind": "metadata", "id": key}) == stream.receive()
  doAssert api("get_by_name", lookup)["spec"]["owner"] == vmOwner
  expectError("update", %*{"kind": "metadata", "id": key, "generation": 1, "spec": global})
  expectError("update", %*{"extension": ext, "name": name, "generation": 1, "spec": global})
  expectError("update", %*{"generation": 1, "spec": global})
  let updated = api("update", %*{"kind": "metadata", "id": other, "generation": 2, "spec": {"extension": "other", "name": name, "owner": "global", "data": 8}})
  doAssert updated["spec"]["data"] == %8

  echo "Deleting the owner releases the name"
  let ownedSpec = %*{"kind": "metadata", "spec": {"extension": ext, "owner": owner, "data": 0}}
  api("create", ownedSpec)
  let owned = api("create", ownedSpec)
  deletePod(p)
  expectError("get", %*{"kind": "metadata", "id": owned["metadata"]})
  doAssert stream.receive()["deleted"].bval
  stream.close()
  expectError("get_by_name", lookup)
  doAssert api("get", %*{"kind": "metadata", "id": other})["spec"]["owner"] == %"global"
  api("delete", %*{"kind": "metadata", "id": other})
  expectError("delete", %*{"kind": "metadata", "id": other})
  let fresh = api("create", %*{"kind": "metadata", "spec": {"extension": ext, "name": name, "owner": {"pod": id}, "data": 0}})
  doAssert fresh["metadata"] != key
  deletePod(id)
  expectError("get_by_name", lookup)

# Isolation, streaming, and recovery

echo "Isolate resources, watches, and uplinks by namespace"
block:
  let
    uplink = %*{"uplink": true}
    a = createPod(uplink)
    local = namespace
    aVm = mainVm(a)
    other = "other-" & a
    addresses = network(a)
    global = api("get", %*{"kind": "namespace", "id": ""})["global"]
  api("start", %*{"pod": a})
  inNamespace other:
    let snapshot = api("get", %*{"kind": "namespace", "id": ""})
    doAssert snapshot["pods"] == newJArray()
    doAssert snapshot["global"] == global
    doAssert api("metrics")["vms"] == %0
    for op in ["get", "metrics", "kill", "serial", "export", "exec", "attach", "update"]:
      let fields = if op in ["get", "update"]: %*{"kind": "vm", "id": aVm} else: %*{"vm": aVm}
      if op == "exec": fields["args"] = %*["true"]
      if op == "update":
        fields["generation"] = %1
        fields["spec"] = uplink
      doAssert "unknown VM" in raw(op, fields)["error"].str, op
    expectError("get", %*{"watch": true, "kind": "vm", "id": aVm})
    api("create", %*{"kind": "metadata", "spec": {"extension": "private", "owner": "global", "data": "other"}})
    for op in ["get", "start", "update", "copy", "checkpoint", "discard", "restore", "kill", "delete"]:
      let fields = if op in ["get", "update", "delete"]: %*{"kind": "pod", "id": a} else: %*{"pod": a}
      if op == "update":
        fields["generation"] = %1
        fields["spec"] = %*{"frozen": false, "links": []}
      doAssert "unknown pod" in raw(op, fields)["error"].str, op
  doAssert api("get", %*{"kind": "namespace", "id": ""})["global"] == global
  inNamespace other:
    let w = request("get", %*{"kind": "namespace", "id": "", "watch": true})
    doAssert w.receive()["metadata"].len == 1
    var b: string
    inNamespace local:
      updatePod(a, false)
      for invalid in ["", "  ", repeat("x", 256)]:
        expectError("copy", %*{"pod": a, "to_namespace": invalid})
      b = api("copy", %*{"pod": a, "to_namespace": other})["pod"].str
      expectError("get", %*{"kind": "pod", "id": b})
    doAssert w.receive()["pod"] == %b
    let back = api("copy", %*{"pod": b, "to_namespace": local})["pod"].str
    expectError("get", %*{"kind": "pod", "id": back})
    inNamespace local:
      deletePod(back)
    updatePod(b, false)
    doAssert w.receive()["pod"] == %b
    w.close()
    api("start", %*{"pod": b})
    exec(mainVm(b), "! ping -c1 -W1 " & addresses[0].str & " && ! ping6 -c1 -W1 " & addresses[2].str)
    destroy(b)
  let peer = createPod(uplink)
  api("start", %*{"pod": peer})
  exec(mainVm(peer), "ping -c1 -W5 " & addresses[0].str & " && ping6 -c3 -W2 " & addresses[2].str)
  destroy(peer)
  destroy(a)

if existsEnv("PASIV_TEST_SUBNETS"):
  echo "Reuse IPv4 and IPv6 leases and reject subnet exhaustion"
  let a = createPod()
  updateVm(mainVm(a), 1, %*{"uplink": true})
  doAssert network(a) == %*["172.29.80.2", "172.29.80.1", "fd2a:ba5e::2", "fe80::1"]
  let b = api("copy", %*{"pod": a})["pod"].str
  doAssert network(b) == %*["172.29.80.3", "172.29.80.1", "fd2a:ba5e:0:1::2", "fe80::1"]
  expectError("create", %*{"kind": "vm", "spec": {"uplink": true}})
  api("start", %*{"pod": a})
  api("start", %*{"pod": b})
  exec(mainVm(a), "ip addr show eth0 | grep -q '172.29.80.2/29' && ip route | grep -q 'default via 172.29.80.1'")
  exec(mainVm(b), "ping -c1 -W5 172.29.80.2 && ping6 -c4 -W2 fd2a:ba5e::2")
  destroy(a)
  destroy(b)

echo "Send an exec request, stdin, and EOF in one write"
block:
  let id = createPod()
  let main = mainVm(id)
  api("start", %*{"pod": id})
  let s = connect()
  var buf: string
  buf.encode(message("exec", %*{"vm": main, "args": ["cat"]}))
  buf.encode(%*{"Data": [0, 10, 255]})
  buf.encode(%"Eof")
  s.send(buf)
  doAssert s.receive()["Data"] == %*[0, 10, 255]
  doAssert s.receive()["Exit"] == %0
  s.close()
  expectError("stop", %*{"pod": id, "timeout": 30})
  api("stop", %*{"pod": id})
  deletePod(id)

echo "Kill a pod that ignores graceful shutdown"
block:
  let p = createPod(%*{"args": ["sh", "-c", "trap '' TERM; touch /tmp/ready; exec sleep 3600"]})
  api("start", %*{"pod": p})
  exec(mainVm(p), "while ! test -e /tmp/ready; do sleep .1; done")
  let pending = request("stop", %*{"pod": p})
  eventually state(p) == "stopping"
  sleep(11000)
  doAssert state(p) == "stopping"
  doAssert status(mainVm(p))["running"].bval
  api("kill", %*{"pod": p})
  doAssert check(pending.receive())["status"]["state"] == %"stopped"
  pending.close()
  deletePod(p)

echo "Add a live sidecar, link it, and restart only the primary VM"
block:
  let pair = createPod(%*{"uplink": true})
  api("start", %*{"pod": pair})
  let
    primary = mainVm(pair)
    w = request("get", %*{"watch": true, "kind": "pod", "id": pair})
    before = w.receive()
    first = bootId(primary)
  expectError("create", %*{"kind": "vm", "spec": {"pod": pair, "uplink": true}})
  doAssert pod(pair)["vms"].len == 1
  let sidecar = api("create", %*{"kind": "vm", "spec": {"pod": pair, "backend": "cloud-hypervisor"}})
  let side = sideVm(pair)
  doAssert sidecar["vm"] == %side
  doAssert sidecar["status"]["running"].bval
  doAssert sidecar == w.receive()["vms"][1]
  doAssert first == bootId(primary)
  doAssert before["generation"] == pod(pair)["generation"]
  w.close()
  awaitMemory(primary)
  awaitMemory(side)
  expectError("stop", %*{"vm": primary})
  expectError("update", %*{"kind": "vm", "id": primary, "generation": 1, "spec": {"interfaces": 3}})
  updatePod(pair, false, pairLinks(pair))
  exec(primary, "ip link set eth1 up; ip addr add 192.0.2.1/24 dev eth1")
  exec(side, "ip link set eth0 up; ip addr add 192.0.2.2/24 dev eth0; ping -c1 -W2 192.0.2.1")
  exec(side, "touch /tmp/kept")
  expectError("kill", %*{"pod": pair, "vm": primary})
  api("kill", %*{"vm": primary})
  exec(side, "test -e /tmp/kept")

  echo "Recover from a sidecar crash and a guest reboot"
  proc restarted(n, prior: string): bool =
    try: result = state(pair) == "running" and prior != bootId(n)
    except IOError: return false
  let firstBoot = bootId(primary)
  let sideBoot = bootId(side)
  doAssert execCmd("systemctl kill -s KILL pasiv-" & side & ".service") == 0
  eventually restarted(side, sideBoot)
  doAssert firstBoot == bootId(primary)
  try: exec(primary, "reboot -f")
  except IOError: discard
  eventually restarted(primary, firstBoot)
  destroy(pair)

if existsEnv("PASIV_IMAGES"):
  for mode in ["systemd", "uefi", "windows"]:
    when not defined(amd64):
      if mode == "windows": continue
    echo mode
    let p = createPod(%*{"mode": mode, "backend": "cloud-hypervisor", "uplink": true})
    let image = getEnv(if mode == "systemd": "SYSTEMD_IMAGE" else: "UEFI_IMAGE")
    let disk = store / mainVm(p) / "disk"
    # Test fixtures are trusted raw images. Never mount a VM disk here.
    doAssert execCmd("dd if=" & quoteShell(image) & " of=" & disk & " conv=notrunc bs=1M status=none") == 0
    api("start", %*{"pod": p})
    if mode == "systemd":
      exec(mainVm(p), "for i in 1 2 3 4 5; do test -e /run/started && exit 0; /bin/busybox sleep 1; done; exit 1")
    else:
      let ip = network(p)[0].str
      let expected =
        if mode == "windows": "TPM 2"
        elif existsEnv("PASIV_TEST_SUBNETS"): "172.29.80.2/29"
        else: ip
      eventually execCmd("curl --max-time 1 -fs http://" & ip & "/ | grep -q " & quoteShell(expected)) == 0
    api("stop", %*{"pod": p})
    deletePod(p)

if existsEnv("PASIV_SNAPSHOTS"):
  echo "Restore a checkpoint repeatedly and discard it independently"
  block:
    let src = createPod()
    let primary = mainVm(src)
    expectError("restore", %*{"pod": src})
    expectError("checkpoint", %*{"pod": src})
    api("start", %*{"pod": src})
    expectError("export", %*{"vm": primary})
    let plain = api("copy", %*{"pod": src})
    doAssert not plain["status"]["checkpoint"].bval
    deletePod(plain["pod"].str)
    exec(primary, "echo first > /tmp/marker")
    api("checkpoint", %*{"pod": src})
    exec(primary, "echo second > /tmp/marker; printf old | dd of=/dev/vda conv=fsync")
    api("checkpoint", %*{"pod": src})
    exec(primary, "printf new | dd of=/dev/vda conv=fsync; rm /tmp/marker")
    let dst = api("copy", %*{"pod": src})["pod"].str
    doAssert state(dst) == "stopped" and status(mainVm(dst))["checkpoint"].bval
    api("discard", %*{"pod": src})
    doAssert not pod(src)["status"]["checkpoint"].bval
    exec(primary, "test ! -e /tmp/marker")
    destroy(src)
    let copied = mainVm(dst)
    let stream = request("export", %*{"vm": copied})
    let begin = stream.receive().check()
    doAssert begin["type"].str == "begin" and begin["vm"] == vm(copied)
    # Leave the checkpoint unread while starting the same pod.
    api("start", %*{"pod": dst})
    stream.close()
    exec(copied, "test ! -e /tmp/marker && test $(head -c3 /dev/vda) = new")
    api("stop", %*{"pod": dst})
    for i in 1..2:
      api("restore", %*{"pod": dst})
      exec(copied, "test $(cat /tmp/marker) = second && test $(head -c3 /dev/vda) = old")
      exec(copied, "printf xxx | dd of=/dev/vda conv=fsync; rm /tmp/marker")
      api("kill", %*{"pod": dst})
    api("discard", %*{"pod": dst})
    expectError("restore", %*{"pod": dst})
    deletePod(dst)

  echo "Checkpoint both backends while running and restore RAM"
  block:
    let src = createPod(%*{"uplink": true})
    api("create", %*{"kind": "vm", "spec": {"pod": src, "backend": "cloud-hypervisor"}})
    let primary = mainVm(src)
    let side = sideVm(src)
    api("start", %*{"pod": src})
    exec(primary, "echo preserved > /tmp/marker")
    exec(side, "touch /tmp/sidecar")
    awaitMemory(primary)
    awaitMemory(side)
    api("checkpoint", %*{"pod": src})
    doAssert state(src) == "running"
    exec(primary, "rm /tmp/marker")
    expectError("restore", %*{"pod": src})
    expectError("create", %*{"kind": "vm", "spec": {"pod": src}})
    api("kill", %*{"pod": src})
    # Cloud Hypervisor packs plugged ranges into a shorter RAM file.
    if hostMiB >= 2048:
      for n in vmIds(src):
        let dir = store / n / "checkpoint-a/state"
        let file = dir / (if n == primary: "ram" else: "memory-ranges")
        doAssert execCmd("test $(du -sk " & dir & " | cut -f1) -lt " & $(hostMiB * 1024)) == 0
        doAssert execCmd("set -- $(stat -c '%b %s' " & file & "); test $(($1 * 512)) -lt $2") == 0
    api("restore", %*{"pod": src})
    awaitOnline(primary)
    awaitOnline(side)
    exec(side, "test -e /tmp/sidecar")
    doAssert exec(primary, "cat /tmp/marker") == "preserved\n"
    destroy(src)

  echo "Firecracker restores share read-only RAM with private guest writes"
  block:
    let src = createPod()
    let primary = mainVm(src)
    api("start", %*{"pod": src})
    exec(primary, "echo original > /tmp/marker")
    api("checkpoint", %*{"pod": src})
    api("kill", %*{"pod": src})
    let dst = api("copy", %*{"pod": src})["pod"].str
    let ram = store / primary / "checkpoint-a/state/ram"
    let shared = store / mainVm(dst) / "checkpoint-a/state/ram"
    doAssert execCmd("test " & ram & " -ef " & shared & " && test $(stat -c %u:%a " & ram & ") = 0:444") == 0
    api("restore", %*{"pod": src})
    # Even root cannot write the backing through the jail mount.
    doAssert execCmd("pid=$(systemctl show -p MainPID --value pasiv-" & primary & ".service)\n" &
      "file=/proc/$pid/root/state/ram\n" &
      "test $file -ef " & shared & " && ! (exec 3>>$file) 2>/dev/null && " &
      """awk -v ino=$(stat -c %i $file) '$5 == ino && $2 == "rw-p" {found=1} END {exit !found}' /proc/$pid/maps""") == 0
    exec(primary, "echo changed > /tmp/marker")
    destroy(src)
    api("restore", %*{"pod": dst})
    doAssert exec(mainVm(dst), "cat /tmp/marker") == "original\n"
    destroy(dst)

  echo "Copy live RAM and route uplinks across both backends"
  block:
    let src = createPod(%*{"uplink": true})
    api("create", %*{"kind": "vm", "spec": {"pod": src, "backend": "cloud-hypervisor"}})
    api("start", %*{"pod": src})
    for n in vmIds(src):
      exec(n, "dd if=/dev/urandom of=/tmp/marker bs=1M count=2 && sha256sum /tmp/marker > /tmp/hash")
    api("checkpoint", %*{"pod": src})
    let dst = api("copy", %*{"pod": src})["pod"].str
    let address = network(src)[0].str
    doAssert address != network(dst)[0].str
    for n in vmIds(src):
      awaitOnline(n)
      exec(n, "rm /tmp/marker")
    api("restore", %*{"pod": dst})
    for n in vmIds(dst):
      awaitOnline(n)
      exec(n, "sha256sum -c /tmp/hash")
    exec(mainVm(dst), "test -e /tmp/marker && ping -c1 -W5 " & address)
    destroy(src)
    destroy(dst)

if existsEnv("PASIV_FAULTS"):
  let config = %*{"uplink": true, "args": ["sleep", "3600"]}
  inject "storage.ready":
    expectError("create", %*{"kind": "vm", "spec": config})
  let source = createPod(config)
  proc failure(op, point: string) =
    inject point:
      expectError(op, %*{"pod": source})

  for point in startPoints:
    failure("start", point)
    doAssert state(source) == "stopped"
  api("start", %*{"pod": source})
  inject "unit.started":
    expectError("create", %*{"kind": "vm", "spec": {"pod": source}})
  doAssert pod(source)["vms"].len == 1
  exec(mainVm(source), "true")
  if hostMiB >= 2048:
    awaitOnline(mainVm(source))
    failure("checkpoint", "snapshot.offline")
    awaitOnline(mainVm(source))
  exec(mainVm(source), "touch /tmp/original")
  api("checkpoint", %*{"pod": source})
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
    api("start", %*{"pod": source})
  destroy(source)
  echo "fault points passed"
  crashTests()
echo "passed"

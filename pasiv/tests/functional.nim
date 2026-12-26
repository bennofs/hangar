## Run tests/run.sh root@TEST_HOST quick on a dedicated test host.
## Use full for image, ID exhaustion, checkpoint and fault scenarios.
## Each example owns its resources. Follow the first two before using the
## shorthand in support.nim (createVm, exec, destroy) in later examples.
import std/[os, osproc, strutils]
import support

# client.nim adds version and namespace to each CBOR request.
template example(title: string, body: untyped) =
  block:
    echo title
    body

proc testIdPool()
if existsEnv("PASIV_TEST_IDS"):
  testIdPool()
  quit(0)

# First requests

example "Create a VM and inspect its resource":
  let machine = api("create", %*{"kind": "vm", "spec": {}})
  let vmId = machine["vm"]
  let vmDir = storage / runtimeId(vmId.str)
  doAssert fileExists(store / "catalog.db")
  doAssert fileExists(vmDir / "disk")
  doAssert machine["status"]["state"] == %"stopped"
  doAssert machine["spec"]["uplink"] == %"none"
  doAssert machine["spec"]["links"] == newJObject()
  doAssert machine["spec"]["memory_mib"] == %0
  doAssert machine["status"]["memory_mib"].kind == JNull
  expectError("sync", %*{"vm": vmId})
  doAssert machine["spec"]["nested"] == %false
  doAssert machine["spec"]["interfaces"] == %2
  doAssert machine["spec"]["mode"] == %"linux"
  doAssert not machine["spec"].hasKey("checkpoint")
  doAssert machine["status"]["applied_generation"] == %1
  doAssert machine["status"]["errors"] == newJObject()
  doAssert machine["status"]["disk"].kind == JNull
  doAssert machine["spec"]["volumes"]["root"]["id"].str.len > 0
  doAssert machine["generation"] == %1
  doAssert not machine["status"]["running"].bval

  doAssert machine in api("get", %*{"kind": "namespace", "id": ""})["vms"]
  doAssert api("get", %*{"kind": "vm", "id": vmId}) == machine
  deleteVm(vmId.str)
  doAssert not dirExists(vmDir)

example "Boot a blank disk into the tools initrd and run a command":
  let machine = api("create", %*{"kind": "vm", "spec": {}})
  let resourceId = machine["vm"]
  api("start", %*{"vm": resourceId, "initrd": true})

  for port in [1024, 1026, 1028]:
    expectError("vsock", %*{"vm": resourceId, "port": port})
  let stream = session(resourceId.str, %*{"Run":{"tty":false,"args":["sh", "-c", "printf hello"]}})
  doAssert bytes(stream.receive()["Data"]) == "hello"
  doAssert stream.receive()["Exit"] == %0
  stream.close()

  exec(resourceId.str, """
    set -e
    test -x /bin/nix
    if mountpoint -q /mnt; then exit 1; fi
  """)
  api("stop", %*{"vm": resourceId})
  api("delete", %*{"kind": "vm", "id": resourceId})

example "Read host capacity and namespace usage":
  let resources = api("get", %*{"kind": "namespace", "id": ""})
  doAssert resources["global"]["cpus"].getInt > 0
  doAssert resources["global"]["memory_mib"].getBiggestInt > 0
  let usage = api("metrics")
  doAssert usage["vms"].getInt == resources["vms"].len

# Watch changes and bind a VM ID

example "Watch the VM through an update":
  let machine = api("create", %*{"kind": "vm", "spec": {}})
  let vmId = machine["vm"]
  let watch = request("get", %*{"kind":"vm", "id":vmId, "watch":true})
  doAssert watch.receive() == machine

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
  doAssert vm(vmId.str) == updated
  deleteVm(vmId.str)

example "Keep a VM ID reserved until cleanup is complete":
  inNamespace "binding-tutorial":
    let id = createVm()
    let watch = request("get", %*{"kind":"vm", "id":id, "watch":true})
    defer: watch.close()
    let machine = watch.receive().check()
    let binding = %*{"client":"routes", "vm":id, "incarnation":machine["incarnation"]}
    # Install routes only after bind succeeds for the VM we observed.
    api("bind", binding)
    deleteVm(id)
    doAssert watch.receive() == %*{"vm":id, "deleted":true}

    # After a disconnect, list_bindings also finds IDs whose VMs are gone.
    let client = %*{"client":"routes"}
    doAssert api("list_bindings", client) ==
      %*[{"vm":id, "incarnation":machine["incarnation"]}]
    # Remove the routes before allowing Pasiv to reuse the ID.
    api("unbind", binding)
    doAssert api("list_bindings", client).len == 0

# CPU scheduling and nested virtualization

example "Change CPU scheduling through the VM spec":
  let id = createVm()
  let initial = vm(id)
  doAssert initial["spec"]["cpu_weight"] == %100
  doAssert not initial["status"].hasKey("cpu_weight")
  let watch = request("get", %*{"kind":"vm", "id":id, "watch":true})
  defer: watch.close()
  doAssert watch.receive() == initial
  var current = initial
  for weight in [0, 10000, 100]:
    let spec = current["spec"].copy()
    spec["cpu_weight"] = %weight
    let generation = current["generation"].getInt
    current = updateVm(id, generation, spec)
    doAssert current["spec"] == spec
    doAssert current["generation"] == %(generation + 1)
    doAssert watch.receive() == current
  expectError("update", %*{"kind":"vm","id":id,"generation":1,"spec":initial["spec"]})
  for weight in [ -1, 10001 ]:
    expectError("update", %*{"kind":"vm","id":id,"generation":current["generation"],
      "spec":{"cpu_weight":weight}})
  doAssert vm(id) == current
  deleteVm(id)

when defined(amd64):
  example "Control nested KVM per VM on both backends":
    var available = false
    for vendor in ["intel", "amd"]:
      let path = "/sys/module/kvm_" & vendor & "/parameters/nested"
      if fileExists(path) and readFile(path).strip in ["Y", "1"]:
        available = true
    for backend in ["firecracker", "cloud-hypervisor"]:
      let id = createVm(%*{"backend": backend})
      api("start", %*{"vm": id, "initrd": true})
      exec(id, "test ! -e /dev/kvm && ! grep -qwE 'vmx|svm' /proc/cpuinfo")
      api("stop", %*{"vm": id})
      let machine = vm(id)
      let spec = machine["spec"].copy()
      spec["nested"] = %true
      let updated = updateVm(id, machine["generation"].getInt, spec)
      doAssert updated["spec"]["nested"] == %true
      if available:
        api("start", %*{"vm": id, "initrd": true})
        exec(id, "test -c /dev/kvm && grep -qwE 'vmx|svm' /proc/cpuinfo")
        api("stop", %*{"vm": id})
      else:
        expectError("start", %*{"vm": id, "initrd": true})
      deleteVm(id)

# Extensions and named records

example "Protect VM extension data across updates, copies and replacement":
  let extensions = %*{"app/theme/v1": {"palette": [true, nil, 7]}, "other/tag": "blue"}
  let spec = %*{"extensions": extensions}
  expectError("create", %*{"kind": "vm", "spec": spec, "allowed_extensions": ["app"]})
  let machine = api("create", %*{"kind": "vm", "spec": spec, "allowed_extensions": ["app", "other"]})
  let id = machine["vm"].str
  let target = id
  let source = api("copy", %*{"vm": target})
  doAssert source["spec"]["extensions"] == extensions
  expectError("update", %*{"kind": "vm", "id": id, "generation": 1, "spec": {}})
  doAssert vm(id) == machine
  updateVm(id, 1, spec)
  let changed = %*{"extensions": {"app/theme/v1": 2, "other/tag": "blue"}}
  api("update", %*{"kind": "vm", "id": id, "generation": 2, "spec": changed, "allowed_extensions": ["app"]})
  let replaceFields = %*{"vm": target, "from": source["vm"], "if_hash": api("hash", %*{"vm": target})["hash"]}
  expectError("replace", replaceFields)
  doAssert vm(id)["spec"]["extensions"] == changed["extensions"]
  replaceFields["allowed_extensions"] = %*["app"]
  api("replace", replaceFields)
  doAssert vm(id)["spec"]["extensions"] == extensions
  deleteVm(source["vm"].str)
  api("delete", %*{"kind": "vm", "id": target})

example "Save and look up named metadata":
  let record = api("create", %*{
    "kind": "metadata", "allowed_extensions": ["app"],
    "spec": {"extension": "app/v1", "name": "theme", "owner": "global", "data": "dark"}
  })
  let found = api("get_by_name", %*{"extension": "app/v1", "name": "theme"})
  doAssert found == record
  expectError("delete", %*{"kind": "metadata", "id": record["metadata"], "allowed_extensions": ["app/v1"]})
  expectError("update", %*{"kind": "metadata", "id": record["metadata"], "generation": 1, "spec": record["spec"]})
  doAssert api("get_by_name", %*{"extension": "app/v1", "name": "theme"}) == record
  api("delete", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": record["metadata"]})

# Watch concurrency and catch-up

example "Follow the same VM from hundreds of independent clients":
  inNamespace "watch-fanout":
    let id = createVm()
    let initial = vm(id)
    var streams: seq[Socket]
    for i in 0..<320:
      let stream = if i < 300:
          request("get", %*{"kind":"vm","id":id,"watch":true})
        else:
          request("get", %*{"kind":"namespace","id":"","watch":true})
      let snapshot = stream.receive()
      if i < 300: doAssert snapshot == initial
      else: doAssert snapshot["vms"] == %*[initial]
      streams.add stream
    # Incomplete handshakes must leave the catalog available too.
    var idle: seq[Socket]
    for i in 0..<150: idle.add connect()
    let updated = updateVm(id, 1, %*{"cpu_weight":250})
    doAssert vm(id) == updated
    for s in idle: s.close()
    for s in streams: doAssert s.receive() == updated
    deleteVm(id)
    for s in streams:
      doAssert s.receive() == %*{"vm":id,"deleted":true}
      s.close()

example "Catch up after pausing a namespace watch":
  inNamespace "paused-watch":
    let watch = request("get", %*{"kind":"namespace","id":"","watch":true})
    defer: watch.close()
    discard watch.receive()
    # Leave the socket unread while publishing more than its send buffer.
    let spec = %*{"extension":"app","owner":"global","data":repeat("x", 256 * 1024)}
    let key = api("create", %*{"kind":"metadata","allowed_extensions":["app"],"spec":spec})["metadata"]
    var latest: JsonNode
    for generation in 1..8:
      spec["data"] = %(repeat("x", 256 * 1024) & $generation)
      latest = api("update", %*{"kind":"metadata","id":key,"generation":generation,
        "allowed_extensions":["app"],"spec":spec})
    doAssert api("get", %*{"kind":"metadata","id":key}) == latest
    # Intermediate versions can be skipped. The last committed version must arrive.
    var seen = 0
    while seen < 9:
      let next = watch.receive()
      doAssert next["metadata"] == key and next["generation"].getInt > seen
      seen = next["generation"].getInt
      if seen == 9: doAssert next == latest
    api("delete", %*{"kind":"metadata","id":key,"allowed_extensions":["app"]})
    doAssert watch.receive() == %*{"metadata":key,"deleted":true}

# Image defaults and process streams

example "Tools and disk boots honor the configured memory target":
  expectError("create", %*{"kind": "vm", "spec": {"memory_mib": 512, "balloon_mib": 512}})
  if hostMiB() >= 1024:
    for backend in ["firecracker", "cloud-hypervisor"]:
      let id = createVm(%*{"backend": backend})
      let spec = %*{"backend": backend, "memory_mib": 768}
      updateVm(id, 1, spec)
      api("start", %*{"vm": id, "initrd": true})
      doAssert api("sync", %*{"vm": id}) == newJObject()
      eventually status(id)["memory_mib"] == %768
      api("stop", %*{"vm": id})
      prepare(id)
      api("start", %*{"vm": id, "exec": true})
      eventually status(id)["memory_mib"] == %768
      spec["memory_mib"] = %512
      if backend == "firecracker":
        let changed = updateVm(id, 2, spec)
        let actual = changed["status"]["memory_mib"].getBiggestInt
        doAssert actual in 512..768
        spec["memory_mib"] = %0
        updateVm(id, 3, spec)
        awaitOnline(id)
        eventually status(id)["memory_mib"] == %hostMiB()
      else:
        expectError("update", %*{"kind": "vm", "id": id, "generation": 2, "spec": spec})
      destroy(id)

example "Reuse tools templates across RAM targets with the same NIC count":
  if hostMiB() >= 1024:
    let templates = storage / "templates"
    let marker = templates / "firecracker-plain-tools-2nic" / "hash"
    let id = createVm()
    api("start", %*{"vm": id, "initrd": true})
    let built = getLastModificationTime(marker)
    api("stop", %*{"vm": id})
    for count in [10, 2, 10]:
      updateVm(id, vm(id)["generation"].getInt, %*{"interfaces": count, "memory_mib": 768})
      api("start", %*{"vm": id, "initrd": true})
      eventually status(id)["memory_mib"] == %768
      doAssert getLastModificationTime(marker) == built
      doAssert fileExists(templates / ("firecracker-plain-tools-" & $count & "nic") / "hash")
      api("stop", %*{"vm": id})
    deleteVm(id)

example "Watch the guest inflate and release its balloon":
  for backend in ["firecracker", "cloud-hypervisor"]:
    let id = createVm(%*{"backend": backend, "balloon_mib": 32})
    doAssert status(id)["balloon_mib"].kind == JNull
    api("start", %*{"vm": id, "initrd": true})
    exec(id, "grep -q '^..1' /sys/bus/virtio/drivers/virtio_balloon/virtio*/features")
    eventually status(id)["balloon_mib"] == %32
    doAssert status(id)["oom"] == %false
    for target in [64, 0]:
      let machine = vm(id)
      let spec = machine["spec"].copy()
      spec["balloon_mib"] = %target
      let updated = updateVm(id, machine["generation"].getInt, spec)
      doAssert updated["spec"]["balloon_mib"] == %target
      eventually status(id)["balloon_mib"] == %target
      doAssert vm(id)["generation"] == updated["generation"]
    api("stop", %*{"vm": id})
    doAssert status(id)["balloon_mib"].kind == JNull
    deleteVm(id)

example "Reuse the pre-disk checkpoint and keep late module loading available":
  for backend in ["firecracker", "cloud-hypervisor"]:
    let id = createVm(%*{"backend": backend})
    prepare(id)
    api("start", %*{"vm": id})
    let transport = if backend == "firecracker": "virtio_mmio" else: "virtio_pci"
    exec(id, "test -d /sys/module/" & transport)
    exec(id, """
      set -e
      test -d /sys/class/net/eth1
      test ! -d /sys/class/net/eth2
      test "$(cat /sys/bus/virtio/drivers_autoprobe)" = 1
      test -e /sys/module/lifecycle/parameters/fork_seed
      for driver in ext4 virtio_blk virtio_net virtio_balloon virtio_mem xfs btrfs overlay wireguard extrofs erofs dm_mod loop \
          nft_compat xt_pkttype xt_conntrack xt_tcpudp ipt_rpfilter ip6t_rpfilter; do
        test -d /sys/module/$driver
      done
      # No distribution modprobe or udev. The kernel requests rtnl-link-dummy.
      test ! -d /sys/module/dummy
      ip link add dev late0 type dummy
      test -d /sys/module/dummy
      ip link add dev wg0 type wireguard
      test -d /sys/class/net/wg0
      test -d /sys/module/wireguard
      # Exercise kernel requests, aliases and dependencies outside the boot list.
      test ! -d /sys/module/ifb
      ip link add dev late1 type ifb
      test -d /sys/module/ifb
      /run/modprobe fs-autofs
      /run/modprobe fs-squashfs
      /run/modprobe virtiofs
      /run/modprobe nft_masq
      /run/modprobe dm-crypt
      for driver in autofs4 squashfs virtiofs fuse nft_masq nf_nat dm_crypt; do
        test -d /sys/module/$driver
      done
      /run/modprobe fs-btrfs
      grep -qw btrfs /proc/filesystems
      echo updated >/marker
    """)
    eventually status(id)["memory_mib"] == %hostMiB()
    let boot = exec(id, "cat /proc/sys/kernel/random/boot_id")
    let fixed = if backend == "firecracker": "" else: "-" & $hostMiB() & "mib"
    let slot = storage / "templates" / (backend & "-plain-linux-2nic" & fixed)
    let backing = slot / "state" / (if backend == "firecracker": "ram" else: "memory-ranges")
    let before = getFileInfo(backing).id
    api("stop", %*{"vm": id})
    api("start", %*{"vm": id, "exec": true})
    doAssert getFileInfo(backing).id == before
    doAssert exec(id, "cat /marker") == "updated\n"
    doAssert exec(id, "cat /proc/sys/kernel/random/boot_id") != boot
    destroy(id)

example "Run image PID 1 with a separate infrastructure agent":
  for backend in ["firecracker", "cloud-hypervisor"]:
    let id = createVm(%*{"backend":backend, "mode":"linux", "tty":true,
                         "init_args":["one argument", "two"]})
    prepare(id, """
cat >/mnt/.pasiv-init <<'INIT'
#!/bin/sh
export PATH=/bin
trap 'poweroff -f' USR2
/run/pasiv-agent </dev/null &
while ! test -e /run/pasiv-start; do sleep 0.01; done
if test "$$:$#:$1:$2:$PASIV_TTY" != "1:2:one argument:two:1"; then
  echo "incorrect init arguments" >/run/pasiv-ready
else
  echo ok >/run/pasiv-ready
fi
if test "$PASIV_EXEC" = 0; then echo 17 >/run/pasiv-exit; fi
while :; do sleep 0.1; done
INIT
chmod +x /mnt/.pasiv-init
""")
    api("start", %*{"vm":id,"exec":true})
    expectError("exec", %*{"vm":id,"args":["true"],"main":false})
    for port in [1024, 1026]:
      expectError("vsock", %*{"vm":id,"port":port})
    api("sync", %*{"vm":id})
    if existsEnv("PASIV_SNAPSHOTS"):
      api("checkpoint", %*{"vm":id})
      api("stop", %*{"vm":id})
      api("restore", %*{"vm":id})
      api("sync", %*{"vm":id})
      api("discard", %*{"vm":id})
    api("stop", %*{"vm":id})
    api("start", %*{"vm":id})
    eventually state(id) == "stopped"
    doAssert status(id)["exit"][0] == %17
    deleteVm(id)

example "Cancel a boot stuck waiting for image readiness":
  let id = createVm(%*{"mode":"linux"})
  prepare(id, """
cat >/mnt/.pasiv-init <<'INIT'
#!/bin/sh
export PATH=/bin
/run/pasiv-agent </dev/null &
while ! test -e /run/pasiv-start; do sleep 0.01; done
# Signal the test through the reserved boot area before the ext4 superblock.
printf waiting | dd of=/dev/vda conv=fsync
while :; do sleep 1; done
INIT
chmod +x /mnt/.pasiv-init
""")
  let pending = request("start", %*{"vm":id})
  proc waiting(): bool =
    let disk = open(storage / runtimeId(id) / "disk")
    defer: disk.close()
    var marker = newString(7)
    disk.readBuffer(addr marker[0], marker.len) == marker.len and marker == "waiting"
  eventually waiting()
  doAssert state(id) == "starting"
  killAndWait(id)
  doAssert pending.receive().hasKey("error")
  pending.close()
  api("start", %*{"vm":id, "initrd":true})
  destroy(id)

example "Prepare a disk and boot its default command":
  let id = createVm()
  # prepare installs BusyBox and runs this script against the mounted disk.
  prepare(id, "echo 'exit 13' >/mnt/default")
  api("start", %*{"vm": id})
  eventually state(id) == "stopped"
  doAssert status(id)["exit"][0] == %13
  deleteVm(id)

example "Skip the default command for one boot and run a main workload":
  let id = createVm()
  prepare(id, "echo 'exit 13' >/mnt/default")
  api("start", %*{"vm": id, "exec": true})
  let job = session(id, %*{"Main":{"tty":false, "args":["sh", "-c", "echo started; exit 23"]}})
  doAssert job.receive()["Attached"] == %false
  doAssert bytes(job.receive()["Data"]) == "started\n"
  doAssert job.receive()["Exit"] == %23
  job.close()
  eventually state(id) == "stopped"
  doAssert status(id)["exit"][0] == %23
  doAssert "started" in bytes(api("serial", %*{"vm": id})["data"])
  doAssert api("metrics", %*{"vm": id})["disk_bytes"].getBiggestInt > 0
  api("start", %*{"vm": id})
  eventually state(id) == "stopped"
  doAssert status(id)["exit"][0] == %13
  deleteVm(id)

example "Pipe bytes and EOF to a command":
  let id = createVm()
  api("start", %*{"vm": id, "initrd": true})
  let s = connect()
  var buf: string
  buf.encodeSession(id, %*{"Run":{"tty":false,"args":["cat"]}})
  buf.encodeDataFrame("\0\n\255")
  buf.encode(%"Eof")
  s.send(buf)
  doAssert s.receive()["Data"].str == "\0\n\255"
  doAssert s.receive()["Exit"] == %0
  s.close()
  api("stop", %*{"vm": id})
  deleteVm(id)

example "Detach and reconnect to a main terminal":
  let tty = createVm()
  proc attach(first = false) =
    let s = if first: session(tty, %*{"Main":{"args":["sh"], "tty":true}})
            else: session(tty, %"Attach")
    defer: s.close()
    doAssert s.receive()["Attached"].bval
    var buf: string
    buf.encodeDataFrame("echo tty-ok\n")
    s.send(buf)
    while not s.receive().hasKey("Data"): discard
    s.send(%"Detach")
    while s.receive() != %"Detached": discard
  api("start", %*{"vm": tty, "initrd": true})
  attach(true)
  if existsEnv("PASIV_RESTART"):
    doAssert execCmd("systemctl restart " & quoteShell(getEnv("PASIV_TEST_UNIT","pasiv.service"))) == 0
    sleep(1000)
  attach()
  destroy(tty)

example "Attach to a supervisor for commands and state changes":
  let id = createVm()
  let session = attach(id)
  # The current state comes first, then every change in order.
  let first = session.event()
  doAssert first == %*{"event":"state","seq":first["seq"],"state":"stopped"}
  # The session is bound to its VM. Commands name neither VM nor namespace.
  session.expectError("start", %*{"vm":id,"initrd":true})
  session.call("start", %*{"initrd":true})
  doAssert session.event()["state"] == %"starting"
  let running = session.event()
  doAssert running["state"] == %"running"
  doAssert running["seq"].getInt == first["seq"].getInt + 2
  session.expectError("export") # Raw streams need their own connection.

  # Commands queue in order instead of failing while the VM is busy.
  let queued = [session.submit("pause"), session.submit("resume"), session.submit("sync")]
  for command in queued: discard session.reply(command).check()
  doAssert session.event()["state"] == %"paused"
  doAssert session.event()["state"] == %"running"

  # Any number of clients can attach. Other connections change the VM too.
  let observer = attach(id)
  doAssert observer.event()["state"] == %"running"
  api("pause", %*{"vm":id})
  for s in [session, observer]: doAssert s.event()["state"] == %"paused"
  session.call("resume")
  # Closing a session leaves the guest running.
  session.close()
  doAssert observer.event()["state"] == %"running"
  exec(id, "true")

  # Kill through the session or the broker. Both report the same reason.
  doAssert observer.call("kill")["status"]["state"] == %"stopped"
  doAssert observer.await("stopped") == %*{"reason":"killed"}
  observer.call("start", %*{"initrd":true})
  api("kill", %*{"vm":id})
  observer.await("running")
  doAssert observer.await("stopped") == %*{"reason":"killed"}
  observer.call("start", %*{"initrd":true})
  observer.call("stop")
  observer.await("running")
  doAssert observer.await("stopped") == %*{"reason":"requested"}

  # A kill also interrupts commands and cancels those that still wait.
  let start = observer.submit("start", %*{"initrd":true})
  let pause = observer.submit("pause")
  discard observer.reply(observer.submit("kill")).check()
  doAssert observer.reply(pause).hasKey("error")
  discard observer.reply(start)
  doAssert state(id) == "stopped"
  observer.close()
  deleteVm(id)

# Copies and storage

proc change(id: string, fields: JsonNode) =
  let current = vm(id)
  let spec = current["spec"]
  for key, value in fields: spec[key] = value
  updateVm(id, current["generation"].getInt, spec)

example "Resize backing storage without starting a supervisor":
  let id = createVm(%*{"volumes":{"root":{"size_bytes":4096}}})
  let original = vm(id)["spec"]["volumes"]["root"]["id"]
  expectError("update", %*{"kind":"vm","id":id,"generation":1,
    "spec":{"volumes":{"root":{"id":"different"}}}})
  for generation in 1..8:
    api("update", %*{"kind":"vm","id":id,"generation":generation,
      "spec":{"volumes":{"root":{"size_bytes":4096 * (generation + 1)}}}})
  doAssert status(id)["applied_generation"] == %9
  doAssert vm(id)["spec"]["volumes"]["root"]["id"] == original
  doAssert getFileSize(storage / runtimeId(id) / "disk") == 4096 * 9
  deleteVm(id)

example "Clone only owned volumes and recheck disk permissions for copies":
  let owner = createVm(%*{"volumes":{"root":{},"logs":{"size_bytes":8388608}}})
  let reader = createVm()
  let volumes = vm(owner)["spec"]["volumes"]
  volumes["logs"]["share"] = newJObject()
  volumes["logs"]["share"][reader] = %"ro"
  volumes["root"]["share"] = newJObject()
  volumes["root"]["share"][reader] = %"rw"
  change(owner, %*{"volumes":volumes})
  let external = %*{"volume":"logs","vm":owner}
  let local = %*{"volume":"root"}
  let fixture = storage / runtimeId(owner) / "volume-logs"
  let file = open(fixture, fmReadWriteExisting)
  file.write("volume contents")
  file.close()
  let fields = %*{"vm":owner,"source":{"volume":"logs"},"destination":local,
    "source_offset":0,"destination_offset":4096,"length":4096}
  api("clone_range", fields)
  let disk = open(storage / runtimeId(owner) / "disk")
  disk.setFilePos(4096)
  var contents = newString(15)
  doAssert disk.readChars(contents) == contents.len
  doAssert contents == "volume contents"
  disk.close()
  fields["vm"] = %reader
  fields["source"] = external
  expectError("clone_range", fields)
  fields["destination"] = %*{"volume":"root","vm":owner}
  expectError("clone_range", fields)
  fields["source"] = local
  expectError("clone_range", fields)
  change(reader, %*{"disk":external})
  let revoke = vm(owner)
  revoke["spec"]["volumes"]["logs"].delete("share")
  expectError("update", %*{"kind":"vm","id":owner,"generation":revoke["generation"],"spec":revoke["spec"]})
  expectError("delete", %*{"kind":"vm","id":owner})
  let clone = api("copy", %*{"vm":reader})["vm"].str
  doAssert vm(owner)["spec"]["volumes"]["logs"]["share"][clone] == %"ro"
  doAssert vm(owner)["spec"]["volumes"]["root"]["share"][clone] == %"rw"
  doAssert vm(clone)["spec"]["disk"] == vm(reader)["spec"]["disk"]
  expectError("start", %*{"vm":clone,"initrd":true})
  deleteVm(clone)
  deleteVm(reader)
  doAssert not vm(owner)["spec"]["volumes"]["logs"].hasKey("share")
  deleteVm(owner)

example "Resize live disk views independently and protect mapped PMEM on both backends":
  for backend in ["firecracker", "cloud-hypervisor"]:
    let owner = createVm(%*{"volumes":{"root":{},"data":{"size_bytes":67108864}}})
    let id = createVm(%*{"backend":backend,"pmems":1})
    let volumes = vm(owner)["spec"]["volumes"]
    volumes["data"]["share"] = newJObject()
    volumes["data"]["share"][id] = %"rw"
    change(owner, %*{"volumes":volumes})
    let external = %*{"volume":"data","vm":owner}
    change(id, %*{"disk":external})
    api("start", %*{"vm":id,"initrd":true})
    let disk = status(id)["disk"]
    doAssert disk["state"] == %"attached" and disk["reference"] == external
    doAssert disk["access"] == %"rw" and disk["size_bytes"] == %67108864
    eventually exec(id, "cat /sys/block/vda/size").strip == "131072"
    let wrong = vm(id)
    wrong["spec"]["disk"] = %*{"volume":"root"}
    expectError("update", %*{"kind":"vm","id":id,"generation":wrong["generation"],"spec":wrong["spec"]})
    # Quiesce I/O and shrink the filesystem first. This disk is blank.
    let before = vm(owner)
    volumes["data"]["size_bytes"] = %33554432
    let smaller = before["spec"].copy()
    smaller["volumes"] = volumes
    let request = %*{"kind":"vm","id":owner,"generation":before["generation"],"spec":smaller}
    expectError("update", request)
    doAssert vm(owner) == before
    let path = storage / runtimeId(owner) / "volume-data"
    doAssert getFileSize(path) == 67108864
    api("pause", %*{"vm":id})
    expectError("update", request)
    api("resume", %*{"vm":id})
    let view = external.copy()
    view["size_bytes"] = %33554432
    change(id, %*{"disk":view})
    eventually exec(id, "cat /sys/block/vda/size").strip == "65536"
    doAssert getFileSize(path) == 67108864
    change(owner, %*{"volumes":volumes})
    doAssert getFileSize(path) == 33554432
    volumes["data"]["size_bytes"] = %67108864
    change(owner, %*{"volumes":volumes})
    doAssert status(id)["disk"]["size_bytes"] == %33554432
    change(id, %*{"disk":external})
    eventually exec(id, "cat /sys/block/vda/size").strip == "131072"
    change(id, %*{"disk":view})
    eventually exec(id, "cat /sys/block/vda/size").strip == "65536"
    volumes["data"]["size_bytes"] = %33554432
    change(owner, %*{"volumes":volumes})
    expectError("delete", %*{"kind":"vm","id":owner})
    if existsEnv("PASIV_SNAPSHOTS"):
      api("checkpoint", %*{"vm":id})
      api("stop", %*{"vm":id})
      api("restore", %*{"vm":id})
      eventually exec(id, "cat /sys/block/vda/size").strip == "65536"
      api("discard", %*{"vm":id})
    api("stop", %*{"vm":id})
    volumes["data"]["size_bytes"] = %67108864
    change(owner, %*{"volumes":volumes})
    expectError("start", %*{"vm":id,"initrd":true})
    volumes["data"]["size_bytes"] = %33554432
    change(owner, %*{"volumes":volumes})
    change(id, %*{"disk":{"volume":"root"}})
    api("start", %*{"vm":id,"initrd":true})
    let bad = vm(id)
    bad["spec"]["pmem_links"]["0"] = %*{"vm":owner,"volume":"data","size_bytes":16777216}
    expectError("update", %*{"kind":"vm","id":id,"generation":bad["generation"],"spec":bad["spec"]})
    change(id, %*{"pmem_links":{"0":view}})
    eventually exec(id, "cat /sys/block/pmem*/size 2>/dev/null || true").contains("65536")
    let attached = vm(id)
    let pmem = attached["status"]["pmem_links"]["0"]
    doAssert pmem["state"] == %"attached" and pmem["size_bytes"] == %33554432
    attached["spec"]["pmem_links"]["0"] = %*{"volume":"root"}
    expectError("update", %*{"kind":"vm","id":id,"generation":attached["generation"],"spec":attached["spec"]})
    volumes["data"]["size_bytes"] = %67108864
    change(owner, %*{"volumes":volumes})
    expectError("checkpoint", %*{"vm":id})
    doAssert state(id) == "running"
    # The unexposed tail can be removed while the mapping stays in use.
    volumes["data"]["size_bytes"] = %33554432
    change(owner, %*{"volumes":volumes})
    let current = vm(owner)
    current["spec"]["volumes"]["data"]["size_bytes"] = %16777216
    let shrink = %*{"kind":"vm","id":owner,"generation":current["generation"],"spec":current["spec"]}
    expectError("update", shrink)
    api("pause", %*{"vm":id})
    expectError("update", shrink)
    expectError("delete", %*{"kind":"vm","id":owner})
    api("resume", %*{"vm":id})
    change(id, %*{"pmem_links":{}})
    updateVm(owner, shrink["generation"].getInt, shrink["spec"])
    deleteVm(owner)
    destroy(id)

example "Find a PMEM device by its PCI address":
  # Kernel names such as pmem0 follow probe order. Equal volumes are told apart
  # by the address in the VM status.
  for backend in ["firecracker", "cloud-hypervisor"]:
    let id = createVm(%*{"backend":backend,"interfaces":0,"pmems":3,"volumes":{
      "root":{"size_bytes":8388608},"a":{"size_bytes":16777216},
      "b":{"size_bytes":16777216},"c":{"size_bytes":16777216}},
      "pmem_links":{"0":{"volume":"b"},"1":{"volume":"a"}}})
    api("start", %*{"vm":id,"initrd":true})
    proc check(slot, volume: string) =
      let link = status(id)["pmem_links"][slot]
      doAssert link["state"] == %"attached"
      let pci = link["pci"].getStr
      doAssert pci.len > 0
      eventually exec(id, "ls -l /sys/block").contains("/" & pci & "/")
      exec(id, "dev=$(ls -l /sys/block | sed -n 's|.*/" & pci & "/.*/||p'); printf " &
        volume & slot & " | dd of=/dev/$dev conv=fsync")
      doAssert readFile(storage / runtimeId(id) / ("volume-" & volume)).startsWith(volume & slot)
    check("0", "b")
    check("1", "a")
    # A device attached while the VM runs reports its address too.
    change(id, %*{"pmem_links":{"1":{"volume":"a"},"2":{"volume":"c"}}})
    check("2", "c")
    check("1", "a")
    api("stop", %*{"vm":id})
    deleteVm(id)

example "Freeze a template and start a writable copy":
  let id = createVm()
  prepare(id, "echo 'exit 13' >/mnt/default")
  change(id, %*{"frozen": true})
  let clone = api("copy", %*{"vm": id})["vm"].str
  deleteVm(id)
  doAssert not vm(clone)["spec"]["frozen"].bval
  api("start", %*{"vm": clone})
  eventually state(clone) == "stopped"
  deleteVm(clone)

example "Replace a stopped VM if its content hash still matches":
  let target = createVm()
  let source = api("copy", %*{"vm": target})["vm"].str
  let baseline = api("hash", %*{"vm": source})["hash"]
  let targetId = vm(target)["spec"]["volumes"]["root"]["id"]
  doAssert targetId != vm(source)["spec"]["volumes"]["root"]["id"]
  updateVm(source, 1, %*{"interfaces": 3})
  let replaced = api("replace", %*{"vm": target, "from": source, "if_hash": baseline})
  doAssert replaced["vm"] == %target
  doAssert replaced["spec"]["interfaces"] == %3
  doAssert replaced["spec"]["volumes"]["root"]["id"] == targetId
  doAssert api("hash", %*{"vm": target}) == api("hash", %*{"vm": source})
  deleteVm(source)
  deleteVm(target)

example "Stream a sparse disk export":
  let id = createVm()
  let machine = vm(id)
  doAssert machine["spec"]["exportable"].bval
  let stream = request("export", %*{"vm": machine["vm"]})
  doAssert stream.receive() == %*{"type": "begin", "vm": machine}
  let disk = stream.receive()
  doAssert disk["type"].str == "file" and disk["path"].str == "disk"
  doAssert disk["size"].getBiggestInt > 0
  doAssert stream.receive() == %*{"type": "end_file"}
  doAssert stream.receive() == %*{"type": "done"}
  stream.close()
  deleteVm(id)

example "Copy a VM with metadata-only export and override the copy":
  let source = createVm(%*{"exportable": false})
  let clone = api("copy", %*{"vm": source})["vm"].str
  let machine = vm(clone)
  doAssert machine["spec"]["exportable"] == %false
  let stream = request("export", %*{"vm": machine["vm"]})
  doAssert stream.receive() == %*{"type": "begin", "vm": machine}
  doAssert stream.receive() == %*{"type": "done"}
  stream.close()
  let spec = machine["spec"].copy()
  spec["exportable"] = %true
  updateVm(machine["vm"].str, machine["generation"].getInt, spec)
  doAssert vm(clone)["spec"]["exportable"].bval
  doAssert vm(source)["spec"]["exportable"] == %false
  deleteVm(clone)
  deleteVm(source)

# Independent VMs and reciprocal links

example "Reconcile exact reciprocal links across namespaces":
  let a = createVm(%*{"interfaces":4})
  let other = "peer-" & a
  var b: string
  inNamespace other:
    b = createVm(%*{"interfaces":3})
    api("start", %*{"vm": b, "initrd": true})
    exec(b, "ip link set eth2 up; ip addr add 192.0.2.2/24 dev eth2")
  let links = %*{"1":{"vm":b, "interface":2}}
  change(a, %*{"links":links})
  let clone = api("copy", %*{"vm":a})
  doAssert clone["spec"]["links"] == newJObject()
  deleteVm(clone["vm"].str)
  api("start", %*{"vm":a, "initrd":true})
  exec(a, "ip link set eth1 up; ip addr add 192.0.2.1/24 dev eth1")
  let ping = "ping -c1 -W1 192.0.2.2"
  exec(a, "! " & ping)
  inNamespace other:
    change(b, %*{"links":{"2":{"vm":a,"interface":3}}})
  exec(a, "! " & ping)
  inNamespace other:
    change(b, %*{"links":{"2":{"vm":a,"interface":1}}})
  eventually "1 packets received" in exec(a, ping & " || true")
  proc peerIndex(): string =
    let (output, code) = execCmdEx("ip -n pz" & runtimeId(a) & " -j link show peer1")
    doAssert code == 0, output
    $parseJson(output)[0]["ifindex"]
  let before = peerIndex()
  change(a, %*{"links":{"1":{"vm":b,"interface":2},"3":{"vm":"missing","interface":1}}})
  doAssert peerIndex() == before
  exec(a, ping)
  inNamespace other:
    killAndWait(b)
  exec(a, "! " & ping)
  inNamespace other:
    api("start", %*{"vm":b,"initrd":true})
    exec(b, "ip link set eth2 up; ip addr add 192.0.2.2/24 dev eth2")
  eventually "1 packets received" in exec(a, ping & " || true")
  inNamespace other:
    destroy(b)
  doAssert vm(a)["spec"]["links"]["1"] == links["1"]
  exec(a, "! " & ping)
  destroy(a)

example "Translate independent VLANs on eth0 and preserve guest tags on direct links":
  let a = createVm()
  let b = createVm(%*{"backend":"cloud-hypervisor"})
  change(a, %*{"links":{"0.12":{"vm":b,"interface":1,"vlan":47},
                       "0.13":{"vm":b,"interface":1,"vlan":48}}})
  change(b, %*{"links":{"1.47":{"vm":a,"interface":0,"vlan":12},
                       "1.48":{"vm":a,"interface":0,"vlan":13}}})
  for id in [a, b]:
    api("start", %*{"vm":id,"initrd":true})
  proc vlan(id, parent, tag, address: string) =
    let dev = parent & "." & tag
    exec(id, "set -e; ip link add link " & parent & " name " & dev &
      " type vlan id " & tag & "; ip link set " & dev & " up; ip addr add " & address & "/24 dev " & dev)
  exec(b, "ip link set eth1 up")
  vlan(a, "eth0", "12", "192.0.2.1")
  vlan(a, "eth0", "13", "198.51.100.1")
  vlan(b, "eth1", "47", "192.0.2.2")
  vlan(b, "eth1", "48", "198.51.100.2")
  let first = "ping -c1 -W1 192.0.2.2"
  let second = "ping -c1 -W1 198.51.100.2"
  exec(a, first)
  exec(a, second)
  change(b, %*{"links":{"1.47":{"vm":a,"interface":0,"vlan":13},
                       "1.48":{"vm":a,"interface":0,"vlan":13}}})
  exec(a, "! " & first)
  exec(a, second)
  exec(a, "ip link del eth0.12; ip link del eth0.13")
  change(a, %*{"uplink":"outbound","links":{"1":{"vm":b,"interface":1}}})
  change(b, %*{"links":{"1":{"vm":a,"interface":1}}})
  exec(a, "ip link set eth1 up")
  vlan(a, "eth1", "47", "192.0.2.1")
  exec(a, first)
  destroy(a)
  destroy(b)

example "Copy a VM into another namespace":
  let source = createVm()
  let destination = "other-" & source
  let copy = api("copy", %*{"vm": source, "to_namespace": destination})
  inNamespace destination:
    doAssert vm(copy["vm"].str) == copy
    deleteVm(copy["vm"].str)
  deleteVm(source)

proc network(id: string): JsonNode = status(id)["network"]

example "Use a peer DHCP server on eth0 and switch to host networking":
  let p = createVm()
  let client = p
  prepare(p, """
    echo 'ip route > /run/boot-routes; exec sleep 3600' >/mnt/default
  """)
  let router = createVm(%*{"backend": "cloud-hypervisor"})
  prepare(router, """
    cat >/mnt/dhcp.conf <<'EOF'
interface eth1
start 192.0.2.10
end 192.0.2.10
max_leases 1
lease_file /run/leases
pidfile /run/dhcp.pid
option subnet 255.255.255.0
option router 192.0.2.1
option dns 192.0.2.1
EOF
    echo 'ip addr add 192.0.2.1/24 dev eth1; ip link set eth1 up; exec udhcpd -f /dhcp.conf' >/mnt/default
  """)
  let links = %*{"0":{"vm":router,"interface":1}}
  change(router, %*{"links":{"1":{"vm":client,"interface":0}}})
  change(client, %*{"links":links})
  api("start", %*{"vm":router})
  api("start", %*{"vm": p, "initrd": true})
  let checkLease = "ip addr show eth0 | grep -q 192.0.2.10/24 && ip route | grep -q 'default via 192.0.2.1' && grep -q 192.0.2.1 /etc/resolv.conf && ping -c1 -W2 192.0.2.1"
  exec(client, checkLease)
  change(p, %*{"links":{}})
  exec(client, "! ip addr show eth0 | grep -q 192.0.2.10")
  change(client, %*{"uplink":"outbound"})
  expectError("update", %*{"kind":"vm","id":p,"generation":vm(p)["generation"],
    "spec":{"uplink":"shared","links":links}})
  exec(client, "ip addr show eth0 | grep -q " & network(p)[0].str)
  change(client, %*{"uplink":"none","links":links})
  eventually "192.0.2.10" in exec(client, "ip addr show eth0")
  exec(client, checkLease)

  # An image's default command must see the peer route on its first run.
  api("stop", %*{"vm": p})
  change(router, %*{"uplink":"outbound"})
  api("start", %*{"vm": p})
  eventually "default via 192.0.2.1" in exec(client, "cat /run/boot-routes 2>/dev/null || true")
  exec(client, checkLease)
  destroy(p)
  destroy(router)

example "Connect and disconnect a running VM without rebooting":
  let peer = createVm(%*{"uplink": "shared"})
  let addresses = network(peer)
  let p = createVm()
  let id = p
  api("start", %*{"vm": peer, "initrd": true})
  api("start", %*{"vm": p, "initrd": true})
  let boot = exec(id, "cat /proc/sys/kernel/random/boot_id")
  # Host setup must preserve guest IPv6 policy for later addresses and peer links.
  let dad = "/proc/sys/net/ipv6/conf/eth0/accept_dad"
  let delay = "/proc/sys/net/ipv6/conf/eth0/router_solicitation_delay"
  exec(id, "echo 2 > " & dad & " && echo 3 > " & delay)
  for online in ["outbound","none","shared"]:
    let updated = updateVm(id, vm(id)["generation"].getInt, %*{"uplink": online})
    doAssert updated["status"]["running"].bval
    doAssert updated["spec"]["uplink"].str == online
    doAssert updated == vm(id)
    exec(id, "grep -qx 2 " & dad & " && grep -qx 3 " & delay)
    if online != "none":
      doAssert network(p).len == 4
      exec(id, "! ping -c1 -W1 " & addresses[0].str & " && ping6 -c3 -W2 " & addresses[2].str)
    else:
      doAssert network(p).kind == JNull
      exec(id, "! ping -c1 -W1 " & addresses[0].str & " && ! ping6 -c1 -W1 " & addresses[2].str)
    doAssert exec(id, "cat /proc/sys/kernel/random/boot_id") == boot
  destroy(p)
  destroy(peer)

# Boot images and checkpoints

if existsEnv("PASIV_IMAGES"):
  for mode in ["linux", "uefi", "windows"]:
    when not defined(amd64):
      if mode == "windows": continue
    example "Boot the installed image with " & mode:
      let p = createVm(%*{"mode": mode, "backend": "cloud-hypervisor", "uplink": "shared"})
      let image = getEnv(if mode == "linux": "SYSTEMD_IMAGE" else: "UEFI_IMAGE")
      let disk = storage / runtimeId(p) / "disk"
      # Test fixtures are trusted raw images. Never mount a VM disk here.
      doAssert execCmd("dd if=" & quoteShell(image) & " of=" & disk & " conv=notrunc bs=1M status=none") == 0
      api("start", %*{"vm": p})
      if mode == "linux":
        api("sync", %*{"vm":p}) # The systemd proof service publishes readiness.
      else:
        expectError("sync", %*{"vm": p})
        let ip = network(p)[0].str
        let expected =
          if mode == "windows": "TPM 2"
          elif existsEnv("PASIV_TEST_SUBNETS"): "172.29.80.2/29"
          else: ip
        let probe = "curl --max-time 1 -fs http://" & ip & "/ | grep -q " & quoteShell(expected)
        eventually execCmd(probe) == 0
        let machine = vm(p)
        let spec = machine["spec"].copy()
        spec["uplink"] = %"none"
        let offline = updateVm(p, machine["generation"].getInt, spec)
        doAssert execCmd(probe) != 0
        spec["uplink"] = %"outbound"
        updateVm(p, offline["generation"].getInt, spec)
        eventually execCmd(probe) == 0
      api("stop", %*{"vm": p})
      deleteVm(p)

if existsEnv("PASIV_SNAPSHOTS"):
  example "Restore all owned volumes and leave revoked grants private":
    let id = createVm(%*{"volumes":{"root":{},"old":{"size_bytes":8388608}}})
    let other = createVm()
    let volumes = vm(id)["spec"]["volumes"]
    volumes["old"]["share"] = newJObject()
    volumes["old"]["share"][other] = %"rw"
    change(id, %*{"volumes":volumes})
    api("start", %*{"vm":id,"initrd":true})
    api("checkpoint", %*{"vm":id})
    api("stop", %*{"vm":id})
    change(other, %*{"disk":{"vm":id,"volume":"old"}})
    api("start", %*{"vm":other,"initrd":true})
    expectError("restore", %*{"vm":id})
    let clone = api("copy", %*{"vm":id})["vm"].str
    api("restore", %*{"vm":clone})
    destroy(clone)
    destroy(other)
    change(id, %*{"volumes":{"root":{},"new":{"size_bytes":4194304}}})
    api("restore", %*{"vm":id})
    let restored = vm(id)["spec"]["volumes"]
    doAssert not restored.hasKey("new")
    doAssert restored["old"]["size_bytes"] == %8388608
    doAssert not restored["old"].hasKey("share")
    destroy(id)

  example "Roll back only explicitly selected volumes":
    let id = createVm(%*{"volumes":{"root":{},"cache":{"size_bytes":8388608},"data":{"size_bytes":8388608}}})
    api("start", %*{"vm":id,"initrd":true})
    expectError("checkpoint", %*{"vm":id,"volumes":[{"volume":"missing"}]})
    let dir = storage / runtimeId(id)
    api("checkpoint", %*{"vm":id,"kind":"disk","volumes":[{"volume":"root"},{"volume":"data"}]})
    let disk = status(id)["checkpoints"][0]
    let slot = dir / ("checkpoint-" & disk["id"].str)
    doAssert fileExists(slot / "disk") and fileExists(slot / "volume-data")
    doAssert not fileExists(slot / "volume-cache")
    # Keep the unmounted boot disk and cache, but save RAM and data.
    exec(id, "touch /tmp/saved")
    api("checkpoint", %*{"vm":id,"volumes":[{"volume":"data"}]})
    let saved = status(id)["checkpoints"][1]
    doAssert saved["volumes"] == %*[{"volume":"data"}]
    let full = dir / ("checkpoint-" & saved["id"].str)
    doAssert not fileExists(full / "disk") and not fileExists(full / "volume-cache")
    doAssert fileExists(full / "volume-data")
    exec(id, "rm /tmp/saved; printf new | dd of=/dev/vda conv=fsync")
    killAndWait(id)
    for name in ["cache", "data"]:
      let f = open(dir / ("volume-" & name), fmReadWriteExisting)
      f.write("new")
      f.close()
    api("restore", %*{"vm":id})
    exec(id, "test -e /tmp/saved && test $(head -c3 /dev/vda) = new")
    doAssert readFile(dir / "volume-cache").startsWith("new")
    doAssert not readFile(dir / "volume-data").startsWith("new")
    destroy(id)

  example "Restore selected imports privately and leave the owner untouched":
    let owner = createVm(%*{"volumes":{"root":{"size_bytes":8388608},"data":{"size_bytes":8388608}}})
    let id = createVm(%*{"pmems":1})
    let owned = vm(owner)["spec"]["volumes"]
    for name in ["root", "data"]:
      owned[name]["share"] = newJObject()
      owned[name]["share"][id] = %"rw"
    change(owner, %*{"volumes":owned})
    change(id, %*{"disk":{"vm":owner,"volume":"root"},"pmem_links":{"0":{"vm":owner,"volume":"data"}}})
    api("start", %*{"vm":id,"initrd":true})
    exec(id, "printf old | dd of=/dev/vda conv=fsync")
    expectError("checkpoint", %*{"vm":id,"volumes":[{"vm":owner,"volume":"missing"}]})
    api("checkpoint", %*{"vm":id,"volumes":[]})
    let empty = status(id)["checkpoints"][0]
    doAssert empty["volumes"].len == 0
    doAssert not fileExists(storage / runtimeId(id) / ("checkpoint-" & empty["id"].str) / "disk")
    api("checkpoint", %*{"vm":id,"volumes":[{"vm":owner,"volume":"root"},{"vm":owner,"volume":"data"}]})
    exec(id, "printf new | dd of=/dev/vda conv=fsync")
    killAndWait(id)
    api("restore", %*{"vm":id})
    let spec = vm(id)["spec"]
    for reference in [spec["disk"], spec["pmem_links"]["0"]]:
      doAssert not reference.hasKey("vm")
      doAssert spec["volumes"].hasKey(reference["volume"].str)
    exec(id, "test $(head -c3 /dev/vda) = old")
    doAssert readFile(storage / runtimeId(owner) / "disk").startsWith("new")
    destroy(id)
    deleteVm(owner)

  example "Save a running guest and resume it with a new memory target":
    let id = createVm(%*{"memory_mib": 512})
    prepare(id)
    api("start", %*{"vm": id})
    eventually status(id)["memory_mib"] == %512
    exec(id, "echo saved >/tmp/message")
    api("pause", %*{"vm": id})
    doAssert state(id) == "paused"
    let stream = request("checkpoint", %*{"vm":id})
    doAssert stream.receive().check() == %*{"type":"captured"}
    doAssert state(id) == "paused"
    api("resume", %*{"vm":id})
    updateVm(id, 1, %*{"memory_mib":0})
    let done = stream.receive().check()
    stream.close()
    doAssert done["type"] == %"done" and done["vm"]["status"]["checkpoints"].elems[^1]["kind"] == %"full"
    doAssert vm(id)["spec"]["memory_mib"] == %0 and state(id) == "running"
    exec(id, "rm /tmp/message")
    api("stop", %*{"vm": id})
    api("restore", %*{"vm": id})
    awaitOnline(id)
    doAssert exec(id, "cat /tmp/message") == "saved\n"
    api("discard", %*{"vm": id})
    destroy(id)

  example "Notify a guest FIFO with optional user data on full restore":
    let id = createVm()
    api("start", %*{"vm": id, "initrd": true})
    exec(id, "mkfifo /run/pasiv-restore; sh -c 'cat /run/pasiv-restore > /tmp/restored' >/dev/null 2>&1 &")
    eventually exec(id, "test -p /run/pasiv-restore && echo ok").strip == "ok"
    api("checkpoint", %*{"vm": id})
    killAndWait(id)
    expectError("restore", %*{"vm": id, "data": repeat("x", 4097)})
    api("restore", %*{"vm": id, "data": "task-payload"})
    eventually exec(id, "cat /tmp/restored 2>/dev/null || true") == "task-payload"
    killAndWait(id)
    api("restore", %*{"vm": id})
    eventually exec(id, "test -f /tmp/restored && wc -c < /tmp/restored").strip == "0"
    api("discard", %*{"vm": id, "kind": "ram"})
    expectError("restore", %*{"vm": id, "data": "disk-only"})
    destroy(id)

  example "Reset a sandbox to its checkpoint for one short task after another":
    # A reset replaces the VMM and rewinds the VM but keeps its namespaces,
    # cgroup and network. It never writes to the catalog.
    let owner = createVm(%*{"volumes":{"root":{},"a":{"size_bytes":8388608},"b":{"size_bytes":8388608},"other":{"size_bytes":8388608}}})
    let id = createVm(%*{"interfaces":0,"pmems":1})
    let shared = vm(owner)["spec"]["volumes"]
    for name in ["a", "b", "other"]:
      shared[name]["share"] = newJObject()
      shared[name]["share"][id] = %"ro"
      let f = open(storage / runtimeId(owner) / ("volume-" & name), fmReadWriteExisting)
      f.write(name)
      f.close()
    change(owner, %*{"volumes":shared})
    let a = %*{"vm":owner,"volume":"a"}
    let b = %*{"vm":owner,"volume":"b"}
    change(id, %*{"pmem_links":{"0":a}})
    api("start", %*{"vm":id,"initrd":true})
    exec(id, "printf saved | tee /tmp/marker | dd of=/dev/vda conv=fsync")
    expectError("reset", %*{"vm":id})
    api("checkpoint", %*{"vm":id})
    killAndWait(id)

    # List every volume that a reset may map in place of the slot's own.
    expectError("update", %*{"kind":"vm","id":id,"generation":vm(id)["generation"],
      "spec":{"reset":{"0":[{"volume":"root"}]}}})
    change(id, %*{"reset":{"0":[b]}})
    expectError("start", %*{"vm":id})
    expectError("restore", %*{"vm":id})

    let session = attach(id)
    doAssert session.event()["state"] == %"stopped"
    # Optionally set up the sandbox ahead of the first task.
    session.call("reset", %*{"prepare":true})
    doAssert session.await("ready").kind == JNull
    doAssert state(id) == "running"
    let sandbox = execCmdEx("systemctl show -p MainPID,InvocationID pasiv-" & runtimeId(id)).output
    let before = vm(id)
    for volume in [a, b, b, a]:
      session.call("reset", %*{"pmem_links":{"0":volume}})
      doAssert session.event()["state"] == %"running"
      # Each guest finds the checkpoint's RAM and disk and its own volume.
      doAssert exec(id, "cat /tmp/marker; head -c5 /dev/vda; head -c1 /dev/pmem0") ==
        "savedsaved" & volume["volume"].str
      exec(id, "rm /tmp/marker; printf dirty | dd of=/dev/vda conv=fsync")
      try: exec(id, "reboot -f")
      except IOError, OSError: discard
      let event = session.event()
      doAssert event["state"] == %"ready"
      doAssert event["ended"] == %*{"reason":"exited","status":0}
    doAssert vm(id)["generation"] == before["generation"]
    doAssert execCmdEx("systemctl show -p MainPID,InvocationID pasiv-" & runtimeId(id)).output == sandbox

    # A bad request leaves the running task alone. A good one ends it.
    session.call("reset")
    session.expectError("reset", %*{"pmem_links":{"0":{"vm":owner,"volume":"other"}}})
    session.expectError("reset", %*{"pmem_links":{"1":b}})
    session.expectError("checkpoint")
    session.expectError("pause")
    doAssert exec(id, "head -c1 /dev/pmem0") == "a"
    session.call("reset", %*{"data":"payload","reseed":true})
    doAssert session.await("ready") == %*{"reason":"reset"}
    session.await("running")

    # The owner cannot take away a volume that a reset could still map.
    let current = vm(owner)
    let smaller = current["spec"].copy()
    smaller["volumes"]["b"]["size_bytes"] = %4194304
    let gone = current["spec"].copy()
    gone["volumes"].delete("b")
    let revoked = current["spec"].copy()
    revoked["volumes"]["b"].delete("share")
    for spec in [smaller, gone, revoked]:
      expectError("update", %*{"kind":"vm","id":owner,"generation":current["generation"],"spec":spec})
    expectError("delete", %*{"kind":"vm","id":owner})

    # A VMM that crashes takes its sandbox with it. The next reset rebuilds it.
    doAssert execCmd("pkill -SEGV -P $(systemctl show -p MainPID --value pasiv-" & runtimeId(id) & ")") == 0
    let crash = session.await("stopped")
    doAssert crash["reason"] == %"crashed" and crash["status"].getInt != 0
    session.call("reset")
    doAssert exec(id, "head -c5 /dev/vda") == "saved"
    session.call("stop")
    doAssert session.await("stopped") == %*{"reason":"requested"}
    session.close()
    change(id, %*{"reset":nil})
    api("restore", %*{"vm":id})
    destroy(id)
    deleteVm(owner)

  example "Branch from either of two committed checkpoints by ID":
    let src = createVm()
    expectError("restore", %*{"vm": src})
    expectError("checkpoint", %*{"vm": src})
    api("start", %*{"vm": src, "initrd": true})
    expectError("export", %*{"vm": src})
    let plain = api("copy", %*{"vm": src})
    doAssert plain["status"]["checkpoints"].len == 0
    deleteVm(plain["vm"].str)
    exec(src, "echo first > /tmp/marker")
    let first = api("checkpoint", %*{"vm": src})["status"]["checkpoints"].elems[^1]["id"]
    exec(src, "echo second > /tmp/marker; printf old | dd of=/dev/vda conv=fsync")
    let second = api("checkpoint", %*{"vm": src})["status"]["checkpoints"].elems[^1]["id"]
    doAssert first != second
    exec(src, "printf new | dd of=/dev/vda conv=fsync; rm /tmp/marker")
    let dst = api("copy", %*{"vm": src})["vm"].str
    doAssert state(dst) == "stopped" and status(dst)["checkpoints"].elems[^1]["kind"] == %"full"
    doAssert status(dst)["checkpoints"] == status(src)["checkpoints"]
    # A running copy does not pause or sync the guest. Use a checkpoint
    # to recover a consistent point in time across all files.
    api("discard", %*{"vm": src})
    doAssert status(src)["checkpoints"].len == 0
    exec(src, "test ! -e /tmp/marker")
    destroy(src)
    let stream = request("export", %*{"vm": dst})
    let begin = stream.receive().check()
    doAssert begin["type"].str == "begin" and begin["vm"] == vm(dst)
    # Leave the checkpoint unread while starting the same VM.
    api("start", %*{"vm": dst, "initrd": true})
    stream.close()
    exec(dst, "test ! -e /tmp/marker && test $(head -c3 /dev/vda) = new")
    api("stop", %*{"vm": dst})
    api("restore", %*{"vm":dst, "checkpoint":first})
    exec(dst, "test $(cat /tmp/marker) = first")
    killAndWait(dst)
    api("discard", %*{"vm":dst, "checkpoint":first, "kind":"ram"})
    doAssert status(dst)["checkpoints"][0]["kind"] == %"disk"
    doAssert status(dst)["checkpoints"].elems[^1]["id"] == second
    api("discard", %*{"vm":dst, "checkpoint":first})
    expectError("restore", %*{"vm":dst, "checkpoint":first})
    expectError("discard", %*{"vm":dst, "checkpoint":first})
    expectError("discard", %*{"vm":dst, "checkpoint":newJNull()})
    doAssert status(dst)["checkpoints"].len == 1
    # Omitting the ID restores the newest remaining capture.
    for i in 1..2:
      api("restore", %*{"vm": dst})
      exec(dst, "test $(cat /tmp/marker) = second && test $(head -c3 /dev/vda) = old")
      exec(dst, "printf xxx | dd of=/dev/vda conv=fsync; rm /tmp/marker")
      killAndWait(dst)
    api("discard", %*{"vm": dst})
    expectError("restore", %*{"vm": dst})
    deleteVm(dst)

  example "Keep a paused guest paused through publication on either backend":
    for backend in ["firecracker","cloud-hypervisor"]:
      let id = createVm(%*{"backend":backend})
      api("start", %*{"vm":id,"initrd":true})
      exec(id, "touch /tmp/saved")
      api("pause", %*{"vm":id})
      api("checkpoint", %*{"vm":id})
      doAssert state(id) == "paused"
      killAndWait(id)
      api("restore", %*{"vm":id})
      exec(id, "test -e /tmp/saved")
      api("discard", %*{"vm":id,"kind":"ram"})
      doAssert status(id)["checkpoints"].elems[^1]["kind"] == %"disk"
      api("discard", %*{"vm":id,"kind":"ram"})
      doAssert status(id)["checkpoints"].elems[^1]["kind"] == %"disk"
      api("checkpoint", %*{"vm":id,"kind":"disk"})
      doAssert status(id)["checkpoints"].elems[^1]["kind"] == %"disk"
      api("discard", %*{"vm":id,"kind":"all"})
      api("discard", %*{"vm":id,"kind":"ram"})
      doAssert status(id)["checkpoints"].len == 0
      expectError("checkpoint", %*{"vm":id,"kind":"none"})
      destroy(id)

  example "Firecracker restores use read-only RAM with private guest writes":
    let src = createVm()
    api("start", %*{"vm": src, "initrd": true})
    exec(src, "echo original > /tmp/marker")
    api("checkpoint", %*{"vm": src})
    killAndWait(src)
    let dst = api("copy", %*{"vm": src})["vm"].str
    let checkpoint = "checkpoint-" & status(src)["checkpoints"].elems[^1]["id"].str
    let ram = storage / runtimeId(src) / checkpoint / "state/ram"
    let copied = storage / runtimeId(dst) / checkpoint / "state/ram"
    doAssert execCmd("test ! " & ram & " -ef " & copied & " && test $(stat -c %u:%a " & ram & ") = 0:444") == 0
    api("restore", %*{"vm": src})
    # Even root cannot write the backing through the jail mount.
    doAssert execCmd("pid=$(systemctl show -p MainPID --value pasiv-" & runtimeId(src) & ".service)\n" &
      "file=/proc/$pid/root/state/ram\n" &
      "test $file -ef " & ram & " && ! (exec 3>>$file) 2>/dev/null && " &
      """awk -v ino=$(stat -c %i $file) '$5 == ino && $2 == "rw-p" {found=1} END {exit !found}' /proc/$pid/maps""") == 0
    exec(src, "echo changed > /tmp/marker")
    destroy(src)
    api("restore", %*{"vm": dst})
    doAssert exec(dst, "cat /tmp/marker") == "original\n"
    destroy(dst)

  example "Copy live RAM and route uplinks across both backends":
    for backend in ["firecracker","cloud-hypervisor"]:
      let src = createVm(%*{"backend":backend,"uplink":"shared"})
      api("start", %*{"vm":src,"initrd":true})
      exec(src, "dd if=/dev/urandom of=/tmp/marker bs=1M count=2 && sha256sum /tmp/marker >/tmp/hash")
      api("checkpoint", %*{"vm":src})
      let dst = api("copy", %*{"vm":src})["vm"].str
      doAssert network(src)[0] != network(dst)[0]
      exec(src, "rm /tmp/marker")
      api("restore", %*{"vm":dst})
      let readMac = "cat /sys/class/net/eth0/address"
      let mac = exec(dst, readMac).strip().replace(":", "")
      doAssert mac == "02" & align(dst, 10, '0')
      doAssert mac != exec(src, readMac).strip().replace(":", "")
      exec(dst, "sha256sum -c /tmp/hash && ping6 -c1 -W5 " & network(src)[2].str)
      # Exercise both private writes to the original snapshot and fresh RAM
      # backed by sparse holes. The next checkpoint must capture both.
      exec(dst, "dd if=/dev/zero of=/tmp/marker bs=4K count=1 conv=notrunc && " &
        "dd if=/dev/urandom of=/tmp/fresh bs=1M count=32 && " &
        "sha256sum /tmp/marker /tmp/fresh >/tmp/hash")
      api("checkpoint", %*{"vm":dst})
      killAndWait(dst)
      api("restore", %*{"vm":dst})
      exec(dst, "sha256sum -c /tmp/hash")
      destroy(src)
      destroy(dst)

# Validation, conflicts and recovery

example "Reject invalid namespaces and resource selectors":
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
  expectError("create", %*{"kind":"vm","spec":{"uplink":true}})
  expectError("create", %*{"kind": "vm", "watch": true, "spec": {}})
  for invalid in [%*{"mode":"systemd"}, %*{"mode":"container"}, %*{"mode": "initrd"}, %*{"mode": "exec"}, %*{"args": ["sh"]}, %*{"stop_on_exit": true}]:
    expectError("create", %*{"kind": "vm", "spec": invalid})

example "Reject conflicting boot options and duplicate main workloads":
  let id = createVm()
  expectError("start", %*{"vm": id, "initrd": true, "exec": true})
  api("start", %*{"vm": id, "initrd": true})
  expectError("exec", %*{"vm": id, "args": ["true"]})
  let job = session(id, %*{"Main":{"tty":false, "args":["sleep", "60"]}})
  doAssert job.receive().hasKey("Attached")
  let duplicate = session(id, %*{"Main":{"args":["true"], "tty":false}})
  doAssert duplicate.receive().hasKey("Error")
  duplicate.close()
  job.close()
  expectError("stop", %*{"vm": id, "timeout": 30})
  destroy(id)

example "Reject stale generations, unknown destinations and frozen starts":
  let machine = api("create", %*{"kind": "vm", "spec": {}})
  let resourceId = machine["vm"]
  let frozen = %*{"frozen": true, "links": {}}
  expectError("update", %*{"kind": "vm", "id": resourceId, "spec": frozen})
  expectError("update", %*{"kind": "vm", "id": resourceId, "generation": 2, "spec": frozen})
  let spec = machine["spec"]
  spec["vm"] = %"other"
  expectError("update", %*{"kind": "vm", "id": machine["vm"], "generation": 1, "spec": spec})
  expectError("get", %*{"kind": "vm", "id": resourceId, "fresh": true})
  expectError("copy", %*{"vm": resourceId, "frozen": true})
  expectError("copy", %*{"vm": resourceId, "fresh": true})
  api("update", %*{"kind": "vm", "id": resourceId, "generation": 1, "spec": frozen})
  expectError("start", %*{"vm": resourceId})
  api("delete", %*{"kind": "vm", "id": resourceId})
  expectError("get", %*{"kind": "vm", "id": machine["vm"]})

example "Copy CPU weight and reject replacement after a concurrent edit":
  let target = createVm(%*{"cpu_weight":250})
  let source = api("copy", %*{"vm": target})["vm"].str
  let baseline = api("hash", %*{"vm": source})["hash"]
  doAssert vm(source)["spec"]["cpu_weight"] == %250
  updateVm(target, 1, %*{"cpu_weight":400})
  expectError("replace", %*{"vm": target, "from": source, "if_hash": baseline})
  doAssert vm(target)["spec"]["cpu_weight"] == %400
  let fresh = api("hash", %*{"vm":target})["hash"]
  api("replace", %*{"vm":target,"from":source,"if_hash":fresh})
  doAssert vm(target)["spec"]["cpu_weight"] == %250
  deleteVm(source)
  deleteVm(target)

example "Validate link endpoints and follow one VM through deletion":
  let id = createVm()
  for links in [%*[], %*{"01":{"vm":"other","interface":0}},
                %*{"10":{"vm":"other","interface":0}}, %*{"1":{"vm":id,"interface":0}}]:
    expectError("update", %*{"kind":"vm","id":id,"generation":1,"spec":{"links":links}})
  let w = request("get", %*{"watch":true,"kind":"vm","id":id})
  doAssert vm(id) == w.receive()
  let updated = updateVm(id, 1, %*{"interfaces":3})
  doAssert w.receive() == updated
  deleteVm(id)
  doAssert w.receive() == %*{"deleted":true,"vm":id}
  w.close()

example "Check metadata ownership, name conflicts and deletion":
  let id = createVm()
  let
    ext = "app/v1"
    name = "test/" & id
    p = createVm()
    owner = %*{"vm": p}
    global = %*{"extension": ext, "name": name, "owner": "global", "data": 0}
    lookup = %*{"extension": ext, "name": name}
    create = %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": global}
    a = api("create", create)
    key = a["metadata"]
    b = api("create", %*{"kind": "metadata", "allowed_extensions": ["other"], "spec": {"extension": "other", "name": name, "owner": owner, "data": 0}})
    other = b["metadata"]
    stream = request("get_by_name", %*{"watch": true, "extension": ext, "name": name})
  doAssert a == stream.receive()
  doAssert a["spec"]["owner"] == %"global"
  doAssert a == api("get_by_name", lookup)
  doAssert b == api("get_by_name", %*{"extension": "other", "name": name})

  # Metadata names are unique within an extension and namespace.
  expectError("get_by_name", %*{"name": name})
  expectError("create", %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"owner": "global", "data": 0}})
  expectError("create", %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": "", "owner": "global", "data": 0}})
  expectError("create", %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": ext, "name": name, "owner": owner, "data": 0}})
  expectError("create", %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": ext, "owner": {"vm": "missing"}, "data": 0}})
  inNamespace "other-" & id:
    expectError("get_by_name", lookup)
    expectError("get", %*{"watch": true, "kind": "metadata", "id": key})
    expectError("delete", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": key})
    expectError("update", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": key, "generation": 1, "spec": global})
    expectError("create", %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": ext, "owner": owner, "data": 0}})
    doAssert api("get", %*{"kind": "namespace", "id": ""})["metadata"] == newJArray()
    let local = api("create", create)
    doAssert local == api("get_by_name", lookup)
    api("delete", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": local["metadata"]})

  # Transfer ownership with the current generation.
  api("update", %*{"kind": "metadata", "allowed_extensions": ["other"], "id": other, "generation": 1, "spec": {"extension": "other", "name": name, "owner": owner, "data": 8}})
  api("update", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": key, "generation": 1, "spec": {"extension": ext, "name": name, "owner": owner, "data": 9}})
  doAssert api("get", %*{"kind": "metadata", "id": key}) == stream.receive()
  doAssert api("get_by_name", lookup)["spec"]["owner"] == owner
  expectError("update", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": key, "generation": 1, "spec": global})
  expectError("update", %*{"extension": ext, "name": name, "generation": 1, "spec": global})
  expectError("update", %*{"generation": 1, "spec": global})
  let updated = api("update", %*{"kind": "metadata", "allowed_extensions": ["other"], "id": other, "generation": 2, "spec": {"extension": "other", "name": name, "owner": "global", "data": 8}})
  doAssert updated["spec"]["data"] == %8

  # Deleting the owner releases the name.
  let ownedSpec = %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": ext, "owner": owner, "data": 0}}
  api("create", ownedSpec)
  let owned = api("create", ownedSpec)
  deleteVm(p)
  expectError("get", %*{"kind": "metadata", "id": owned["metadata"]})
  doAssert stream.receive()["deleted"].bval
  stream.close()
  expectError("get_by_name", lookup)
  doAssert api("get", %*{"kind": "metadata", "id": other})["spec"]["owner"] == %"global"
  api("delete", %*{"kind": "metadata", "allowed_extensions": ["other"], "id": other})
  expectError("delete", %*{"kind": "metadata", "allowed_extensions": ["other"], "id": other})
  let fresh = api("create", %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": ext, "name": name, "owner": {"vm": id}, "data": 0}})
  doAssert fresh["metadata"] != key
  deleteVm(id)
  expectError("get_by_name", lookup)

# Namespace isolation and address allocation

example "Discover only populated namespaces below an owner":
  let owner = "tutorial-" & $getCurrentProcessId()
  let child = owner & "::build"
  let sibling = owner & "-other::build"
  let filter = %*{"prefix":owner}
  inNamespace sibling:
    let unrelated = createVm()
    defer: deleteVm(unrelated)
    inNamespace child:
      let id = createVm()
      doAssert %child in api("list_namespaces")
      doAssert api("list_namespaces", filter) == %*[child]
      # Global metadata keeps the namespace visible after its last VM goes.
      let record = api("create", %*{"kind":"metadata", "allowed_extensions":["app"],
        "spec":{"extension":"app/v1", "owner":"global", "data":"nightly"}})
      deleteVm(id)
      doAssert api("list_namespaces", filter) == %*[child]
      api("delete", %*{"kind":"metadata", "id":record["metadata"], "allowed_extensions":["app"]})
      doAssert api("list_namespaces", filter) == newJArray()
  expectError("list_namespaces", %*{"prefix":" "})

example "Isolate resources and watches while sharing selected uplinks":
  let
    uplink = %*{"uplink": "shared"}
    a = createVm(uplink)
    local = namespace
    other = "other-" & a
    addresses = network(a)
    global = api("get", %*{"kind": "namespace", "id": ""})["global"]
  api("start", %*{"vm": a, "initrd": true})
  inNamespace other:
    let snapshot = api("get", %*{"kind": "namespace", "id": ""})
    doAssert snapshot["vms"] == newJArray()
    doAssert snapshot["global"] == global
    doAssert api("metrics")["vms"] == %0
    for op in ["get", "metrics", "kill", "serial", "export", "vsock", "update"]:
      let fields = if op in ["get", "update"]: %*{"kind": "vm", "id": a} else: %*{"vm": a}
      if op == "vsock": fields["port"] = %1025
      if op == "update":
        fields["generation"] = %1
        fields["spec"] = uplink
      doAssert "unknown VM" in raw(op, fields)["error"].str, op
    expectError("get", %*{"watch": true, "kind": "vm", "id": a})
    api("create", %*{"kind": "metadata", "allowed_extensions": ["private"], "spec": {"extension": "private", "owner": "global", "data": "other"}})
    for op in ["get", "start", "update", "copy", "checkpoint", "discard", "restore", "kill", "delete"]:
      let fields = if op in ["get", "update", "delete"]: %*{"kind": "vm", "id": a} else: %*{"vm": a}
      if op == "update":
        fields["generation"] = %1
        fields["spec"] = %*{"frozen": false, "links": {}}
      doAssert "unknown VM" in raw(op, fields)["error"].str, op
  doAssert api("get", %*{"kind": "namespace", "id": ""})["global"] == global
  inNamespace other:
    let w = request("get", %*{"kind": "namespace", "id": "", "watch": true})
    doAssert w.receive()["metadata"].len == 1
    var b: string
    inNamespace local:
      change(a, %*{"uplink":"outbound"})
      for invalid in ["", "  ", repeat("x", 256)]:
        expectError("copy", %*{"vm": a, "to_namespace": invalid})
      b = api("copy", %*{"vm": a, "to_namespace": other})["vm"].str
      expectError("get", %*{"kind": "vm", "id": b})
    doAssert w.receive()["vm"] == %b
    # Detaching the uplink preserves the VM ID.
    updateVm(b, 1, %*{"uplink": "none"})
    discard w.receive()
    let back = api("copy", %*{"vm": b, "to_namespace": local})["vm"].str
    expectError("get", %*{"kind": "vm", "id": back})
    inNamespace local:
      deleteVm(back)
    updateVm(b, 2, %*{"uplink": "shared"})
    discard w.receive()
    change(b, %*{"uplink":"outbound"})
    doAssert w.receive()["vm"] == %b
    w.close()
    api("start", %*{"vm": b, "initrd": true})
    exec(b, "! ping -c1 -W1 " & addresses[0].str & " && ! ping6 -c1 -W1 " & addresses[2].str)
    inNamespace local:
      change(a, %*{"uplink":"shared"})
    exec(b, "! ping -c1 -W1 " & addresses[0].str & " && ping6 -c3 -W2 " & addresses[2].str)
    let dest = network(b)
    inNamespace local:
      exec(a, "! ping -c1 -W1 " & dest[0].str & " && ! ping6 -c1 -W1 " & dest[2].str)
    destroy(b)
  let peer = createVm(uplink)
  api("start", %*{"vm": peer, "initrd": true})
  exec(peer, "! ping -c1 -W1 " & addresses[0].str & " && ping6 -c3 -W2 " & addresses[2].str)
  destroy(peer)
  destroy(a)

# Shutdown and recovery

example "Force a shutdown when the main command ignores SIGTERM":
  let p = createVm()
  api("start", %*{"vm": p, "initrd": true})
  let job = session(p, %*{"Main":{"tty":false, "args":["sh", "-c", "trap '' TERM; touch /tmp/ready; exec sleep 3600"]}})
  doAssert job.receive().hasKey("Attached")
  job.close()
  exec(p, "while ! test -e /tmp/ready; do sleep .1; done")
  let pending = request("stop", %*{"vm": p})
  eventually state(p) == "stopping"
  sleep(11000)
  doAssert state(p) == "stopping"
  doAssert status(p)["running"].bval
  api("kill", %*{"vm": p})
  doAssert check(pending.receive())["status"]["state"] == %"stopped"
  pending.close()
  deleteVm(p)

example "Pause, resume, explicitly restart and power off":
  let id = createVm()
  prepare(id)
  api("start", %*{"vm":id,"initrd":true})
  proc bootId(): string = exec(id, "cat /proc/sys/kernel/random/boot_id")
  let first = bootId()
  api("pause", %*{"vm":id})
  expectError("pause", %*{"vm":id})
  expectError("sync", %*{"vm":id})
  api("resume", %*{"vm":id})
  doAssert first == bootId()
  api("restart", %*{"vm":id})
  doAssert status(id)["boot"] == %"linux" and first != bootId()
  let second = bootId()
  try: exec(id, "reboot -f")
  except IOError: discard
  proc restarted(): bool =
    try: result = state(id) == "running" and bootId() != second
    except IOError: discard
  eventually restarted()
  killAndWait(id)
  doAssert state(id) == "stopped"
  deleteVm(id)

# VM ID exhaustion and reuse in a private catalog

proc testIdPool() =
  example "Exhaust the VM ID pool and preserve bindings across restarts and subnet changes":
    doAssert existsEnv("PASIV_TEST_ROOT") and brokerSocket == store / "api.sock"
    proc launch(bits: int): Process =
      removeFile(brokerSocket)
      startProcess(getEnv("PASIV_TEST_BIN"), args = ["--ipv6-subnet", "fd2a:ba5e::/" & $bits],
                   options = {poParentStreams})
    proc ready(): bool =
      try:
        discard api("list_namespaces")
        return true
      except OSError: discard
    template withPool(bits: int, body: untyped) =
      block:
        let daemon = launch(bits)
        defer:
          daemon.terminate()
          discard daemon.waitForExit()
          daemon.close()
        eventually ready()
        body
    var first, record: JsonNode
    var oldWatch: Socket
    withPool(63):
      let a = createVm()
      let b = createVm(%*{"uplink":"shared","links":{"1":{"vm":a,"interface":1}}})
      doAssert a == "0" and b == "1"
      record = api("create", %*{"kind":"metadata","allowed_extensions":["app"],
        "spec":{"extension":"app","owner":{"vm":b},"data":{"vm":b}}})["metadata"]
      expectError("copy", %*{"vm":b})
      doAssert status(b)["network"][2].str == "fd2a:ba5e:0:1:0:ff:fe00:1"
      expectError("create", %*{"kind":"vm","spec":{}})
      # Bind before installing external state. Each client owns one durable hold.
      first = vm(a)["incarnation"]
      for client in ["routes", "policy", "routes"]:
        api("bind", %*{"vm":a, "incarnation":first, "client":client})
      inNamespace "other":
        expectError("bind", %*{"vm":a, "incarnation":first, "client":"routes"})
        api("unbind", %*{"vm":a, "incarnation":first, "client":"routes"})
        doAssert api("list_bindings", %*{"client":"routes"}).len == 0
      deleteVm(a)
      expectError("bind", %*{"vm":a, "incarnation":first, "client":"late"})
      expectError("create", %*{"kind":"vm","spec":{}})
      oldWatch = request("get", %*{"kind":"vm","id":b,"watch":true})
      doAssert oldWatch.receive() == vm(b)
    doAssert oldWatch.recv(1) == ""
    oldWatch.close()
    withPool(63):
      let resynced = request("get", %*{"kind":"vm","id":"1","watch":true})
      doAssert resynced.receive() == vm("1")
      resynced.close()
      doAssert api("list_bindings", %*{"client":"routes"}) ==
        %*[{"vm":"0", "incarnation":first}]
      # After removing the route, release only our own binding.
      for retry in 0..1:
        api("unbind", %*{"vm":"0", "incarnation":first, "client":"routes"})
      doAssert api("list_bindings", %*{"client":"routes"}).len == 0
      expectError("create", %*{"kind":"vm","spec":{}})
    let tooSmall = launch(64)
    doAssert tooSmall.waitForExit(5000) > 0
    tooSmall.close()
    withPool(59):
      doAssert vm("01")["vm"] == %"01"
      doAssert vm("01")["spec"]["links"]["1"]["vm"] == %"00"
      let metadata = api("get", %*{"kind":"metadata","id":record})["spec"]
      doAssert metadata["owner"]["vm"] == %"01"
      doAssert metadata["data"]["vm"] == %"1" # Application data stays opaque.
      doAssert createVm() == "02"
      let spec = vm("01")["spec"]
      spec["volumes"]["root"]["share"] = %*{"02":"ro"}
      updateVm("01", 1, spec)
      doAssert vm("01")["spec"] == spec
      deleteVm("02")
      doAssert not vm("01")["spec"]["volumes"]["root"].hasKey("share")
      # Holding an ID reserves its IPv6 subnet, never its IPv4 address.
      let original = vm("01")
      let hold = %*{"vm":"01", "incarnation":original["incarnation"], "client":"routes"}
      api("bind", hold)
      let detached = updateVm("01", original["generation"].getInt, %*{"uplink":"none"})
      doAssert detached["incarnation"] == original["incarnation"]
      deleteVm("01")
      let next = createVm(%*{"uplink":"shared"})
      doAssert next == "02"
      doAssert status(next)["network"][0] == original["status"]["network"][0]
      deleteVm(next)
      api("unbind", hold)
      doAssert api("list_bindings", %*{"client":"policy"}) ==
        %*[{"vm":"00", "incarnation":first}]
      doAssert %namespace in api("list_namespaces")
    withPool(64):
      expectError("create", %*{"kind":"vm","spec":{}})
      # The last release permits immediate reuse, even with no uplink.
      let old = %*{"vm":"0", "incarnation":first, "client":"policy"}
      api("unbind", old)
      doAssert %namespace notin api("list_namespaces")
      let replacement = createVm()
      doAssert replacement == "0"
      let second = vm(replacement)["incarnation"]
      doAssert second != first
      expectError("bind", old)
      api("bind", %*{"vm":replacement, "incarnation":second, "client":"policy"})
      api("unbind", old) # A delayed retry cannot release the new binding.
      deleteVm(replacement)
      expectError("create", %*{"kind":"vm","spec":{}})
      api("unbind", %*{"vm":replacement, "incarnation":second, "client":"policy"})
      deleteVm(createVm())
      doAssert createVm() == "0"

echo "passed"

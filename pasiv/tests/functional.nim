import std/[os, osproc, strutils]
import support

# client.nim adds version and namespace to each CBOR request.
template example(title: string, body: untyped) =
  block:
    echo title
    body

# First requests

example "Create a VM and inspect its new pod":
  let machine = api("create", %*{"kind": "vm", "spec": {}})
  let vmId = machine["vm"]
  let podId = machine["pod"]
  doAssert machine["spec"]["pod"] == podId
  doAssert machine["spec"]["memory_mib"] == %0
  doAssert machine["status"]["memory_mib"].kind == JNull
  expectError("sync", %*{"vm": vmId})
  doAssert machine["spec"]["nested"] == %false
  doAssert machine["spec"]["interfaces"] == %10
  doAssert machine["spec"]["mode"] == %"container"
  doAssert machine["spec"]["checkpoint"] == %"full"
  doAssert machine["generation"] == %1
  doAssert not machine["status"]["running"].bval

  let pod = api("get", %*{"kind": "pod", "id": podId})
  doAssert pod["vms"] == %*[machine]
  doAssert api("get", %*{"kind": "vm", "id": vmId}) == machine
  api("delete", %*{"kind": "pod", "id": podId})

example "Boot a blank disk into the tools initrd and run a command":
  let machine = api("create", %*{"kind": "vm", "spec": {}})
  let podId = machine["pod"]
  api("start", %*{"pod": podId, "initrd": true})

  let stream = request("exec", %*{
    "vm": machine["vm"], "main": false, "args": ["sh", "-c", "printf hello"]
  })
  doAssert bytes(stream.receive()["Data"]) == "hello"
  doAssert stream.receive()["Exit"] == %0
  stream.close()

  api("stop", %*{"pod": podId})
  api("delete", %*{"kind": "pod", "id": podId})

when defined(amd64):
  example "Control nested KVM per VM on both backends":
    var available = false
    for vendor in ["intel", "amd"]:
      let path = "/sys/module/kvm_" & vendor & "/parameters/nested"
      if fileExists(path) and readFile(path).strip in ["Y", "1"]:
        available = true
    for backend in ["firecracker", "cloud-hypervisor"]:
      let id = createPod(%*{"backend": backend})
      let main = mainVm(id)
      api("start", %*{"pod": id, "initrd": true})
      exec(main, "test ! -e /dev/kvm && ! grep -qwE 'vmx|svm' /proc/cpuinfo")
      api("stop", %*{"pod": id})
      let machine = vm(main)
      let spec = machine["spec"].copy()
      spec["nested"] = %true
      let updated = updateVm(main, machine["generation"].getInt, spec)
      doAssert updated["spec"]["nested"] == %true
      if available:
        api("start", %*{"pod": id, "initrd": true})
        exec(main, "test -c /dev/kvm && grep -qwE 'vmx|svm' /proc/cpuinfo")
        api("stop", %*{"pod": id})
      else:
        expectError("start", %*{"pod": id, "initrd": true})
      deletePod(id)

example "Read host capacity and namespace usage":
  let resources = api("get", %*{"kind": "namespace", "id": ""})
  doAssert resources["global"]["cpus"].getInt > 0
  doAssert resources["global"]["memory_mib"].getBiggestInt > 0
  let usage = api("metrics")
  doAssert usage["pods"].getInt == resources["pods"].len

example "Update a VM and watch its pod":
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

example "Protect VM extension data across updates, copies, moves and replacement":
  let extensions = %*{"app/theme/v1": {"palette": [true, nil, 7]}, "other/tag": "blue"}
  let spec = %*{"extensions": extensions}
  expectError("create", %*{"kind": "vm", "spec": spec, "allowed_extensions": ["app"]})
  let machine = api("create", %*{"kind": "vm", "spec": spec, "allowed_extensions": ["app", "other"]})
  let id = machine["vm"].str
  let target = machine["pod"].str
  let source = api("copy", %*{"pod": target})
  doAssert source["vms"][0]["spec"]["extensions"] == extensions
  expectError("update", %*{"kind": "vm", "id": id, "generation": 1, "spec": {}})
  doAssert vm(id) == machine
  updateVm(id, 1, spec)
  let changed = %*{"extensions": {"app/theme/v1": 2, "other/tag": "blue"}}
  api("update", %*{"kind": "vm", "id": id, "generation": 2, "spec": changed, "allowed_extensions": ["app"]})
  let replaceFields = %*{"pod": target, "from": source["pod"], "if_hash": api("hash", %*{"pod": target})["hash"]}
  expectError("replace", replaceFields)
  doAssert vm(id)["spec"]["extensions"] == changed["extensions"]
  replaceFields["allowed_extensions"] = %*["app"]
  api("replace", replaceFields)
  doAssert vm(id)["spec"]["extensions"] == extensions
  let sidecar = source["vms"][0]["vm"].str
  let moveFields = %*{"kind": "vm", "id": sidecar, "generation": 1, "spec": {"pod": target}}
  expectError("update", moveFields)
  doAssert vm(sidecar)["pod"] == source["pod"]
  moveFields["allowed_extensions"] = %*["app", "other"]
  api("update", moveFields)
  doAssert vm(sidecar)["spec"]["extensions"] == newJObject()
  api("delete", %*{"kind": "pod", "id": target})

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

# Image defaults and process streams

example "Sync explicitly and resize plugged RAM":
  expectError("create", %*{"kind": "vm", "spec": {"memory_mib": 512, "balloon_mib": 512}})
  if hostMiB() >= 1024:
    for backend in ["firecracker", "cloud-hypervisor"]:
      let id = createPod(%*{"backend": backend})
      let main = mainVm(id)
      let spec = %*{"backend": backend, "memory_mib": 768}
      updateVm(main, 1, spec)
      api("start", %*{"pod": id, "initrd": true})
      doAssert api("sync", %*{"vm": main}) == newJObject()
      doAssert status(main)["memory_mib"] == %768
      spec["memory_mib"] = %512
      if backend == "firecracker":
        let changed = updateVm(main, 2, spec)
        let actual = changed["status"]["memory_mib"].getBiggestInt
        doAssert actual in 512..768
        spec["memory_mib"] = %0
        updateVm(main, 3, spec)
        awaitOnline(main)
        eventually status(main)["memory_mib"] == %hostMiB()
      else:
        expectError("update", %*{"kind": "vm", "id": main, "generation": 2, "spec": spec})
      destroy(id)

example "Reuse boot RAM across targets and retain distinct hardware templates":
  if hostMiB() >= 1024:
    let templates = store / "templates"
    let marker = templates / "firecracker-plain-tools-10nic" / "hash"
    let id = createPod()
    let main = mainVm(id)
    api("start", %*{"pod": id, "initrd": true})
    let built = getLastModificationTime(marker)
    api("stop", %*{"pod": id})
    for count in [10, 2, 10]:
      updateVm(main, vm(main)["generation"].getInt, %*{"interfaces": count, "memory_mib": 768})
      api("start", %*{"pod": id, "initrd": true})
      doAssert status(main)["memory_mib"] == %768
      doAssert getLastModificationTime(marker) == built
      doAssert fileExists(templates / ("firecracker-plain-tools-" & $count & "nic") / "hash")
      api("stop", %*{"pod": id})
    deletePod(id)

example "Watch the guest inflate and release its balloon":
  for backend in ["firecracker", "cloud-hypervisor"]:
    let id = createPod(%*{"backend": backend, "balloon_mib": 32})
    let main = mainVm(id)
    doAssert status(main)["balloon_mib"].kind == JNull
    api("start", %*{"pod": id, "initrd": true})
    exec(main, "grep -q '^..1' /sys/bus/virtio/drivers/virtio_balloon/virtio*/features")
    eventually status(main)["balloon_mib"] == %32
    doAssert status(main)["oom"] == %false
    for target in [64, 0]:
      let machine = vm(main)
      let spec = machine["spec"].copy()
      spec["balloon_mib"] = %target
      let updated = updateVm(main, machine["generation"].getInt, spec)
      doAssert updated["spec"]["balloon_mib"] == %target
      eventually status(main)["balloon_mib"] == %target
      doAssert vm(main)["generation"] == updated["generation"]
    api("stop", %*{"pod": id})
    doAssert status(main)["balloon_mib"].kind == JNull
    deletePod(id)

example "Reuse the pre-disk checkpoint and keep late module loading available":
  for backend in ["firecracker", "cloud-hypervisor"]:
    let id = createPod(%*{"backend": backend})
    let main = mainVm(id)
    prepare(id)
    api("start", %*{"pod": id})
    let transport = if backend == "firecracker": "virtio_mmio" else: "virtio_pci"
    exec(main, "test -d /sys/module/" & transport)
    exec(main, """
      set -e
      test -d /sys/class/net/eth9
      for driver in ext4 virtio_blk virtio_net virtio_balloon virtio_mem xfs btrfs overlay wireguard; do
        test -d /sys/module/$driver
      done
      # No distribution modprobe or udev. The kernel requests rtnl-link-dummy.
      test ! -d /sys/module/dummy
      ip link add dev late0 type dummy
      test -d /sys/module/dummy
      # The stock driver cannot mount with Pasiv's lower root cache.
      mkdir /run/layers /run/merged
      mount -t tmpfs tmpfs /run/layers
      mkdir /run/layers/low /run/layers/high
      echo low >/run/layers/low/item
      echo high >/run/layers/high/item
      mount -t overlay -o lowerdir=/run/layers/high:/run/layers/low,lower_root_cache=on overlay /run/merged
      test "$(ls /run/merged)" = item
      test "$(cat /run/merged/item)" = high
      umount /run/merged
      umount /run/layers
      ip link add dev wg0 type wireguard
      test -d /sys/class/net/wg0
      test -d /sys/module/wireguard
      /run/modprobe fs-btrfs
      grep -qw btrfs /proc/filesystems
      echo updated >/marker
    """)
    let boot = exec(main, "cat /proc/sys/kernel/random/boot_id")
    let fixed = if backend == "firecracker": "" else: "-" & $hostMiB() & "mib"
    let slot = store / "templates" / (backend & "-plain-linux-10nic" & fixed)
    let backing = slot / "state" / (if backend == "firecracker": "ram" else: "memory-ranges")
    let before = getFileInfo(backing).id
    api("stop", %*{"pod": id})
    api("start", %*{"pod": id, "exec": true})
    doAssert getFileInfo(backing).id == before
    doAssert exec(main, "cat /marker") == "updated\n"
    doAssert exec(main, "cat /proc/sys/kernel/random/boot_id") != boot
    destroy(id)

example "Prepare a disk and boot its default command":
  let id = createPod()
  let main = mainVm(id)
  # prepare installs BusyBox and runs this script against the mounted disk.
  prepare(id, """echo '{"args": ["/bin/sh","-c","echo container; exit 13"]}' > /mnt/.pasiv.json;""")
  api("start", %*{"pod": id})
  eventually state(id) == "stopped"
  doAssert status(main)["exit"][0] == %13
  deletePod(id)

example "Skip the default command for one boot and run a main workload":
  let id = createPod()
  let main = mainVm(id)
  prepare(id, """echo '{"args": ["/bin/sh","-c","echo container; exit 13"]}' > /mnt/.pasiv.json;""")
  api("start", %*{"pod": id, "exec": true})
  let job = request("exec", %*{"vm": main, "main": true, "args": ["sh", "-c", "echo started; exit 23"]})
  doAssert job.receive()["Attached"] == %false
  doAssert bytes(job.receive()["Data"]) == "started\n"
  doAssert job.receive()["Exit"] == %23
  job.close()
  eventually state(id) == "stopped"
  doAssert status(main)["exit"][0] == %23
  doAssert "started" in bytes(api("serial", %*{"vm": main})["data"])
  doAssert api("metrics", %*{"vm": main})["disk_bytes"].getBiggestInt > 0
  api("start", %*{"pod": id})
  eventually state(id) == "stopped"
  doAssert status(main)["exit"][0] == %13
  deletePod(id)

example "Pipe bytes and EOF to a command":
  let id = createPod()
  let main = mainVm(id)
  api("start", %*{"pod": id, "initrd": true})
  let s = connect()
  var buf: string
  buf.encode(message("exec", %*{"vm": main, "main": false, "args": ["cat"]}))
  buf.encodeDataFrame("\0\n\255")
  buf.encode(%"Eof")
  s.send(buf)
  doAssert s.receive()["Data"].str == "\0\n\255"
  doAssert s.receive()["Exit"] == %0
  s.close()
  api("stop", %*{"pod": id})
  deletePod(id)

example "Detach and reconnect to a main terminal":
  let tty = createPod()
  proc attach(first = false) =
    let s = if first: request("exec", %*{"vm": mainVm(tty), "args": ["sh"], "main": true, "tty": true})
            else: request("attach", %*{"vm": mainVm(tty)})
    defer: s.close()
    doAssert s.receive()["Attached"].bval
    var buf: string
    buf.encodeDataFrame("echo tty-ok\n")
    s.send(buf)
    while not s.receive().hasKey("Data"): discard
    s.send(%"Detach")
    while s.receive() != %"Detached": discard
  api("start", %*{"pod": tty, "initrd": true})
  attach(true)
  if existsEnv("PASIV_RESTART"):
    doAssert execCmd("systemctl restart pasiv.service") == 0
    sleep(1000)
  attach()
  destroy(tty)

# Copies and storage

proc updatePod(id: string, frozen: bool, links = newJArray()) =
  api("update", %*{"kind": "pod", "id": id, "generation": pod(id)["generation"], "spec": {"frozen": frozen, "links": links}})

example "Freeze a template and start a writable copy":
  let id = createPod()
  prepare(id, """echo '{"args": ["/bin/sh","-c","echo container; exit 13"]}' > /mnt/.pasiv.json;""")
  updatePod(id, true)
  let clone = api("copy", %*{"pod": id})["pod"].str
  deletePod(id)
  doAssert not pod(clone)["spec"]["frozen"].bval
  api("start", %*{"pod": clone})
  eventually state(clone) == "stopped"
  deletePod(clone)

example "Replace a stopped pod if its content hash still matches":
  let target = createPod()
  let original = mainVm(target)
  let source = api("copy", %*{"pod": target})["pod"].str
  let baseline = api("hash", %*{"pod": source})["hash"]
  updateVm(mainVm(source), 1, %*{"interfaces": 3})
  let replaced = api("replace", %*{"pod": target, "from": source, "if_hash": baseline})
  doAssert replaced["vms"][0]["vm"] == %original
  doAssert replaced["vms"][0]["spec"]["interfaces"] == %3
  doAssert api("hash", %*{"pod": target}) == api("hash", %*{"pod": source})
  deletePod(source)
  deletePod(target)

example "Stream a sparse disk export":
  let id = createPod()
  let machine = vm(mainVm(id))
  doAssert machine["spec"]["exportable"].bval
  let stream = request("export", %*{"vm": machine["vm"]})
  doAssert stream.receive() == %*{"type": "begin", "vm": machine}
  let disk = stream.receive()
  doAssert disk["type"].str == "file" and disk["path"].str == "disk"
  doAssert disk["size"].getBiggestInt > 0
  doAssert stream.receive() == %*{"type": "end_file"}
  doAssert stream.receive() == %*{"type": "done"}
  stream.close()
  deletePod(id)

example "Copy a VM with metadata-only export and override the copy":
  let source = createPod(%*{"exportable": false})
  let clone = api("copy", %*{"pod": source})["pod"].str
  let machine = vm(mainVm(clone))
  doAssert machine["spec"]["exportable"] == %false
  let stream = request("export", %*{"vm": machine["vm"]})
  doAssert stream.receive() == %*{"type": "begin", "vm": machine}
  doAssert stream.receive() == %*{"type": "done"}
  stream.close()
  let spec = machine["spec"].copy()
  spec["exportable"] = %true
  updateVm(machine["vm"].str, machine["generation"].getInt, spec)
  doAssert vm(mainVm(clone))["spec"]["exportable"].bval
  doAssert vm(mainVm(source))["spec"]["exportable"] == %false
  deletePod(clone)
  deletePod(source)

# Pod membership and networking

proc moveTo(machine, pod: JsonNode): JsonNode {.discardable.} =
  let spec = machine["spec"].copy()
  spec["pod"] = pod
  api("update", %*{"kind": "vm", "id": machine["vm"], "generation": machine["generation"], "spec": spec})
proc sideVm(id: string): string = vmIds(id)[1]
proc pairLinks(p: string): JsonNode = %*[[[mainVm(p), 1], [sideVm(p), 1]]]

example "Move a standalone VM into a pod and connect two interfaces":
  let primary = api("create", %*{"kind": "vm", "spec": {}})
  let podId = primary["pod"]
  let standalone = api("create", %*{"kind": "vm", "spec": {}})
  let sidecar = moveTo(standalone, podId)
  let pod = api("get", %*{"kind": "pod", "id": podId})
  doAssert pod["vms"] == %*[primary, sidecar]

  let links = %*[[[primary["vm"], 1], [sidecar["vm"], 1]]]
  let linked = api("update", %*{
    "kind": "pod", "id": podId, "generation": pod["generation"],
    "spec": {"frozen": false, "links": links}
  })
  doAssert linked["spec"]["links"] == links

  # Copies remap both link endpoints.
  let clone = api("copy", %*{"pod": podId})
  doAssert api("get", %*{"kind": "pod", "id": clone["pod"]}) == clone
  let vms = clone["vms"]
  doAssert clone["spec"]["links"] == %*[[[vms[0]["vm"], 1], [vms[1]["vm"], 1]]]
  doAssert clone["spec"]["links"] != links
  api("delete", %*{"kind": "pod", "id": clone["pod"]})
  api("delete", %*{"kind": "pod", "id": podId})

example "Disconnect and delete a sidecar":
  let id = createPod()
  let standalone = api("create", %*{"kind": "vm", "spec": {}})
  let side = moveTo(standalone, %id)
  updatePod(id, false, pairLinks(id))
  let current = pod(id)
  api("update", %*{
    "kind": "pod", "id": id, "generation": current["generation"],
    "spec": {"frozen": false, "links": []}
  })
  api("delete", %*{"kind": "vm", "id": side["vm"]})
  doAssert vmIds(id).len == 1
  deletePod(id)

example "Copy a pod into another namespace":
  let source = createPod()
  let destination = "other-" & source
  let copy = api("copy", %*{"pod": source, "to_namespace": destination})
  inNamespace destination:
    doAssert pod(copy["pod"].str) == copy
    deletePod(copy["pod"].str)
  deletePod(source)

proc network(id: string): JsonNode = status(mainVm(id))["network"]

example "Use a peer DHCP server on eth0 and switch to host networking":
  let p = createPod()
  let client = mainVm(p)
  prepare(p, """
    echo '{"args":["/bin/sh","-c","ip route > /run/boot-routes; exec sleep 3600"]}' >/mnt/.pasiv.json
  """)
  let router = createPod(%*{"backend": "cloud-hypervisor"})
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
    echo '{"args":["/bin/sh","-ec","ip addr add 192.0.2.1/24 dev eth1; ip link set eth1 up; exec udhcpd -f /dhcp.conf"]}' >/mnt/.pasiv.json
  """)
  moveTo(vm(mainVm(router)), %p)
  let links = %*[[[client, 0], [sideVm(p), 1]]]
  updatePod(p, false, links)
  expectError("update", %*{"kind": "vm", "id": client, "generation": 1, "spec": {"uplink": true}})
  api("start", %*{"pod": p, "initrd": true})
  let checkLease = "ip addr show eth0 | grep -q 192.0.2.10/24 && ip route | grep -q 'default via 192.0.2.1' && grep -q 192.0.2.1 /etc/resolv.conf && ping -c1 -W2 192.0.2.1"
  exec(client, checkLease)
  updatePod(p, false)
  exec(client, "! ip addr show eth0 | grep -q 192.0.2.10")
  updateVm(client, 1, %*{"uplink": true})
  expectError("update", %*{"kind": "pod", "id": p, "generation": pod(p)["generation"],
    "spec": {"frozen": false, "links": links}})
  exec(client, "ip addr show eth0 | grep -q " & network(p)[0].str)
  updateVm(client, 2, %*{"uplink": false})
  updatePod(p, false, links)
  exec(client, checkLease)

  # A container's default command must see the peer route on its first run.
  api("stop", %*{"pod": p})
  let side = vm(sideVm(p))
  let spec = side["spec"].copy()
  spec["uplink"] = %true
  updateVm(sideVm(p), side["generation"].getInt, spec)
  api("start", %*{"pod": p})
  eventually "default via 192.0.2.1" in exec(client, "cat /run/boot-routes 2>/dev/null || true")
  exec(client, checkLease)
  destroy(p)

example "Connect and disconnect a running VM without rebooting":
  let peer = createPod(%*{"uplink": true})
  let addresses = network(peer)
  let p = createPod()
  let id = mainVm(p)
  api("start", %*{"pod": peer, "initrd": true})
  api("start", %*{"pod": p, "initrd": true})
  let boot = exec(id, "cat /proc/sys/kernel/random/boot_id")
  for online in [true, false, true]:
    let updated = updateVm(id, vm(id)["generation"].getInt, %*{"uplink": online})
    doAssert updated["status"]["running"].bval
    doAssert updated["spec"]["uplink"].bval == online
    doAssert updated == vm(id)
    if online:
      doAssert network(p).len == 4
      exec(id, "ping -c1 -W5 " & addresses[0].str & " && ping6 -c3 -W2 " & addresses[2].str)
    else:
      doAssert network(p).kind == JNull
      exec(id, "! ping -c1 -W1 " & addresses[0].str & " && ! ping6 -c1 -W1 " & addresses[2].str)
    doAssert exec(id, "cat /proc/sys/kernel/random/boot_id") == boot
  destroy(p)
  destroy(peer)

# Boot images and checkpoints

if existsEnv("PASIV_IMAGES"):
  for mode in ["systemd", "uefi", "windows"]:
    when not defined(amd64):
      if mode == "windows": continue
    example "Boot the installed image with " & mode:
      let p = createPod(%*{"mode": mode, "backend": "cloud-hypervisor", "uplink": true})
      let image = getEnv(if mode == "systemd": "SYSTEMD_IMAGE" else: "UEFI_IMAGE")
      let disk = store / mainVm(p) / "disk"
      # Test fixtures are trusted raw images. Never mount a VM disk here.
      doAssert execCmd("dd if=" & quoteShell(image) & " of=" & disk & " conv=notrunc bs=1M status=none") == 0
      api("start", %*{"pod": p})
      if mode == "systemd":
        exec(mainVm(p), "for i in 1 2 3 4 5; do test -e /run/started && exit 0; /bin/busybox sleep 1; done; exit 1")
      else:
        expectError("sync", %*{"vm": mainVm(p)})
        let ip = network(p)[0].str
        let expected =
          if mode == "windows": "TPM 2"
          elif existsEnv("PASIV_TEST_SUBNETS"): "172.29.80.2/29"
          else: ip
        let probe = "curl --max-time 1 -fs http://" & ip & "/ | grep -q " & quoteShell(expected)
        eventually execCmd(probe) == 0
        let machine = vm(mainVm(p))
        let spec = machine["spec"].copy()
        spec["uplink"] = %false
        let offline = updateVm(mainVm(p), machine["generation"].getInt, spec)
        doAssert execCmd(probe) != 0
        spec["uplink"] = %true
        updateVm(mainVm(p), offline["generation"].getInt, spec)
        eventually execCmd(probe) == 0
      api("stop", %*{"pod": p})
      deletePod(p)

if existsEnv("PASIV_SNAPSHOTS"):
  example "Save a running guest and resume it with a new memory target":
    let id = createPod(%*{"memory_mib": 512})
    let main = mainVm(id)
    api("start", %*{"pod": id, "initrd": true})
    exec(main, "echo saved >/tmp/message")
    api("checkpoint", %*{"pod": id})
    doAssert status(main)["memory_mib"] == %512
    doAssert api("metrics", %*{"vm": main})["actual_bytes"] == %(512 * 1048576)
    exec(main, "rm /tmp/message")
    api("stop", %*{"pod": id})
    updateVm(main, 1, %*{"memory_mib": 0})
    api("restore", %*{"pod": id})
    awaitOnline(main)
    doAssert exec(main, "cat /tmp/message") == "saved\n"
    api("discard", %*{"pod": id})
    destroy(id)

  example "Restore a checkpoint repeatedly and discard it independently":
    let src = createPod()
    let primary = mainVm(src)
    expectError("restore", %*{"pod": src})
    expectError("checkpoint", %*{"pod": src})
    api("start", %*{"pod": src, "initrd": true})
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
    doAssert state(dst) == "stopped" and status(mainVm(dst))["checkpoint"] == %"full"
    api("discard", %*{"pod": src})
    doAssert not pod(src)["status"]["checkpoint"].bval
    exec(primary, "test ! -e /tmp/marker")
    destroy(src)
    let copied = mainVm(dst)
    let stream = request("export", %*{"vm": copied})
    let begin = stream.receive().check()
    doAssert begin["type"].str == "begin" and begin["vm"] == vm(copied)
    # Leave the checkpoint unread while starting the same pod.
    api("start", %*{"pod": dst, "initrd": true})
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

  example "Checkpoint both backends while running and restore RAM":
    let src = createPod(%*{"uplink": true})
    moveTo(preparedSidecar(), %src)
    let primary = mainVm(src)
    let side = sideVm(src)
    api("start", %*{"pod": src, "initrd": true})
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
    let fixed = vm(side)
    let spec = fixed["spec"].copy()
    spec["memory_mib"] = %512
    expectError("update", %*{"kind": "vm", "id": side, "generation": fixed["generation"], "spec": spec})
    # Both backends sparsify zero pages in the RAM file.
    if hostMiB() >= 2048:
      for n in vmIds(src):
        let dir = store / n / "checkpoint-a/state"
        let file = dir / (if n == primary: "ram" else: "memory-ranges")
        doAssert execCmd("test $(du -sk " & dir & " | cut -f1) -lt " & $(hostMiB() * 1024)) == 0
        doAssert execCmd("set -- $(stat -c '%b %s' " & file & "); test $(($1 * 512)) -lt $2") == 0
    api("restore", %*{"pod": src})
    awaitOnline(primary)
    awaitOnline(side)
    exec(side, "test -e /tmp/sidecar")
    doAssert exec(primary, "cat /tmp/marker") == "preserved\n"
    destroy(src)

  example "Combine independent checkpoints and downgrade policies while running":
    let p = createPod(%*{"checkpoint": "none"})
    let primary = mainVm(p)
    prepare(p)
    api("start", %*{"pod": p})
    expectError("checkpoint", %*{"pod": p})
    exec(primary, "echo current >/current")
    api("stop", %*{"pod": p})
    let other = createPod()
    let side = mainVm(other)
    prepare(other)
    api("start", %*{"pod": other, "exec": true})
    exec(side, "echo saved >/value")
    let mac = exec(side, "cat /sys/class/net/eth0/address")
    api("checkpoint", %*{"pod": other})
    exec(side, "echo newer >/value")
    api("stop", %*{"pod": other})
    let watch = request("get", %*{"kind": "vm", "id": side, "watch": true})
    let before = watch.receive()
    let moved = moveTo(before, %p)
    doAssert watch.receive() == moved
    watch.close()
    doAssert pod(p)["status"]["checkpoint"].bval
    api("restore", %*{"pod": p})
    doAssert status(side)["boot"] == %"exec"
    doAssert exec(side, "cat /sys/class/net/eth0/address") == mac
    doAssert exec(side, "cat /value") == "saved\n"
    expectError("exec", %*{"vm": side, "main": true, "args": ["true"]})
    exec(primary, "echo changed >/current")
    exec(side, "echo dirty >/value")
    updateVm(side, 2, %*{"checkpoint": "disk"})
    doAssert status(side)["checkpoint"] == %"disk"
    updateVm(side, 3, %*{"checkpoint": "full"})
    doAssert status(side)["checkpoint"] == %"disk"
    api("stop", %*{"pod": p})
    api("restore", %*{"pod": p})
    doAssert status(side)["boot"] == %"container"
    doAssert exec(primary, "cat /current") == "changed\n"
    doAssert exec(side, "cat /value") == "saved\n"
    updateVm(side, 4, %*{"checkpoint": "none"})
    doAssert not pod(p)["status"]["checkpoint"].bval
    updateVm(primary, 1, %*{"checkpoint": "disk"})
    api("checkpoint", %*{"pod": p})
    doAssert status(primary)["checkpoint"] == %"disk"
    doAssert status(side)["checkpoint"] == %"none"
    api("delete", %*{"kind": "vm", "id": side})
    doAssert vmIds(p) == @[primary]
    destroy(p)

  example "Firecracker restores share read-only RAM with private guest writes":
    let src = createPod()
    let primary = mainVm(src)
    api("start", %*{"pod": src, "initrd": true})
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

  example "Copy live RAM and route uplinks across both backends":
    let src = createPod(%*{"uplink": true})
    moveTo(preparedSidecar(), %src)
    api("start", %*{"pod": src, "initrd": true})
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
    let original = vmIds(src)
    for i, n in vmIds(dst):
      awaitOnline(n)
      let readMac = "cat /sys/class/net/eth0/address"
      doAssert exec(n, readMac) != exec(original[i], readMac)
      exec(n, "sha256sum -c /tmp/hash")
    exec(mainVm(dst), "test -e /tmp/marker && ping -c1 -W5 " & address)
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
  expectError("create", %*{"kind": "pod", "spec": {}})
  expectError("create", %*{"kind": "vm", "watch": true, "spec": {}})
  for invalid in [%*{"mode": "initrd"}, %*{"mode": "exec"}, %*{"args": ["sh"]}, %*{"stop_on_exit": true}]:
    expectError("create", %*{"kind": "vm", "spec": invalid})

example "Reject conflicting boot options and duplicate main workloads":
  let id = createPod()
  let main = mainVm(id)
  expectError("start", %*{"pod": id, "initrd": true, "exec": true})
  api("start", %*{"pod": id, "initrd": true})
  expectError("exec", %*{"vm": main, "args": ["true"]})
  let job = request("exec", %*{"vm": main, "main": true, "args": ["sleep", "60"]})
  doAssert job.receive().hasKey("Attached")
  let duplicate = raw("exec", %*{"vm": main, "main": true, "args": ["true"]})
  doAssert duplicate.hasKey("Error")
  job.close()
  expectError("stop", %*{"pod": id, "timeout": 30})
  destroy(id)

example "Reject stale generations, unknown destinations and frozen starts":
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

example "Reject replacement after a concurrent edit":
  let target = createPod()
  let source = api("copy", %*{"pod": target})["pod"].str
  let baseline = api("hash", %*{"pod": source})["hash"]
  updateVm(mainVm(target), 1, %*{"tty": true})
  expectError("replace", %*{"pod": target, "from": source, "if_hash": baseline})
  doAssert vm(mainVm(target))["spec"]["tty"].bval
  deletePod(source)
  deletePod(target)

example "Reject invalid moves and deletion of linked sidecars":
  let primary = api("create", %*{"kind": "vm", "spec": {}})
  let podId = primary["pod"]
  expectError("create", %*{"kind": "vm", "spec": {"pod": podId}})
  let standalone = api("create", %*{"kind": "vm", "spec": {}})
  let sidecar = moveTo(standalone, podId)
  expectError("get", %*{"kind": "pod", "id": standalone["pod"]})
  let target = api("create", %*{"kind": "vm", "spec": {}})
  for member in [primary, sidecar]:
    let spec = member["spec"].copy()
    spec["pod"] = target["pod"]
    expectError("update", %*{"kind": "vm", "id": member["vm"], "generation": member["generation"], "spec": spec})
  api("delete", %*{"kind": "pod", "id": target["pod"]})
  updatePod(podId.str, false, pairLinks(podId.str))
  expectError("delete", %*{"kind": "vm", "id": sidecar["vm"]})
  expectError("delete", %*{"kind": "vm", "id": primary["vm"]})
  api("delete", %*{"kind": "pod", "id": podId})

example "Validate link endpoints and follow one VM through deletion":
  let p = createPod()
  let standalone = api("create", %*{"kind": "vm", "spec": {}})
  moveTo(standalone, %p)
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

  # A VM watch filters sibling updates and ends on deletion.
  let side = sideVm(p)
  let w = request("get", %*{"watch": true, "kind": "vm", "id": side})
  doAssert vm(side) == w.receive()
  updateVm(mainVm(p), 1, %*{"interfaces": 3})
  let updated = updateVm(side, 2, %*{"interfaces": 2})
  doAssert updated == w.receive()
  expectError("delete", %*{"kind": "vm", "id": side})
  api("update", %*{"kind": "pod", "id": p, "generation": 2, "spec": {"links": [], "frozen": false}})
  discard w.receive()
  api("delete", %*{"kind": "vm", "id": side})
  deletePod(p)
  doAssert w.receive()["deleted"].bval
  w.close()
  expectError("get", %*{"kind": "vm", "id": side})

example "Check metadata ownership, name conflicts and deletion":
  let id = createPod()
  let
    ext = "app/v1"
    name = "test/" & id
    p = createPod()
    owner = %*{"pod": p}
    vmOwner = %*{"vm": mainVm(p)}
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
  expectError("create", %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": ext, "name": name, "owner": vmOwner, "data": 0}})
  expectError("create", %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": ext, "owner": {"vm": "missing"}, "data": 0}})
  inNamespace "other-" & id:
    expectError("get_by_name", lookup)
    expectError("get", %*{"watch": true, "kind": "metadata", "id": key})
    expectError("delete", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": key})
    expectError("update", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": key, "generation": 1, "spec": global})
    for target in [owner, vmOwner]:
      expectError("create", %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": ext, "owner": target, "data": 0}})
    doAssert api("get", %*{"kind": "namespace", "id": ""})["metadata"] == newJArray()
    let local = api("create", create)
    doAssert local == api("get_by_name", lookup)
    api("delete", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": local["metadata"]})

  # Transfer ownership with the current generation.
  api("update", %*{"kind": "metadata", "allowed_extensions": ["other"], "id": other, "generation": 1, "spec": {"extension": "other", "name": name, "owner": owner, "data": 8}})
  api("update", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": key, "generation": 1, "spec": {"extension": ext, "name": name, "owner": vmOwner, "data": 9}})
  doAssert api("get", %*{"kind": "metadata", "id": key}) == stream.receive()
  doAssert api("get_by_name", lookup)["spec"]["owner"] == vmOwner
  expectError("update", %*{"kind": "metadata", "allowed_extensions": ["app"], "id": key, "generation": 1, "spec": global})
  expectError("update", %*{"extension": ext, "name": name, "generation": 1, "spec": global})
  expectError("update", %*{"generation": 1, "spec": global})
  let updated = api("update", %*{"kind": "metadata", "allowed_extensions": ["other"], "id": other, "generation": 2, "spec": {"extension": "other", "name": name, "owner": "global", "data": 8}})
  doAssert updated["spec"]["data"] == %8

  # Deleting the owner releases the name.
  let ownedSpec = %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": ext, "owner": owner, "data": 0}}
  api("create", ownedSpec)
  let owned = api("create", ownedSpec)
  deletePod(p)
  expectError("get", %*{"kind": "metadata", "id": owned["metadata"]})
  doAssert stream.receive()["deleted"].bval
  stream.close()
  expectError("get_by_name", lookup)
  doAssert api("get", %*{"kind": "metadata", "id": other})["spec"]["owner"] == %"global"
  api("delete", %*{"kind": "metadata", "allowed_extensions": ["other"], "id": other})
  expectError("delete", %*{"kind": "metadata", "allowed_extensions": ["other"], "id": other})
  let fresh = api("create", %*{"kind": "metadata", "allowed_extensions": ["app"], "spec": {"extension": ext, "name": name, "owner": {"pod": id}, "data": 0}})
  doAssert fresh["metadata"] != key
  deletePod(id)
  expectError("get_by_name", lookup)

# Namespace isolation and address allocation

example "Isolate resources, watches and uplinks by namespace":
  let
    uplink = %*{"uplink": true}
    a = createPod(uplink)
    local = namespace
    aVm = mainVm(a)
    other = "other-" & a
    addresses = network(a)
    global = api("get", %*{"kind": "namespace", "id": ""})["global"]
  api("start", %*{"pod": a, "initrd": true})
  inNamespace other:
    let snapshot = api("get", %*{"kind": "namespace", "id": ""})
    doAssert snapshot["pods"] == newJArray()
    doAssert snapshot["global"] == global
    doAssert api("metrics")["vms"] == %0
    for op in ["get", "metrics", "kill", "serial", "export", "exec", "attach", "update"]:
      let fields = if op in ["get", "update"]: %*{"kind": "vm", "id": aVm} else: %*{"vm": aVm}
      if op == "exec": fields["args"] = %*["true"]; fields["main"] = %false
      if op == "update":
        fields["generation"] = %1
        fields["spec"] = uplink
      doAssert "unknown VM" in raw(op, fields)["error"].str, op
    expectError("get", %*{"watch": true, "kind": "vm", "id": aVm})
    api("create", %*{"kind": "metadata", "allowed_extensions": ["private"], "spec": {"extension": "private", "owner": "global", "data": "other"}})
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
    # Release the second lease before copying back into the small test pool.
    updateVm(mainVm(b), 1, %*{"uplink": false})
    discard w.receive()
    let back = api("copy", %*{"pod": b, "to_namespace": local})["pod"].str
    expectError("get", %*{"kind": "pod", "id": back})
    inNamespace local:
      deletePod(back)
    updateVm(mainVm(b), 2, %*{"uplink": true})
    discard w.receive()
    updatePod(b, false)
    doAssert w.receive()["pod"] == %b
    w.close()
    api("start", %*{"pod": b, "initrd": true})
    exec(mainVm(b), "! ping -c1 -W1 " & addresses[0].str & " && ! ping6 -c1 -W1 " & addresses[2].str)
    destroy(b)
  let peer = createPod(uplink)
  api("start", %*{"pod": peer, "initrd": true})
  exec(mainVm(peer), "ping -c1 -W5 " & addresses[0].str & " && ping6 -c3 -W2 " & addresses[2].str)
  destroy(peer)
  destroy(a)

if existsEnv("PASIV_TEST_SUBNETS"):
  example "Reuse leases and reject subnet exhaustion":
    let a = createPod()
    updateVm(mainVm(a), 1, %*{"uplink": true})
    doAssert network(a)[0].str == "172.29.80.2" and network(a)[2].str.startsWith("fd2a:ba5e:")
    let b = api("copy", %*{"pod": a})["pod"].str
    doAssert network(b)[0].str == "172.29.80.3" and network(b)[2].str.startsWith("fd2a:ba5e:0:1:")
    expectError("create", %*{"kind": "vm", "spec": {"uplink": true}})
    api("start", %*{"pod": a, "initrd": true})
    api("start", %*{"pod": b, "initrd": true})
    exec(mainVm(a), "ip addr show eth0 | grep -q '172.29.80.2/29' && ip route | grep -q 'default via 172.29.80.1'")
    exec(mainVm(b), "ping -c1 -W5 172.29.80.2 && ping6 -c4 -W2 " & network(a)[2].str)
    destroy(a)
    destroy(b)

# Shutdown and recovery

example "Force a shutdown when the main command ignores SIGTERM":
  let p = createPod()
  api("start", %*{"pod": p, "initrd": true})
  let job = request("exec", %*{"vm": mainVm(p), "main": true, "args": ["sh", "-c", "trap '' TERM; touch /tmp/ready; exec sleep 3600"]})
  doAssert job.receive().hasKey("Attached")
  job.close()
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

example "Add a sidecar to a running pod and reboot each VM":
  proc bootId(id: string): string = exec(id, "cat /proc/sys/kernel/random/boot_id")
  let pair = createPod(%*{"uplink": true})
  prepare(pair)
  api("start", %*{"pod": pair, "initrd": true})
  let
    primary = mainVm(pair)
    w = request("get", %*{"watch": true, "kind": "pod", "id": pair})
    before = w.receive()
    first = bootId(primary)
  let conflict = api("create", %*{"kind": "vm", "spec": {"uplink": true}})
  let conflictSpec = conflict["spec"].copy()
  conflictSpec["pod"] = %pair
  expectError("update", %*{"kind": "vm", "id": conflict["vm"], "generation": 1, "spec": conflictSpec})
  deletePod(conflict["pod"].str)
  doAssert pod(pair)["vms"].len == 1
  let sidecar = moveTo(preparedSidecar(), %pair)
  let side = sideVm(pair)
  doAssert sidecar["vm"] == %side
  doAssert sidecar["status"]["running"].bval
  doAssert sidecar["status"]["boot"] == %"container"
  doAssert status(primary)["boot"] == %"initrd"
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
  exec(side, "ip link set eth1 up; ip addr add 192.0.2.2/24 dev eth1; ping -c1 -W2 192.0.2.1")
  for online in [false, true]:
    updateVm(primary, vm(primary)["generation"].getInt, %*{"uplink": online})
    exec(side, "ping -c1 -W2 192.0.2.1")
    doAssert first == bootId(primary)
  exec(side, "touch /tmp/kept")
  expectError("kill", %*{"pod": pair, "vm": primary})
  api("kill", %*{"vm": primary})
  doAssert status(primary)["boot"] == %"container"
  exec(side, "test -e /tmp/kept")

  proc restarted(n, prior: string): bool =
    try: result = state(pair) == "running" and prior != bootId(n)
    except IOError: return false
  let firstBoot = bootId(primary)
  let sideBoot = bootId(side)
  api("kill", %*{"vm": side})
  eventually restarted(side, sideBoot)
  doAssert firstBoot == bootId(primary)
  try: exec(primary, "reboot -f")
  except IOError: discard
  eventually restarted(primary, firstBoot)
  destroy(pair)

echo "passed"

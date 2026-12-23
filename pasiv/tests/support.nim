import std/os
import client
export client

template eventually*(condition: bool) =
  block:
    var retries = 150
    while not condition:
      doAssert retries > 0, "timed out waiting for " & astToStr(condition)
      sleep(200)
      dec retries

proc createVm*(spec = newJObject()): string =
  let machine = api("create", %*{"kind": "vm", "spec": spec})
  doAssert machine["vm"].kind == JString
  machine["vm"].str

proc deleteVm*(id: string) =
  api("delete", %*{"kind": "vm", "id": id})

proc vm*(id: string): JsonNode = api("get", %*{"kind": "vm", "id": id})
proc state*(id: string): string = vm(id)["status"]["state"].str
proc status*(id: string): JsonNode = vm(id)["status"]
proc updateVm*(id: string, generation: int, spec: JsonNode): JsonNode {.discardable.} =
  result = api("update", %*{"kind": "vm", "id": id, "generation": generation, "spec": spec})
  if result["status"]["applied_generation"] == result["generation"]: return
  let watch = request("get", %*{"kind":"vm","id":id,"watch":true})
  defer: watch.close()
  while true:
    result = watch.receive().check()
    doAssert result["generation"].getInt == generation + 1
    let current = result["status"]
    if current["errors"].len != 0: raise newException(IOError, $current["errors"])
    if current["applied_generation"] == result["generation"]: return

proc prepare*(id: string, command = "") =
  api("start", %*{"vm": id, "initrd": true})
  exec(id, """
    set -e
    mkfs.ext4 -q -F /dev/vda 128M
    mount /dev/vda /mnt
    mkdir /mnt/bin /mnt/run
    cp /bin/busybox /mnt/bin/
    # Install the tools session server as part of this test image.
    cp /init /mnt/bin/sessions
    cat >/mnt/.pasiv-init <<'INIT'
#!/bin/sh
export PATH=/bin
trap 'poweroff -f' USR2
/bin/sessions --sessions </dev/null &
/run/pasiv-agent </dev/null &
while ! test -e /run/pasiv-start || ! test -e /run/pasiv-sessions; do sleep 0.01; done
echo ok >/run/pasiv-ready
if test "$PASIV_EXEC" = 0 && test -f /default; then
  sh -e /default
  echo $? >/run/pasiv-exit
fi
while :; do sleep 0.1; done
INIT
    chmod +x /mnt/.pasiv-init
    for app in $(busybox --list); do ln -sf busybox /mnt/bin/$app; done
  """ & command & "\numount /mnt")
  api("stop", %*{"vm": id})

proc killAndWait*(id: string) =
  api("kill", %*{"vm": id})
  eventually state(id) == "stopped"

proc destroy*(id: string) =
  killAndWait(id)
  deleteVm(id)

proc hostMiB*(): BiggestInt = api("get", %*{"kind": "namespace", "id": ""})["global"]["memory_mib"].getBiggestInt
proc awaitMemory*(id: string) =
  let expected = hostMiB() * 1048576
  eventually api("metrics", %*{"vm": id})["actual_bytes"] == %expected

# A plugged block can still be offline after an interrupted resize.
proc awaitOnline*(id: string) =
  awaitMemory(id)
  eventually exec(id, "grep -l '^offline$' /sys/devices/system/memory/memory*/state || true") == ""

let store* = getEnv("PASIV_TEST_ROOT", "/var/lib/pasiv")
let storage* = store / "storage"

# Runtime paths use the stable numeric key, independent of API padding.
proc runtimeId*(id: string): string =
  var first = 0
  while first + 1 < id.len and id[first] == '0': inc first
  id[first..^1]

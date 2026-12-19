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

proc createPod*(spec = newJObject()): string =
  let machine = api("create", %*{"kind": "vm", "spec": spec})
  doAssert machine["vm"].kind == JString
  machine["pod"].str

proc deletePod*(id: string) =
  api("delete", %*{"kind": "pod", "id": id})

proc pod*(id: string): JsonNode = api("get", %*{"kind": "pod", "id": id})
proc state*(id: string): string = pod(id)["status"]["state"].str
proc vmIds*(id: string): seq[string] =
  for v in pod(id)["vms"]: result.add v["vm"].str
proc mainVm*(id: string): string = vmIds(id)[0]
proc vm*(id: string): JsonNode = api("get", %*{"kind": "vm", "id": id})
proc status*(id: string): JsonNode = vm(id)["status"]
proc updateVm*(id: string, generation: int, spec: JsonNode): JsonNode {.discardable.} =
  api("update", %*{"kind": "vm", "id": id, "generation": generation, "spec": spec})
proc prepare*(id: string, command = "") =
  api("start", %*{"pod": id, "initrd": true})
  exec(mainVm(id), """
    set -e
    mkfs.ext4 -q -F /dev/vda 128M
    mount /dev/vda /mnt
    mkdir /mnt/bin /mnt/run
    cp /bin/busybox /mnt/bin/
    for app in $(busybox --list); do ln -sf busybox /mnt/bin/$app; done
  """ & command & "\numount /mnt")
  api("stop", %*{"pod": id})

proc preparedSidecar*(): JsonNode =
  let id = createPod(%*{"backend": "cloud-hypervisor"})
  prepare(id)
  vm(mainVm(id))

proc destroy*(id: string) =
  api("kill", %*{"pod": id})
  deletePod(id)

proc hostMiB*(): BiggestInt = api("get", %*{"kind": "namespace", "id": ""})["global"]["memory_mib"].getBiggestInt
proc awaitMemory*(id: string) =
  let expected = hostMiB() * 1048576
  eventually api("metrics", %*{"vm": id})["actual_bytes"] == %expected

# A plugged block can still be offline after an interrupted resize.
proc awaitOnline*(id: string) =
  awaitMemory(id)
  eventually exec(id, "grep -l '^offline$' /sys/devices/system/memory/memory*/state || true") == ""

let store* = getEnv("PASIV_TEST_ROOT", "/var/lib/pasiv")

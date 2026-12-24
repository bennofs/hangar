# Run nim c -r tests/functional.nim with pasiv, tar, gzip and sha256sum on PATH.
# Use a dedicated test deployment. For parser examples without a daemon,
# run nim c -r tests/functional.nim --offline.
# Read pasiv("exec", vm, "pwd") as the shell command pasiv exec "$vm" pwd.
# With no Weirwall URL or token, pasiv tries /run/pasiv.sock first. Local commands
# use the exact namespace (default: default), including cp --to-namespace.
# To require local access, run pasiv --socket /run/pasiv.sock ls or export
# PASIV_SOCKET=/run/pasiv.sock for this tutorial. This overrides Weirwall settings.
# Otherwise, if the socket is unavailable, pasiv uses http://127.0.0.1:8080.
#
# For Weirwall, unset PASIV_SOCKET. Save your origin in
# $XDG_CONFIG_HOME/pasiv/config.json (default ~/.config/pasiv/config.json):
#   {"weirwall_url": "https://weirwall.example"}
# WEIRWALL_URL overrides the file. The --weirwall-url flag overrides both.
# Login and logout always use Weirwall. Run pasiv login once and approve
# the link in your browser. Each command
# requests access to the weir named pasiv using your saved login. If access
# is granted later, retry the command without signing in again.
# To skip login, set WEIRWALL_TOKEN to the token field returned by POST /session/token
# for the pasiv weir. Your proxy must allow the weirwall/1 upgrade on /stream.
# Set PASIV_SNAPSHOTS=1 to include the checkpoint examples.
import std/[sequtils, osproc]
import support/cli

proc checkArguments() =
  echo "Discover commands and validate arguments before connecting"
  let help = pasiv("help")
  for command in ["login", "logout", "run", "exec", "cp", "rm"]:
    doAssert command in help
  doAssert "--to-namespace" in pasiv("cp", "--help")
  doAssert "VLAN" in fails("link", vm, "1.4095", "peer", "0")
  doAssert "full, disk" in fails("checkpoint", vm, "--kind", "ram")
  doAssert "ram, all" in fails("discard", vm, "--kind", "disk")

proc firstVm() =
  echo "1. Boot a blank VM and run a command"

  # The tools initrd gives us a shell before the disk has an operating system.
  # -d leaves the VM running and prints its VM ID.
  # Give this Firecracker VM 512 MiB. Zero (the default) uses host capacity.
  let id = pasiv("run", vm, "--blank", "--initrd", "--memory-mib", "512", "-d")
  # run and exec allocate a terminal by default. Disable it for pipes,
  # binary data, exact line endings or separate standard error.
  # Long-running execs keep their Weirwall stream alive, including when
  # WEIRWALL_TOKEN supplies a scoped token.
  doAssert pasiv("exec", vm, "printf", "hello") == "hello"
  doAssert pipeTo("hello", 0, "exec", "--tty=false", vm, "cat") == "hello"

  echo "2. Find the VM by name or ID"

  doAssert parseJson(pasiv("list", "--json")).elems.anyIt(it["id"] == %id and it["name"] == %vm)
  # Discover all accessible namespaces and show each VM's full namespace.
  doAssert parseJson(pasiv("ls", "--all", "--json")).elems.anyIt(it["id"] == %id and it["namespace"].str.len > 0)
  # Blank VMs have two interfaces. Interface 0 can be a peer link or the uplink.
  let machine = inspect(vm)
  doAssert machine["spec"]["interfaces"] == %2 and machine["vm"] == %id
  doAssert parseJson(pasiv("metrics", id))["capacity_bytes"].getBiggestInt > 0
  doAssert parseJson(pasiv("metrics"))["vms"].getInt > 0
  pasiv("exec", "--tty=false", vm, "sh", "-c", "echo tutorial-ready >/dev/console")
  for attempt in 1..50:
    if "tutorial-ready" in pasiv("serial", vm): break
    sleep(100)
  doAssert "tutorial-ready" in pasiv("serial", vm)

  # CPU weight controls relative CPU time under contention. The default is 100.
  doAssert inspect(vm)["spec"]["cpu_weight"] == %100
  pasiv("cpu", id, "10000")
  doAssert inspect(vm)["spec"]["cpu_weight"] == %10000
  fails("cpu", vm, "10001")
  fails("cpu", vm, "-1")

  # Zero suspends the workload. Restoring a positive weight leaves a manual
  # pause in effect until you explicitly resume the VM.
  pasiv("pause", vm)
  pasiv("cpu", vm, "0")
  doAssert inspect(vm)["spec"]["cpu_weight"] == %0
  pasiv("cpu", vm, "100")
  let paused = inspect(vm)
  doAssert paused["state"] == %"paused" and paused["spec"]["cpu_weight"] == %100
  pasiv("resume", vm)
  doAssert pasiv("exec", vm, "printf", "ready") == "ready"

  # Guests cannot request checkpoints by default. Grant this permission only
  # to trusted VMs. Guest requests always capture full state.
  doAssert inspect(vm)["spec"]["guest_checkpoint"] == %false
  let boot = pasiv("exec", "--tty=false", vm, "cat", "/proc/sys/kernel/random/boot_id")
  # Outbound permits Internet access and IPv6 connections to shared VMs.
  # Shared also accepts IPv6 connections from uplinked VMs across namespaces.
  # Use a direct peer link for IPv4 between VMs.
  pasiv("network", vm, "outbound")
  doAssert inspect(vm)["spec"]["uplink"] == %"outbound"
  pasiv("network", vm, "shared")
  doAssert inspect(vm)["spec"]["uplink"] == %"shared"
  pasiv("network", vm, "none")
  doAssert inspect(vm)["spec"]["uplink"] == %"none"

  # Firecracker can resize live. Cloud Hypervisor requires a stopped VM
  # without a full checkpoint and uses the new size at the next cold boot.
  # The spec records the target. Status shows the actual plugged memory,
  # which can differ when the guest cannot release all requested pages.
  let memory = inspect(vm)
  doAssert memory["spec"]["memory_mib"] == %512 and memory["status"]["memory_mib"].getInt >= 512
  pasiv("update", vm, "--memory-mib", "0", "--guest-checkpoint")
  # The CLI waits for Pasiv to submit the memory target. If a subsystem
  # fails, inspect .status.errors and the requested settings in .spec.
  let applied = inspect(vm)
  doAssert applied["spec"]["memory_mib"] == %0
  doAssert applied["status"]["applied_generation"] == applied["generation"]
  doAssert applied["status"]["errors"] == newJObject()
  doAssert inspect(vm)["spec"]["guest_checkpoint"] == %true
  pasiv("update", vm, "--guest-checkpoint=false")
  doAssert inspect(vm)["spec"]["guest_checkpoint"] == %false
  doAssert pasiv("exec", "--tty=false", vm, "cat", "/proc/sys/kernel/random/boot_id") == boot

  # Save a binary from the guest for the offline image example below.
  let guestArch = pasiv("exec", "--tty=false", vm, "uname", "-m")
  makeArchive(guestArch)

  echo "3. Copy a running VM and freeze the copy as an image"

  pasiv("cp", vm, image)
  pasiv("freeze", image)
  let frozen = inspect(image)
  doAssert frozen["frozen"].bval and frozen["checkpoint"] == %"none"

  # The copy has its own lifecycle. Stop and remove the original.
  pasiv("stop", vm)
  let stopped = inspect(vm)
  doAssert stopped["state"] == %"stopped" and stopped["boot"].kind == JNull
  doAssert stopped["mode"] == %"container"
  pasiv("remove", vm)

  # A foreground run prints the command output and stops when the command exits.
  doAssert pasiv("run", cloneName, "-f", image, "--initrd", "--tty=false", "sh", "-c", "echo short") == "short"
  pasiv("delete", cloneName)

  # A name belongs to one namespace. Copy the frozen template to a new
  # namespace and look up its new ID there, then remove the remote copy.
  let destination = vm & "-other"
  let remote = pasiv("cp", image, cloneName, "--to-namespace", destination)
  block:
    defer: pasiv("--namespace", destination, "rm", cloneName)
    let other = parseJson(pasiv("--namespace", destination, "inspect", cloneName))
    doAssert other["id"] == %remote and other["state"] == %"stopped"
    doAssert "not found" in fails("inspect", cloneName)
  pasiv("rm", image)

proc images() =
  echo "4. Import an OCI image and run its default command twice"

  # OCI import installs /.pasiv-init for the tools VM's CPU architecture.
  # Copies inherit it. With --client-pull the CLI also fetches the Linux
  # image for that CPU, even when the CLI runs on a different architecture.
  # The local archive built in step 2 prints "from-oci" by default.
  pasiv("import", image, tmp / "archive.tar")
  # The first OCI import caches the CLI init in a frozen VM in this namespace.
  # Later imports copy that VM until the embedded init changes.
  let cached = inspect("_internal_cli")
  doAssert cached["frozen"].bval
  let cache = cached["id"].str
  # A Docker v2 manifest keeps its original digest through conversion to OCI.
  let manifest = parseFile(tmp / "oci/index.json")["manifests"][0]["digest"].str
  pasiv("import", cloneName, tmp / "docker.tar", "--digest", manifest)
  doAssert inspect(cloneName)["digest"].str == manifest
  doAssert inspect("_internal_cli")["id"].str == cache
  doAssert pasiv("run", vm, "--tty=false", "-f", cloneName) == "from-oci"
  pasiv("rm", vm)
  pasiv("rm", cloneName)
  doAssert pasiv("run", vm, "--tty=false", "-f", image) == "from-oci"
  let spec = inspect(vm)["spec"]
  doAssert spec["mode"] == %"linux" and spec["init_args"] == %*["container"]
  let original = inspect(vm)["id"].str

  # Repeating --from with the same source reuses the stopped VM.
  doAssert pasiv("run", vm, "--tty=false", "-f", image) == "from-oci"
  doAssert inspect(vm)["id"].str == original
  # Boot without the default command. The image's /.pasiv-init accepts the same
  # exec and attach commands as the tools initrd. A secondary command leaves
  # the VM running.
  pasiv("run", vm, "--no-command")
  doAssert pipeTo("hello", 0, "exec", "--tty=false", vm, "/bin/busybox", "cat") == "hello"
  doAssert pasiv("run", vm, "--tty=false", "/bin/busybox", "echo", "ready") == "ready"
  pasiv("stop", vm)
  pasiv("rm", vm)
  pasiv("rm", image)

  # Optionally set SYSTEMD_IMAGE to the Pasiv systemd.raw test fixture.
  # Raw imports keep their original bytes. Install init in a writable copy.
  if getEnv("SYSTEMD_IMAGE") != "":
    echo "Start systemd and request shutdown as soon as the VM is ready"
    pasiv("import", image, getEnv("SYSTEMD_IMAGE"), "--raw")
    pasiv("run", vm, "-f", image, "--initrd", "--memory-mib", "512", "-d")
    pasiv("install-init", vm)
    pasiv("stop", vm)
    pasiv("run", vm, "--systemd", "-d")
    doAssert execCmd("timeout 30 pasiv stop " & quoteShell(vm)) == 0
    # The fixture's poweroff unit writes this file during clean shutdown.
    pasiv("run", vm, "--no-command")
    pasiv("exec", "--tty=false", vm, "/bin/busybox", "test", "-e", "/poweroff-requested")
    pasiv("stop", vm)
    pasiv("rm", vm)
    pasiv("rm", image)

proc terminalsAndLinks() =
  echo "5. Detach from a terminal and return to the same command"

  # The shell waits for input. Ctrl-P Ctrl-Q detaches without sending EOF.
  pasiv("run", vm, "--initrd", "--blank", "-d", "--", "sh", "-c", "printf first; read line; printf second; exit 23")
  pipeTo("\x10\x11", 0, "attach", vm)

  # Reattaching delivers the remaining output and the shell's exit status.
  let output = pipeTo("go\n", 23, "attach", vm)
  doAssert "second" in output and "first" notin output
  pasiv("rm", vm)

  echo "6. Restart a VM and connect two independent VMs"

  pasiv("run", vm, "--initrd", "--blank", "-d")
  prepareGuestDisk()
  # For a manually prepared root, an older image or a raw Linux filesystem,
  # start a writable copy with --initrd -d and leave /dev/vda unmounted.
  # Install (or update) the CLI init before restarting into the installed root.
  # Raw imports preserve the source bytes, including firmware disks.
  pasiv("install-init", vm)
  let boot = pasiv("exec", "--tty=false", vm, "cat", "/proc/sys/kernel/random/boot_id")
  pasiv("restart", vm)
  pasiv("exec", vm, "test", "-x", "/.pasiv-init")
  let rebooted = pasiv("exec", "--tty=false", vm, "cat", "/proc/sys/kernel/random/boot_id")
  doAssert rebooted.len > 0
  doAssert rebooted != boot

  # Grant guest capture permission independently of host checkpoint choices.
  # Exports normally include VM files. Restrict this VM and its copies to settings.json.
  let peer = pasiv("run", cloneName, "--initrd", "--blank", "-d", "--guest-checkpoint", "--exportable", "false")
  let restricted = inspect(cloneName)["spec"]
  doAssert restricted["guest_checkpoint"].bval and not restricted["exportable"].bval

  # Each end declares its local interface, the peer's global VM ID and the
  # peer's interface. Only the exact reverse declaration connects the pair.
  # For another namespace, run the second command with --namespace there.
  # A direct link uses the whole interface. Pasiv carries Ethernet frames
  # unchanged, including any VLAN tags added by the guests.
  let id = inspect(vm)["vm"].str
  pasiv("link", vm, "0", peer, "1")
  pasiv("link", cloneName, "1", id, "0")
  doAssert inspect(vm)["spec"]["links"]["0"] == %*{"vm":peer, "interface":1}
  pasiv("unlink", vm, "0")
  doAssert inspect(cloneName)["spec"]["links"]["1"] == %*{"vm":id, "interface":0}
  pasiv("unlink", cloneName, "1")

  # Use interface.VLAN to carry several peers on one interface. Configure the
  # matching VLAN subinterfaces in each guest. VLAN IDs (1–4094) are local.
  pasiv("link", vm, "1.12", peer, "1.47")
  pasiv("link", cloneName, "1.47", id, "1.12")
  doAssert inspect(vm)["spec"]["links"]["1.12"] == %*{"vm":peer, "interface":1, "vlan":47}
  # A VLAN endpoint can also connect to a direct endpoint. Each interface
  # allows one direct link or multiple VLAN links. Mixing both on the same
  # interface is rejected. Disable the uplink before using interface 0.
  pasiv("link", vm, "1.13", peer, "0")
  pasiv("link", cloneName, "0", id, "1.13")
  fails("link", vm, "1", peer, "0")
  pasiv("unlink", vm, "1.12")
  doAssert toSeq(inspect(vm)["spec"]["links"].keys) == @["1.13"]
  pasiv("unlink", cloneName, "1.47")
  pasiv("unlink", vm, "1.13")
  pasiv("unlink", cloneName, "0")
  # Kill returns as soon as the power-off request succeeds. Before changing
  # settings, exporting, restoring or removing a VM, wait for cleanup to finish.
  pasiv("kill", vm)
  waitForStop(vm)
  # Choose the number of interfaces at creation with run --interfaces, or
  # change it while the VM is stopped without a checkpoint.
  pasiv("update", vm, "--interfaces", "3")
  doAssert inspect(vm)["spec"]["interfaces"] == %3
  pasiv("rm", vm)

  pasiv("kill", cloneName)
  waitForStop(cloneName)
  pasiv("export", cloneName, tmp / "settings")
  doAssert toSeq(walkDir(tmp / "settings", relative = true)) == @[(pcFile, "settings.json")]
  doAssert parseFile(tmp / "settings/settings.json")["spec"]["exportable"] == %false
  pasiv("rm", cloneName)

proc checkpoints() =
  echo "7. Copy a checkpoint and resume a waiting shell"
  if getEnv("PASIV_SNAPSHOTS") == "1":
    pasiv("run", vm, "--initrd", "--blank", "-d", "--", "sh", "-c", "read line; printf second; exit 23")
    # Checkpoint syncs each managed guest, skipping firmware boots.
    # Choose disk alone for a cold restore. The default also saves RAM.
    let disk = pasiv("checkpoint", vm, "--kind", "disk")
    doAssert inspect(vm)["checkpoint_id"] == %disk
    doAssert inspect(vm)["checkpoint"] == %"disk"
    fails("checkpoint", vm, "--kind", "disk", "--compact")
    # Name just the volumes to capture. Repeat --volume to select more.
    # Omit the option for all owned volumes, or use --no-volumes for none.
    pasiv("volume", vm, "cache", "8388608")
    let partial = pasiv("checkpoint", vm, "--kind", "disk", "--volume", "cache")
    doAssert inspect(vm)["checkpoints"].elems[^1]["volumes"] == %*[{"volume":"cache"}]
    pasiv("discard", vm, "--checkpoint", partial)
    let memory = pasiv("checkpoint", vm, "--no-volumes")
    doAssert inspect(vm)["checkpoints"].elems[^1]["volumes"] == newJArray()
    pasiv("discard", vm, "--checkpoint", memory)
    pasiv("remove-volume", vm, "cache")
    let full = pasiv("checkpoint", vm)
    doAssert full != disk
    # Optionally shrink full Firecracker guests for the duration of capture.
    # The CLI restores memory after capture, before waiting for publication.
    # After an interruption check each VM and use pasiv resume or
    # pasiv update VM --memory-mib ORIGINAL (0 for host capacity) as needed.
    pasiv("checkpoint", vm, "--compact")
    doAssert inspect(vm)["spec"]["memory_mib"] == %0
    doAssert inspect(vm)["running"].bval and inspect(vm)["checkpoint"] == %"full"

    # Name each VM to capture them together. Pasiv resumes the VMs it paused.
    pasiv("run", image, "--blank", "--initrd", "-d")
    pasiv("checkpoint", vm, image, "--compact")
    doAssert inspect(image)["state"] == %"running" and inspect(image)["checkpoint"] == %"full"
    pasiv("pause", image)
    pasiv("checkpoint", vm, image)
    doAssert inspect(image)["state"] == %"paused"
    pasiv("resume", image)
    pasiv("kill", image)
    waitForStop(image)
    pasiv("rm", image)

    # cp never syncs or pauses a live source. Its active disk is best effort.
    # Restore a named checkpoint on the copy for a consistent branch.
    let restored = pasiv("cp", vm, cloneName)
    let saved = inspect(cloneName)
    doAssert saved["id"] == %restored and saved["state"] == %"stopped" and saved["checkpoint"] == %"full"
    doAssert saved["checkpoints"] == inspect(vm)["checkpoints"]
    pasiv("discard", cloneName, "--checkpoint", disk)
    fails("restore", cloneName, "--checkpoint", disk)
    pasiv("discard", vm)
    pasiv("kill", vm)
    waitForStop(vm)
    pasiv("rm", vm)

    pasiv("restore", cloneName, "--checkpoint", full)
    fails("restore", cloneName)
    doAssert "second" in pipeTo("go\n", 23, "attach", cloneName)

    # A cold boot preserves the checkpoint. Discarding it ends the ability to restore.
    pasiv("run", cloneName, "--no-create", "--initrd", "-d")
    doAssert inspect(cloneName)["running"].bval and inspect(cloneName)["checkpoint"] == %"full"
    pasiv("kill", cloneName)
    waitForStop(cloneName)
    pasiv("restore", cloneName)
    doAssert inspect(cloneName)["running"].bval and inspect(cloneName)["checkpoint"] == %"full"
    pasiv("kill", cloneName)
    waitForStop(cloneName)
    # Discard one RAM image, keeping that ID and its disk. Other IDs stay full.
    pasiv("discard", cloneName, "--checkpoint", full, "--kind", "ram")
    doAssert inspect(cloneName)["checkpoints"][0]["kind"] == %"disk"
    doAssert inspect(cloneName)["checkpoint"] == %"full"
    # Without an ID discard applies to every checkpoint.
    pasiv("discard", cloneName, "--kind", "ram")
    pasiv("discard", cloneName, "--kind", "ram")
    doAssert inspect(cloneName)["checkpoint"] == %"disk"
    pasiv("discard", cloneName)
    fails("restore", cloneName)
    pasiv("rm", cloneName)
  else:
    echo "Skipped. Set PASIV_SNAPSHOTS=1 on a host with snapshot support."

proc commandFailures() =
  echo "8. Read exit codes from a failed exec and a stopped main workload"

  let id = pasiv("run", vm, "--initrd", "--blank", "-d")
  pipeTo("", 42, "exec", "--tty=false", id, "sh", "-c", "echo err >&2; exit 42")
  doAssert readFile(tmp / "stderr") == "err\n"

  # A secondary command can fail while the VM keeps running.
  pasiv("cp", vm, image)
  pasiv("freeze", image)
  pasiv("stop", vm)
  pasiv("rm", vm)

  # A failed main command stops the VM, even in the background.
  pasiv("run", cloneName, "-d", "-f", image, "--initrd", "--tty=false", "--", "sh", "-c", "printf out; printf err >&2; exit 17")
  waitForStop(cloneName, 17)
  fails("attach", cloneName)
  pasiv("rm", cloneName)
  pasiv("rm", image)

proc safeImports() =
  echo "9. Protect existing images and exports"

  writeFile(tmp / "raw", repeat("raw disk", 2048))
  pasiv("import", image, tmp / "raw", "--raw", "--digest", checksum(tmp / "raw"))
  let original = inspect(image)["id"].str

  # Import requires an unused name, even when the existing VM is frozen.
  doAssert "already exists" in fails("import", image, tmp / "raw", "--raw")
  doAssert inspect(image)["id"].str == original

  pasiv("export", image, tmp / "export")
  doAssert readFile(tmp / "raw") == readFile(tmp / "export")
  fails("export", image, tmp / "export")
  pasiv("rm", image)

proc volumesAndReplacement() =
  echo "10. Register two names concurrently and check both IDs"

  let (consumer, owner) = createPair()
  doAssert inspect(vm)["id"] == %consumer
  doAssert inspect(cloneName)["id"] == %owner
  doAssert consumer != owner

  echo "11. Clone local byte ranges and share volumes with another VM"

  # Use the two blank VMs from step 10. The default disk is the local root
  # volume. Omit the byte count for a sparse, host-capacity volume.
  fails("remove-volume", vm, "root")
  pasiv("volume", cloneName, "work", "67108864")
  # Pasiv assigns an immutable ID. Resize and share by name.
  let workId = inspect(cloneName)["spec"]["volumes"]["work"]["id"].str
  pasiv("volume", vm, "scratch")
  pasiv("share", cloneName, "work", consumer, "ro")
  pasiv("volume", cloneName, "work", "134217728")
  doAssert inspect(cloneName)["spec"]["volumes"]["work"]["id"].str == workId
  let work = inspect(cloneName)["spec"]["volumes"]["work"]
  doAssert work["size_bytes"] == %134217728 and work["share"][consumer] == %"ro"
  pasiv("stop", vm)
  pasiv("stop", cloneName)

  # Both volumes must belong to the invoking VM. Length and offsets are in
  # bytes. Sharing work grants access for attachments only.
  pasiv("clone-range", vm, "root", "scratch", "4096", "--destination-offset", "4096")
  pasiv("clone-range", vm, "scratch", "root", "4096", "--source-offset", "4096")
  pasiv("share", cloneName, "work", consumer, "rw")
  fails("clone-range", vm, "work", "scratch", "4096")
  fails("clone-range", vm, "scratch", "work", "4096")

  # Reserve slots with run --pmems or update. Assign or clear individual slots
  # with pmem and unpmem. A local volume needs no --owner.
  pasiv("update", vm, "--pmems", "2")
  pasiv("pmem", vm, "0", "scratch")
  pasiv("pmem", vm, "1", "work", "--owner", owner)
  let slots = inspect(vm)["spec"]["pmem_links"]
  doAssert slots["0"]["volume"] == %"scratch" and slots["1"]["vm"] == %owner
  # Clear a slot before replacing its volume. A stopped VM still requests
  # its configured volumes, so its grants cannot change yet.
  fails("pmem", vm, "1", "root")
  fails("share", cloneName, "work", consumer, "ro")
  pasiv("unpmem", vm, "1")
  pasiv("unpmem", vm, "0")
  pasiv("update", vm, "--pmems", "0")
  pasiv("share", cloneName, "work", consumer, "none")

  echo "12. Use a shared disk and protect active attachments"

  pasiv("share", cloneName, "work", consumer, "rw")
  pasiv("disk", vm, "work", "--owner", owner)
  # Exports include only owned volumes. The local root is always stored at
  # disk, even when the VM boots from an imported volume.
  pasiv("export", vm, tmp / "volumes")
  doAssert fileExists(tmp / "volumes/disk")
  doAssert fileExists(tmp / "volumes/volumes/scratch")
  doAssert not fileExists(tmp / "volumes/volumes/work")
  pasiv("run", vm, "--initrd", "-d")
  let disk = inspect(vm)["status"]["disk"]
  doAssert disk["reference"]["vm"] == %owner
  doAssert disk["size_bytes"] == %134217728 and disk["access"] == %"rw"
  pasiv("volume", cloneName, "work", "268435456")
  doAssert inspect(vm)["status"]["disk"]["size_bytes"] == %134217728
  pasiv("disk", vm, "work", "--owner", owner, "--size-bytes", "268435456")
  doAssert inspect(vm)["status"]["disk"]["size_bytes"] == %268435456
  fails("volume", cloneName, "work", "134217728")
  # Shrink guest filesystems and partitions first. This disk is blank.
  pasiv("disk", vm, "work", "--owner", owner, "--size-bytes", "134217728")
  pasiv("volume", cloneName, "work", "134217728")
  pasiv("volume", vm, "small", "67108864")
  fails("disk", vm, "small")
  pasiv("remove-volume", vm, "small")
  fails("remove-volume", cloneName, "work")
  fails("rm", cloneName)
  pasiv("pause", vm)
  fails("remove-volume", cloneName, "work")
  fails("rm", cloneName)
  pasiv("resume", vm)
  pasiv("stop", vm)

  # An active PMEM mapping sets a lower bound on the backing size.
  pasiv("disk", vm, "root")
  pasiv("update", vm, "--pmems", "1")
  pasiv("pmem", vm, "0", "work", "--owner", owner, "--size-bytes", "134217728")
  pasiv("run", vm, "--initrd", "-d")
  doAssert inspect(vm)["status"]["pmem_links"]["0"]["reference"]["volume"] == %"work"
  fails("share", cloneName, "work", consumer, "none")
  fails("volume", cloneName, "work", "67108864")
  pasiv("pause", vm)
  fails("volume", cloneName, "work", "67108864")
  pasiv("resume", vm)
  pasiv("stop", vm)

  # Clear the desired assignment before revoking the grant. Removing the
  # volume permanently deletes its data.
  fails("share", cloneName, "work", consumer, "none")
  pasiv("unpmem", vm, "0")
  pasiv("share", cloneName, "work", consumer, "none")
  pasiv("remove-volume", cloneName, "work")
  pasiv("remove-volume", vm, "scratch")

  echo "13. Replace a stopped VM only if it still matches the reviewed hash"
  let before = pasiv("hash", vm)
  pasiv("update", vm, "--interfaces", "3")
  doAssert "hash mismatch" in fails("replace", vm, "--from", cloneName, "--if-hash", before)
  doAssert inspect(vm)["spec"]["interfaces"] == %3
  let reviewed = pasiv("hash", vm)
  pasiv("replace", vm, "--from", cloneName, "--if-hash", reviewed)
  let replaced = inspect(vm)
  doAssert replaced["id"] == %consumer and replaced["source"] == %cloneName
  doAssert pasiv("hash", vm) == pasiv("hash", cloneName)
  pasiv("rm", cloneName)
  pasiv("rm", vm)

proc nixEnvironments() =
  # With PASIV_TEST_NIX=1, create a managed store in a fresh namespace.
  # The store VM builds the initial release in its tools initrd. Further
  # launches upgrade it in place when the packaged source changes. A new
  # builder policy replaces the old grant after active builds finish.
  let internal = getEnv("PASIV_NAMESPACE", "default") & "::nix"
  proc coordinator(): JsonNode =
    parseJson(pasiv("--namespace", internal, "inspect", "_nix_store"))
  # When creating the store, pasiv uses the Weirwall origin advertised by the
  # started VM (http://<gateway>:1055 with forwarding enabled), falling back
  # to the login origin. If that origin is unreachable from the VM, override it
  # with --guest-weirwall-url or PASIV_NIX_GUEST_WEIRWALL_URL.
  # For an existing coordinator, use
  # --coordinator [fd42::1]:9601 or PASIV_NIX_COORDINATOR (also works over a socket).
  if getEnv("PASIV_TEST_NIX") == "1":
    echo "14. Start a Nix environment and reuse the installed disk"
    if getEnv("PASIV_NIX_COORDINATOR") == "":
      # This capacity sets garbage collection thresholds for the shared store.
      # It leaves the volume size unchanged and does not cap allocations.
      # Supply bytes or binary units (KiB, MiB, GiB, TiB), up to 1 TiB.
      # Slow setup steps report their current stage and elapsed time to stderr.
      # Capture stdout to get just the capacity or the detached VM ID.
      # Set the capacity before creating any clients. This creates the managed
      # store if needed. --show-store-size requires an existing store.
      doAssert pasiv("nix", "--store-size", "64GiB") == $(64'i64 shl 30)
      doAssert pasiv("nix", "--show-store-size") == $(64'i64 shl 30)

      # The namespace owns a NixOS coordinator. Retrying an upgrade or
      # starting a stopped system preserves its identity and configured size.
      let owner = coordinator()["vm"]
      doAssert coordinator()["spec"]["init_args"][0] == %"systemd"
      pasiv("nix", "upgrade")
      pasiv("nix", "upgrade")
      doAssert coordinator()["vm"] == owner
      pasiv("--namespace", internal, "stop", "_nix_store")
      doAssert pasiv("nix", "--show-store-size") == $(64'i64 shl 30)
      doAssert coordinator()["vm"] == owner

      # The next client is prepared directly in its final namespace.
      pasiv("nix", "--prewarm")
      pasiv("nix", "--prewarm")
      pasiv("nix", vm, "-d", "--store-size", "128GiB", "--packages", "hello", "git")
      doAssert pasiv("nix", "--show-store-size") == $(128'i64 shl 30)
      pasiv("exec", vm, "/bin/bash", "-ec", """
        for i in {1..100}; do
          test -s /var/lib/pasiv-nix/boot && break
          sleep .1
        done
        read -r offset length meta size end runtime digest < /var/lib/pasiv-nix/boot
        test -s "/var/lib/pasiv-nix/$digest.erofs"
        ! /run/busybox mountpoint -q /run/preboot
      """)

      # Each worker gets an active and a standby result volume. The private sparse
      # source used to reset slots is never granted to a builder.
      proc resultSlots(): JsonNode =
        result = newJObject()
        for name, volume in coordinator()["spec"]["volumes"]:
          if name.startsWith("result-"):
            if name.endsWith("-zero"):
              doAssert not volume.hasKey("share") or volume["share"].len == 0
            else:
              result[name] = volume["id"]
      let slots = resultSlots()
      doAssert slots.len == 16

      # Queue more derivations than worker slots. A new builder can reuse
      # a VM ID while the previous result is still being published. Each
      # output must remain readable and contain the right job number.
      let build = """
        shell=$(readlink -f /bin/bash)
        expr=$(cat <<EXPR
          let
            build = name: script: derivation {
              inherit name;
              system = builtins.currentSystem;
              builder = (builtins.storePath "${shell%/bin/bash}") + "/bin/bash";
              allowSubstitutes = false;
              args = [ "-c" script ];
            };
            job = i: build "pasiv-$1-\${toString i}" "echo \${toString i} > \$out";
            check = i: "read n < \${job i}; test \"\$n\" = \${toString i} || exit 1";
          in build "pasiv-$1" (builtins.concatStringsSep ";" (builtins.genList check 16)
            + "; echo built-on-pasiv > \$out")
EXPR
        )
        result=$(nix build --impure --no-link --print-out-paths --expr "$expr")
        cat "$result"
      """
      doAssert pasiv("exec", "--tty=false", vm, "/bin/bash", "-ec", build, "build", vm) == "built-on-pasiv"
      doAssert resultSlots() == slots

      # On this fresh store, set Workers to two and then restore the
      # default. The coordinator drains workers and keeps surviving IDs.
      proc resize(edit: string, count: int): JsonNode =
        pasiv("--namespace", internal, "exec", "--tty=false", "_nix_store",
          "/bin/sh", "-ec", """sed -i "$1" /var/lib/pasiv-nix/coordinator.json""", "edit", edit)
        for i in 1..60:
          result = resultSlots()
          if result.len == count: return
          sleep(250)
        doAssert false, "timed out resizing result volumes"
      let small = resize("""1s/^{/{"Workers":2,/""", 4)
      let restored = resize("""1s/^{"Workers":2,/{/""", 16)
      for name, id in small:
        doAssert slots[name] == id and restored[name] == id

      # Change the capacity while the client runs. Both standalone commands
      # print the effective size in bytes.
      doAssert pasiv("nix", "--store-size", "256GiB") == $(256'i64 shl 30)
      doAssert pasiv("nix", "--show-store-size") == $(256'i64 shl 30)
    else:
      pasiv("nix", vm, "-d", "--packages", "hello", "git")
    # The store accepts connections on its shared Pasiv IPv6 address.
    # Clients only need outbound access. PMEM still carries the store data.
    if getEnv("PASIV_NIX_COORDINATOR") == "":
      let client = inspect(vm)
      let store = coordinator()
      doAssert client["spec"]["uplink"] == %"outbound"
      doAssert store["spec"]["uplink"] == %"shared"
      for item in [client, store]:
        doAssert item["spec"]["interfaces"] == %1
        doAssert not item["spec"].hasKey("links") or item["spec"]["links"].len == 0
      doAssert client["spec"]["pmem_links"]["0"]["vm"] == store["vm"]
      # The binding reserves this address until the store drops the reader.
      let members = parseJson(pasiv("--namespace", internal, "exec", "--tty=false",
        "_nix_store", "/bin/pasiv-nix-coordinator", "list"))
      doAssert members.elems.anyIt(it["VM"] == client["vm"] and
        it["Incarnation"] == client["incarnation"] and it["IP"] == client["status"]["network"][2])
    pasiv("exec", vm, "hello")
    pasiv("exec", vm, "git", "--version")
    pasiv("stop", vm)
    pasiv("run", vm, "-d")
    pasiv("exec", vm, "hello")
    pasiv("stop", vm)
    pasiv("rm", vm)

    # Separate the guest command from package names with --. Even with
    # a warm store, this new client evaluates nixpkgs#hello itself. A PMEM
    # cache mount and a private store database snapshot can speed up setup.
    # A verified dependency becomes available to other requests as soon as
    # its generation is published, even if its parent is still building.
    pasiv("nix", vm, "--tty=false", "--packages", "hello", "--", "hello")
    pasiv("rm", vm)

    # Point PASIV_TEST_FLAKE at a locked flake with a devShell named dev.
    # Git flakes upload tracked files from the directory, including edits.
    # Outside Git the entire directory is sent, so keep private files elsewhere.
    # The guest sources the environment and shellHook on every exec and run.
    if getEnv("PASIV_TEST_FLAKE") != "":
      pasiv("nix", vm, "--flake", getEnv("PASIV_TEST_FLAKE") & "#dev", "-d")
      pasiv("exec", vm, "bash", "-c", "echo \"$PATH\"")
      pasiv("stop", vm)
      pasiv("rm", vm)
      # With host Nix, upload the input derivations and sources directly.
      pasiv("nix", vm, "--local-eval", "--flake", getEnv("PASIV_TEST_FLAKE") & "#dev", "--", "bash", "-c", "echo \"$PATH\"")
      pasiv("rm", vm)

    # Set PASIV_TEST_NIXOS to a locked reference such as .#host. Repeat nix
    # after editing the flake to update the same VM. run boots its last system.
    if getEnv("PASIV_TEST_NIXOS") != "":
      # On a terminal, cache checks precede the planned build count. Shared
      # dependencies count once, and downloads have separate totals per cache.
      # Nix shows running/completed/total while workers are active. A failed
      # worker leaves the running count even if other jobs are still finishing.
      # --system is an alias for --nixos. Both report the configuration name.
      # A running VM alone does not establish that NixOS activation ran.
      # Check the selected profile, the installed units and the exec PATH.
      proc checkActivation() =
        pasiv("exec", "--tty=false", vm, "/bin/sh", "-ec", """
          test /run/current-system -ef /nix/var/nix/profiles/system
          test -d /etc/systemd/system
          timeout 60 systemctl is-system-running --wait || test "$(systemctl is-system-running)" = degraded
          systemctl is-active --quiet pasiv-nix.service
          systemctl is-active --quiet default.target
          test -s /etc/machine-id
          if systemctl is-failed --quiet systemd-machine-id-commit.service; then exit 1; fi
        """)
      let id = pasiv("nix", vm, "--system", getEnv("PASIV_TEST_NIXOS"))
      checkActivation()
      doAssert pasiv("nix", vm, "--nixos", getEnv("PASIV_TEST_NIXOS")) == id
      checkActivation()
      pasiv("stop", vm)
      pasiv("run", vm, "-d")
      checkActivation()
      pasiv("stop", vm)

proc tutorial() =
  let offline = commandLineParams() == @["--offline"]
  defer:
    if paramCount() > 0: removeDir(tmp)
    else: cleanup()
  doAssert offline or paramCount() == 0, "usage: functional [--offline]"
  checkArguments()
  if offline: return

  # Step 2 saves a guest binary for the image imports in step 4.
  firstVm()
  images()
  terminalsAndLinks()
  checkpoints()
  commandFailures()
  safeImports()
  volumesAndReplacement()
  nixEnvironments()
  echo "All CLI examples passed."

tutorial()

import std/[json, os, osproc, streams, strutils, tempfiles]
export json, os, strutils

let tmp* = createTempDir("cli-", "")
setFilePermissions(tmp, {fpUserRead, fpUserWrite, fpUserExec})
let vm* = tmp.lastPathPart
let image* = vm & "-image"
let cloneName* = vm & "-copy"

proc invoke(args: openArray[string], input = "", expected = 0): string =
  # Keep stderr separate, including for binary exports and guest commands.
  let limit = if args[0] == "attach": "timeout 60 " else: ""
  let command = limit & "pasiv " & quoteShellCommand(args)
  # execCmdEx reads lines and would change binary output such as BusyBox.
  let child = startProcess(command & " 2>" & quoteShell(tmp / "stderr"), options = {poEvalCommand})
  defer: child.close()
  child.inputStream.write(input)
  child.inputStream.close()
  let output = child.outputStream.readAll()
  let code = child.waitForExit()
  let errors = readFile(tmp / "stderr")
  if expected == -1:
    doAssert code notin [0, 124, 126, 127] and errors.len > 0, command & " should fail"
    return errors
  doAssert code == expected, command & " exited " & $code & ": " & errors
  output

proc pasiv*(args: varargs[string]): string {.discardable.} =
  invoke(args).strip(leading = false, chars = {'\r', '\n'})

proc fails*(args: varargs[string]): string {.discardable.} = invoke(args, expected = -1)
proc pipeTo*(input: string, code: int, args: varargs[string]): string {.discardable.} =
  invoke(args, input, code)
proc inspect*(name: string): JsonNode = parseJson(pasiv("inspect", name))

proc waitForStop*(name: string, code = -1) =
  for attempt in 1..600:
    let item = inspect(name)
    if item["state"].str == "stopped" and (code < 0 or item["exit"][0].getInt == code):
      return
    sleep(100)
  raise newException(IOError, "timed out waiting for " & name & " to stop")

proc cleanup*() =
  for name in [vm, image, cloneName]:
    if execCmdEx("pasiv kill " & quoteShell(name)).exitCode == 0:
      for attempt in 1..100:
        let info = execCmdEx("pasiv inspect " & quoteShell(name))
        if info.exitCode != 0 or parseJson(info.output)["state"].str == "stopped": break
        sleep(100)
    discard execCmdEx("pasiv rm " & quoteShell(name))
  removeDir(tmp)

proc createPair*(): (string, string) =
  proc launch(name: string): Process =
    startProcess("pasiv", args = ["run", name, "--initrd", "--blank", "-d"], options = {poUsePath})
  let first = launch(vm)
  defer: first.close()
  let second = launch(cloneName)
  defer: second.close()
  for child in [first, second]:
    doAssert child.waitForExit(60000) == 0, child.errorStream.readAll()
  (first.outputStream.readAll().strip, second.outputStream.readAll().strip)

proc prepareGuestDisk*() =
  pasiv("exec", vm, "sh", "-ec", """
    mkfs.ext4 -q -F /dev/vda 128M
    mount /dev/vda /mnt
    mkdir /mnt/bin /mnt/run
    cp /bin/busybox /mnt/bin/
    for app in $(busybox --list); do ln -sf busybox /mnt/bin/$app; done
    umount /mnt""")

proc checksum*(path: string): string =
  let (output, code) = execCmdEx("sha256sum " & quoteShell(path))
  doAssert code == 0, output
  "sha256:" & output.splitWhitespace[0]

proc makeArchive*(arch: string) =
  # Preserve the exact guest binary and the uncompressed layer digest.
  let root = tmp / "root"
  let layout = tmp / "oci"
  createDir(root / "bin")
  createDir(root / "run")
  createDir(layout / "blobs/sha256")
  let busybox = root / "bin/busybox"
  writeFile(busybox, invoke(["exec", "--tty=false", vm, "cat", "/bin/busybox"]))
  setFilePermissions(busybox, {fpUserRead, fpUserWrite, fpUserExec, fpGroupRead,
                              fpGroupExec, fpOthersRead, fpOthersExec})
  let layer = tmp / "layer"
  doAssert execCmd(quoteShellCommand(["tar", "-C", root, "-cf", layer, "bin", "run"])) == 0
  let config = tmp / "config"
  let cpu = if arch == "aarch64": "arm64" else: "amd64"
  writeFile(config, $(%*{"architecture":cpu, "os":"linux",
    "config":{"Cmd":["/bin/busybox","echo","from-oci"]},
    "rootfs":{"type":"layers","diff_ids":[checksum(layer)]}}))
  writeFile(layout / "oci-layout", $(%*{"imageLayoutVersion":"1.0.0"}))

  proc blob(path, media: string): JsonNode =
    let digest = checksum(path)
    copyFile(path, layout / "blobs/sha256" / digest.split(':')[1])
    %*{"mediaType":"application/vnd." & media, "digest":digest, "size":getFileSize(path)}

  proc archive(name, media: string, config, layer: JsonNode) =
    let manifest = tmp / "manifest"
    writeFile(manifest, $(%*{"schemaVersion":2, "mediaType":"application/vnd." & media,
                             "config":config, "layers":[layer]}))
    writeFile(layout / "index.json", $(%*{"schemaVersion":2, "manifests":[blob(manifest, media)]}))
    doAssert execCmd(quoteShellCommand(["tar", "-C", layout, "-cf", tmp / name,
                                       "blobs", "index.json", "oci-layout"])) == 0

  archive("archive.tar", "oci.image.manifest.v1+json",
          blob(config, "oci.image.config.v1+json"), blob(layer, "oci.image.layer.v1.tar"))
  doAssert execCmd(quoteShellCommand(["gzip", "-k", layer])) == 0
  archive("docker.tar", "docker.distribution.manifest.v2+json",
          blob(config, "docker.container.image.v1+json"), blob(layer & ".gz", "docker.image.rootfs.diff.tar.gzip"))

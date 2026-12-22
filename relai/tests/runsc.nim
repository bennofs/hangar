## nim c -r tests/runsc.nim /path/to/runsc /path/to/static/busybox target/debug/relai
## Use a rootless gVisor sandbox and local DNS. No external traffic is needed.
import support

proc exercise(runsc, busybox, relai: string) =
  let root = createTempDir("runsc-", "")
  defer: removeDir(root)
  createDir(root / "rootfs")
  copyFileWithPermissions(busybox, root / "rootfs/busybox")
  copyFileWithPermissions(relai, root / "relai")
  writeFile(root / "relai.toml", "policies=['policy.toml']\n[log]\ndirectory='" & root & "/logs'\n")
  writeFile(root / "policy.toml", "[dns]\n'allowed.test'=['192.0.2.42']\n")

  proc lookup(name: string): tuple[output: string, exitCode: int] =
    let spec = %*{
      "ociVersion":"1.0.2", "root":{"path":"rootfs", "readonly":true},
      "process":{"user":{"uid":0, "gid":0}, "cwd":"/",
        "args":["/busybox", "nslookup", "-type=A", name, "1.1.1.1"]},
      "linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"network"},
                             {"type":"ipc"},{"type":"uts"}]}}
    writeFile(root / "config.json", $spec)
    execCmdEx(quoteShellCommand(["timeout", "10", runsc, "--root=" & root / "state",
      "--rootless", "--network=sandbox", "--passt-binary=" & root / "relai", "run", "test"]),
      workingDir = root)

  echo "1. Resolve the configured name inside the sandbox"
  let allowed = lookup("allowed.test")
  doAssert allowed.exitCode == 0 and "192.0.2.42" in allowed.output, allowed.output
  echo "2. Refuse an unlisted name"
  let denied = lookup("denied.test")
  doAssert denied.exitCode != 0 and "REFUSED" in denied.output.toUpperAscii, denied.output
  echo "3. Release the passt process on sandbox exit"
  for attempt in 1..100:
    var running = false
    for path in walkPattern("/proc/[0-9]*/exe"):
      try:
        if expandSymlink(path) == root / "relai": running = true
      except OSError: discard # The process may already have exited.
    if not running: return
    sleep(10)
  raise newException(IOError, "daemon survived sandbox closure")

exercise(absolutePath(paramStr(1)), absolutePath(paramStr(2)), absolutePath(paramStr(3)))

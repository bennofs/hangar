## Run with the guest Nix on PATH and PN_ADAPTER set. Use a private mount
## namespace and mount tmpfs on /nix/var/nix/daemon-socket before running.
import std/[json, net, tempfiles, nativesockets]
import support

proc main() =
  let dir = createTempDir("pasiv-source-", "")
  defer: removeDir(dir)
  putEnv("XDG_CACHE_HOME", dir / "cache")
  putEnv("NIX_CONF_DIR", dir)
  putEnv("NIX_CONFIG", "experimental-features = nix-command flakes\nbuild-users-group =\nflake-registry =\nsubstituters =")
  createDir(dir / "cache/nix")
  createDir(dir / "source")
  writeFile(dir / "source/value", "42")
  let nix = "nix --offline --store " & quoteShell(dir / "store")
  let rev = repeat("a", 40)

  # Reconstruct a GitHub cache entry from the same NAR the coordinator verifies.
  let descriptor = $(%*{"Key":rev, "LastModified":42})
  run(nix & " nar pack " & quoteShell(dir / "source") & " | " &
    quoteShell(getEnv("PN_ADAPTER")) & " --fetch-cache " & quoteShell(descriptor))
  let expr = """let t = builtins.fetchTree { type="github"; owner="example";
    repo="test"; rev="@"; }; in builtins.readFile (t.outPath + "/value")"""
  let evaluate = nix & " eval --impure --raw --expr " & quoteShell(expr.replace("@",rev))

  # An absent relay cannot interrupt evaluation.
  doAssert run(evaluate) == "42"

  # Cache hits send a resolved hint even without an upstream download.
  let listener = newSocket(AF_UNIX, SOCK_DGRAM, IPPROTO_NONE, buffered=false)
  defer: listener.close()
  listener.bindUnix("/nix/var/nix/daemon-socket/pasiv-fetch")
  doAssert run(evaluate) == "42"
  var ready = @[listener.getFd()]
  doAssert selectRead(ready, 1000) == 1
  let hint = parseJson(listener.recv(1024))
  doAssert hint["owner"].getStr == "example" and hint["repo"].getStr == "test"
  doAssert hint["rev"].getStr == rev

  # The same mechanism supports arbitrary upstream hosts. A cache entry
  # for a signed URL can be used without forwarding its query parameters.
  let url = "https://downloads.example.org/dependencies/source.tar.gz"
  let signedUrl = url & "?signature=example"
  let archive = $(%*{"Key":signedUrl, "LastModified":42})
  run(nix & " nar pack " & quoteShell(dir / "source") & " | " &
    quoteShell(getEnv("PN_ADAPTER")) & " --fetch-cache " & quoteShell(archive))
  let fetch = """let t = builtins.fetchTree { type="tarball"; url="@"; };
    in builtins.readFile (t.outPath + "/value")"""
  doAssert run(nix & " eval --impure --raw --expr " & quoteShell(fetch.replace("@",signedUrl))) == "42"
  ready = @[listener.getFd()]
  doAssert selectRead(ready, 1000) == 1
  let remote = parseJson(listener.recv(1024))
  doAssert remote["type"].getStr == "tarball" and remote["url"].getStr == url

  # Stop reading. Even a full datagram queue cannot stall the caller.
  for i in 0..15:
    doAssert run("timeout 5 " & evaluate) == "42"

main()

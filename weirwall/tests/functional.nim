## cargo build --locked
## nim c -r tests/functional.nim target/debug/weirwall
## This local deployment uses a built-in weir, a temporary database and a
## private Unix socket. It needs neither a login provider nor a guest VM.
## With KVM access, build the optional private logging policy and pass it last.
## cargo build -p weirwall-weir --release --example log --target wasm32-unknown-unknown
## tests/functional target/debug/weirwall target/wasm32-unknown-unknown/release/examples/log.wasm
import std/[tempfiles, sysrand]
import support

proc tutorial(binary: string) =
  let root = createTempDir("weirwall-", "")
  setFilePermissions(root, {fpUserRead, fpUserWrite, fpUserExec})
  defer: removeDir(root)
  let key = root / "identity.key"
  let config = root / "server.json"
  let socket = root / "counter.sock"
  let port = freePort()
  let address = "127.0.0.1:" & $port
  let url = "http://" & address

  echo "1. Publish a local service under a client-facing name"
  var secret = newString(32)
  doAssert urandom(secret.toOpenArrayByte(0, 31))
  writeFile(key, secret)
  setFilePermissions(key, {fpUserRead, fpUserWrite})
  # The fixture digest is base64(SHA256("static_tutorial")). Only use
  # this public example credential inside the disposable deployment.
  let credential = "static_tutorial"
  var settings = %*{
    "listen":address, "database":root / "grants.sqlite", "key_file":key,
    "max_instances":4, "access_ttl_seconds":300,
    "weirs":{"internal":{"wasm":"builtin:unixsocket", "configuration":socket}},
    "static_tokens":{"reader":{
      "token_sha256":"HpZBw2rjfd5SHOfPPSleiwxr/HmNpkoVsyk2T66z8rY=",
      "weirs":{"counter":"internal"}}}}
  writeFile(config, $settings)
  let service = startProcess(getAppFilename(), args = ["--backend", socket], options = {poParentStreams})
  defer: service.stop()
  service.waitFor(socket & ".ready")
  var server = serve(binary, config, port)
  defer: server.stop()
  doAssert parseJson(request(url & "/session", credential, HttpGet)) ==
    %*{"sub":"reader", "weirs":["counter"]}

  echo "2. Exchange the credential for a token scoped to counter"
  let grant = parseJson(request(url & "/session/token", credential, HttpPost,
                               $(%*{"weir":"counter"})))
  let token = grant["token"].str
  doAssert grant["expires_in"] == %300
  doAssert parseJson(request(url & "/session", token, HttpGet)) ==
    %*{"sub":"reader", "weir":"counter"}
  doAssert parseJson(request(url & "/session/keepalive", token, HttpPost))["expires_in"] == %300

  echo "3. Send one CBOR value, then stream two over the bridge"
  doAssert request(url & "/call", token, HttpPost, "\x01") == "\x02"
  let local = root / "bridge.sock"
  putEnv("WEIRWALL_TOKEN", token)
  let bridge = startProcess(binary, args = ["bridge", url, local], options = {poParentStreams})
  defer: bridge.stop()
  bridge.waitFor(local)
  doAssert getFilePermissions(local) == {fpUserRead, fpUserWrite}
  let client = newSocket(AF_UNIX, SOCK_STREAM, IPPROTO_IP)
  client.connectUnix(local)
  for n in 1..2:
    client.send($char(n))
    doAssert client.recv(1, 3000) == $char(n + 1)
  client.close()
  doAssert service.waitForExit(3000) == 0

  echo "4. Distinguish invalid credentials, unavailable names and bad framing"
  discard request(url & "/session", "static_unknown", HttpGet, expected = 401)
  discard request(url & "/session/token", credential, HttpPost, $(%*{"weir":"internal"}), 403)
  discard request(url & "/session/token", token, HttpPost, $(%*{"weir":"counter"}), 401)
  discard request(url & "/call", credential, HttpPost, "\x01", 401)
  discard request(url & "/stream", token, HttpGet, expected = 426)
  discard request(url & "/call", token, HttpPost, "\xff", 403)

  if paramCount() == 2:
    echo "5. Delegate a logging weir, read its private log and revoke the branch"
    let wasm = readFile(paramStr(2))
    proc delegateTo(parent: string): JsonNode =
      parseJson(request(url & "/weir", parent, HttpPost, registration(wasm, parent)))
    let grant = delegateTo(token)
    let child = grant["token"].str
    let logs = grant["log_token"].str
    let descendant = delegateTo(child)["token"].str
    discard request(url & "/weir/keepalive", child, HttpPost, expected = 204)
    discard request(url & "/weir/logs", logs, HttpGet, expected = 204)
    # The policy echoes one item and records it for the log reader.
    doAssert request(url & "/call", child, HttpPost, "\x07") == "\x07"
    doAssert request(url & "/weir/logs", logs, HttpGet).len > 0
    discard request(url & "/weir/logs", child, HttpGet, expected = 401)
    discard request(url & "/call", logs, HttpPost, "\x07", 401)
    doAssert request(url & "/call", descendant, HttpPost, "\x08") == "\x08"
    discard request(url & "/weir", child, HttpDelete, expected = 204)
    for revoked in [child, descendant]:
      discard request(url & "/call", revoked, HttpPost, "\x07", 401)
  else:
    echo "5. Skipped delegation. Pass log.wasm on a host with KVM."

  echo "6. Reopen the same database, then withdraw the assignment"
  server.stop()
  server = serve(binary, config, port)
  doAssert parseJson(request(url & "/session", token, HttpGet))["weir"] == %"counter"
  server.stop()
  settings["static_tokens"] = newJObject()
  writeFile(config, $settings)
  server = serve(binary, config, port)
  discard request(url & "/session", token, HttpGet, expected = 401)
  discard request(url & "/session/keepalive", token, HttpPost, expected = 401)

if paramCount() == 2 and paramStr(1) == "--backend":
  backend(paramStr(2))
else:
  tutorial(absolutePath(paramStr(1)))

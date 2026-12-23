# Weirwall

Weirwall runs WebAssembly policies called weirs on x86-64 and AArch64 Linux.
The service account needs KVM and access to any Unix sockets the operator
configures. The examples below use Pasiv. Keep its socket private because
anyone with direct access can bypass Weirwall.

A **credential** is a login access token or a static credential. Exchange it
for a **weir token** to invoke one named weir. A delegated weir also has a
weir token. A **log token** reads a single weir's private logs.

## Build and run

Use stable Rust with rustup, Clang, libclang and LLVM tools on the build
host. Set `LIBCLANG_PATH` if libclang is outside the normal library paths.
Hyperlight builds its embedded guest with a separate Rust toolchain.

```sh
rustup toolchain install 1.94.1 --profile minimal --component rust-src,clippy
rustup target add wasm32-unknown-unknown
cargo build -p weirwall-weir --examples --release --target wasm32-unknown-unknown
cargo build
cargo test --workspace
nim c -r tests/functional.nim target/debug/weirwall
cargo test -- --ignored
```

The Nim tutorial starts a local server, exchanges a static credential and
uses both HTTP and the Unix socket bridge. To include private logs and
delegation on a KVM host, run
`tests/functional target/debug/weirwall target/wasm32-unknown-unknown/release/examples/log.wasm`.

The ignored delegation tests need KVM and the example modules. They use a
local OIDC provider and never contact a live Pasiv daemon.

Create a private JSON file, e.g. `weirwall.json`, with mode 0600. Paths are
relative to the working directory. For a deployment without interactive
login, see [Static credentials](#static-credentials). For login, register
Weirwall with one OIDC provider
that supports authorization code flow with S256 PKCE and refresh tokens.
Set `public_url` to Weirwall's public origin, without a trailing slash. Register
`<public_url>/callback` as the redirect URI with the provider. Use the exact issuer
(including any trailing slash). At startup Weirwall discovers the authorization, token,
UserInfo and JWKS endpoints. The provider must issue RS256 or ES256 ID tokens
and return JSON UserInfo with a stable, case-sensitive `sub` and any required
claims such as `groups`. Include `openid` and request offline access using
the provider's scopes. Omit `client_secret` for a public client. When set,
Weirwall authenticates with HTTP Basic at the token endpoint.

```json
{
  "listen": "127.0.0.1:8080",
  "public_url": "https://weirwall.example",
  "weirs": {
    "backend": {"wasm": "builtin:unixsocket", "configuration": "/run/pasiv.sock"},
    "pasiv": {
      "wasm": "target/wasm32-unknown-unknown/release/examples/namespace.wasm",
      "memory_size": 1048576,
      "upstreams": {"pasiv": "backend"}
    }
  },
  "database": "/var/lib/weirwall/grants.sqlite",
  "key_file": "/etc/weirwall/identity.key",
  "claims_ttl_seconds": 60,
  "access_ttl_seconds": 300,
  "refresh_ttl_seconds": 2592000,
  "max_instances": 16,
  "oidc": {
    "weirs": ["pasiv"],
    "issuer": "https://id.example",
    "client_id": "weirwall",
    "client_secret": "replace-me",
    "scopes": ["openid", "offline_access", "profile", "groups"]
  }
}
```

Generate the key **once** in a private directory. Use a separate private
directory for SQLite. Both files must be owned by the service account
and inaccessible to other users.

```sh
(umask 077; set -C; openssl rand 32 > /etc/weirwall/identity.key)
```

Back up the key separately. Weirwall encrypts provider credentials and cached
claims with AES-256-GCM using the subject as associated data. It stores
SHA-256 digests of Weirwall credentials. Subjects, policy links and Wasm are
visible in the database. Protect database integrity and allow only one
server per file. Weirwall upgrades existing subject and delegation links on
startup to support static upstreams. Each subject stores a
digest of its issuer and client ID. Weirwall refuses to open grants from another
registration, including subjects whose credentials have been disabled.

Run `target/debug/weirwall serve weirwall.json` with a single socket address
in `listen` for standalone use.

For systemd socket activation, omit `listen` and put each TCP address in a
`ListenStream=` line in `weirwall.socket`. To serve both IPv4 localhost and
a NetBird IPv6 address, replace the example IPv6 address with this host's
address and keep the brackets.

```ini
[Socket]
ListenStream=127.0.0.1:8080
ListenStream=[fd00::1234]:8080
Accept=no

[Install]
WantedBy=sockets.target
```

Set `ExecStart=/usr/local/bin/weirwall serve /etc/weirwall.json` in the
`[Service]` section of `weirwall.service`, adjusting the paths as needed.
Run `systemctl daemon-reload` and `systemctl enable --now weirwall.socket`.
The first connection starts the service. All sockets serve HTTP and share
sessions, credentials, weirs and `public_url`. Startup fails if both
`listen` and inherited sockets are supplied, or if neither is available.

For HTTP-only use, choose a reachable origin, such as
`http://weirwall.lan:8080`, for `public_url`, `WEIRWALL_URL` and the bridge.
Register `http://weirwall.lan:8080/callback` with a provider that accepts HTTP
redirects. If the provider also runs over HTTP, set `oidc.issuer` to its
exact HTTP issuer URL.

If the provider rejects an insecure redirect for a public client, terminate
TLS at the proxy, use the HTTPS origin for `public_url` and `WEIRWALL_URL`, and
register the matching HTTPS callback. An internal DNS name does not qualify
for a localhost exception. If the provider allows HTTP for confidential
clients on an isolated network, register Weirwall as confidential with
`client_secret_basic` and set `oidc.client_secret` to the issued secret.
Setting a secret in Weirwall alone cannot change the provider's registration.

Plain HTTP exposes credentials and session traffic to anyone who can
observe the connection. Use it only on a trusted, isolated network. For
other deployments, put Weirwall behind HTTPS and forward HTTP/1.1 Upgrade
and Connection headers.
Keep authorization headers, cookies, login and callback query strings, and
bodies out of logs. Rate-limit session creation at the proxy.
Limit connections and upload rates at the proxy. Set service resource limits
appropriate for the instance count and workload.

Weirwall accepts and stores Wasm. Each compilation starts a fresh copy of
Weirwall via `/proc/self/exe`. Before reading the Wasm, the worker closes all
descriptors except its private memory file and installs a seccomp allowlist.
It cannot open files, create sockets, launch processes or map executable
memory. The worker has a 1 GiB address-space limit and 10 CPU seconds.
Input is limited to 4 MiB and compiled output to 16 MiB.
Only Hyperlight loads the compiled code.

The service needs Linux with `memfd_create`, `close_range` and seccomp
filter support. Compilation fails if the sandbox cannot be installed.

### Memory pressure and delegation limits

Set `MemoryPressureWatch=yes` in the systemd service to evict the least
recently used idle Wasm sandbox on each cgroup memory pressure event.
Each runtime keeps its initialized
baseline in an anonymous file under `/var/tmp`, compressed with zstd at
level 9. The next invocation verifies the archive and restores it in a
private temporary directory. The cache lasts for the life of the runtime.
The service needs writable temporary storage even when the watch is off.

A shared sandbox alternates guest invocations between the owner and queued
descendants. Children take turns in round-robin order and apply the same
rule recursively. Idle branches consume no turns. For a grant with multiple
parents, local calls use its deepest lineage. Upstream calls follow the
edge actually used and retain the chain of callers.

Each branch admits 16 direct operations, 24 from immediate children and
24 from deeper descendants. These limits include open streams. Excess calls
and upgrades receive HTTP 429. If descendants fill an ancestor's pool, their
delegator can still make one direct call at a time. Admission includes one
chain of forwarded requests. Parallel fan-out shares 64 extra connections
at each upstream. Each sandbox queues at most 256 invocations.

## Deploy named weirs

Define each deployment once in the top-level `weirs` object. Names may
contain ASCII letters, digits, dots, underscores and hyphens. List the
names available to all signed-in users in `oidc.weirs`. Each static credential
has its own `weirs` list or map. An empty list or map grants nothing,
and an unknown deployment prevents startup.

To expose a deployment under another name for one static credential, set
`"weirs": {"pasiv": "pasiv-override"}` in that credential. The client sees
`pasiv` in `GET /session` and requests `pasiv` at `POST /session/token`.
Calls run `pasiv-override`. The client can request `pasiv-override` directly
only if you also include it as a key.

On restart, scoped tokens follow the current mapping for `pasiv`. Delegated
weirs stay bound to `pasiv-override`, even if `pasiv` now points elsewhere.
If the credential no longer exposes `pasiv-override` under any name, Weirwall
disables those grants and their descendants until access returns.

For example, add the `counts` deployment below to the first configuration
and set `oidc.weirs` to `["counts", "pasiv"]` to give all signed-in users
both deployments. The `monitor` credential below can only request `counts`.

Configured and delegated Wasm weirs share the fields of `WeirSpec`.
The operator supplies a file path in `wasm` and names in `upstreams`.
A delegation supplies Wasm bytes and weir tokens instead. Both specify
`memory_size` in bytes per connection and accept `configuration` and `secrets`.
Configured Wasm weirs can set `log_token_sha256`. Delegations can set deadlines.

Rebuild weirs against the current SDK before upgrading. The environment
now contains a versioned state object, and state updates carry an explicit
revision. Reissue delegations that embed older Wasm.

Restart Weirwall to apply changes. A saved login can request newly assigned
weirs immediately. Removing an assigned name revokes the corresponding
scoped weir tokens. Losing access to a deployment disables dependent grants.
Restoring access reconnects unrevoked grants.
Replacing the Wasm under an existing name changes the
policy for its existing tokens.

### Configured upstreams

A configured weir can declare an `upstreams` map from local names to other
configured weirs or the reserved name `builtin:connect`. Weirwall resolves
references at startup, in any declaration order, and rejects cycles and
unknown targets. A weir can only open its declared aliases. Omitting
`upstreams` gives a configured weir no upstream access. Each weir keeps
its own configuration and secrets. An OIDC subject follows the entire chain.

Only the operator can define a Unix socket endpoint. Set `wasm` to
`"builtin:unixsocket"` and `configuration` to the socket path. Omit
`memory_size`, `secrets` and `upstreams`. Each connection carries a CBOR
sequence in each direction. The first example binds the guest's `pasiv`
alias to the named endpoint `backend`. Listing `backend` directly in a
credential's assignments would grant direct access to the socket.
Delegation can use an issued token for an endpoint but cannot choose its path.

This fragment grants the example guest network access under `network`.
It connects to a local IPv4 service on port 9000, sends `ping` and returns
the first reply bytes as a CBOR array. To expose only that operation,
assign `probe` to a credential.

```json
{
  "weirs": {
    "probe": {
      "wasm": "target/wasm32-unknown-unknown/release/examples/connect.wasm",
      "memory_size": 65536,
      "configuration": 9000,
      "upstreams": { "network": "builtin:connect" }
    }
  }
}
```

Weirwall provides `builtin:connect` automatically. Never define it in `weirs`.
Listing it directly in `oidc.weirs` or a static credential's `weirs` grants
the holder unrestricted network access from Weirwall, including loopback,
private networks and link-local services. A directly scoped client uses
the bidirectional `/stream` endpoint. A dynamically registered weir still
needs an explicit local name and a valid upstream bearer token. A literal
builtin name cannot stand in for a token.

### Connect protocol

The Rust SDK exposes `Context::connect`. The two closures select allowed
addresses and approve peer identity. Here the guest allows only IPv4
loopback and validates the certificate against system trust.

```rust
use weirwall_weir::connect::{Transport, Trust};
let stream = ctx.connect(
    "network", "localhost", 443, Transport::Tls(Trust::default()),
    |ips| ips.into_iter().filter(|ip| ip.is_ipv4() && ip.is_loopback()).collect(),
    |peer| peer.validation.is_ok(),
).await?;
stream.send(request_bytes);
let response_chunk = stream.recv().await?;
stream.close();
```

On the wire each message is a CBOR-encoded `weirwall_weir::connect::Command`
or `Event` on one weir connection. All setup steps share a 30-second deadline.

1. Send `Open { host, port, transport }`. Weirwall returns `Resolved` with
   distinct IP addresses. Send `Select` with a subset in preferred dial
   order. An empty subset denies the connection. Weirwall rejects duplicates
   and unoffered addresses and never resolves the hostname again for dialing.
2. TCP skips identity approval. For TLS and SSH, Weirwall verifies proof of
   key possession during the handshake. `Peer` contains the connected IP,
   identity and `validation` result. Send `Approve` or `Abort`. An explicit
   approval may override failed trust validation, for example after matching
   a pinned key. No application data is relayed before approval.
3. `Connected` reports the selected IP and, for SSH, the initial session ID
   for guest-side authentication. TCP and TLS carry `Data` byte strings in
   both directions with arbitrary read boundaries. `Shutdown` ends writes
   while retaining reads. `Close` ends the stream. EOF yields
   `UpstreamResponse::End`, denial yields `Denied` and failures yield `Error`.

`Trust::Extend` adds anchors to system trust. Its empty form is the default.
`Trust::Replace` uses only the supplied anchors. Replacing with an empty
list yields an untrusted peer. The trust selection is per connection.

* `Transport::Tls` takes DER certificates or PEM bundles. System roots are
  cached until restart. The guest sees the peer chain in DER, leaf first.
  Validation checks the original name or IP, chain and validity dates.
* `Transport::Ssh` takes OpenSSH CA public key lines. System trust reads
  `/etc/ssh/ssh_known_hosts` and `/etc/ssh/ssh_known_hosts2`, including
  `@cert-authority`. A bare key uses the host and port entry. Host certificates
  require a trusted signing key, valid signature, time and host principal.
  The guest receives the raw SSH public key blob and optional certificate blob.
* `Transport::Tcp` has no peer identity or trust check.

SSH uses the PureSSH transport with Tokio socket I/O. The host handles key
exchange, encryption, rekeying and framing. Rekeying must preserve the approved
host key or certificate. PureSSH also handles OpenSSH trust checks. Each `Data`
carries one SSH payload beginning with the message number. The guest implements
service requests, user authentication and channels. After approval, incoming
packets arrive automatically. A guest can call `send` while `recv` is pending.
An idle SSH socket does not occupy a blocking worker. Treat the SSH
dependency as unaudited. See [the SSH guest](weir/examples/ssh.rs) for a
pinned-key connection with concurrent send and receive.

## Static credentials

Use `static_tokens` alongside OIDC or on its own. Without `oidc`, Weirwall
still serves `GET /session` and `POST /session/token`. Browser login,
refresh and logout are unavailable.

Generate a separate static credential for each entry in a private shell. Give
the client the full `LOGIN_ACCESS` value. Put only the command's output
in `token_sha256` (standard Base64 of the SHA-256 digest, including the
`static_` prefix in the input and no newline).

```sh
export LOGIN_ACCESS="static_$(openssl rand -hex 32)"
printf '%s' "$LOGIN_ACCESS" | openssl dgst -sha256 -binary | openssl base64 -A
```

```json
{
  "listen": "127.0.0.1:8080",
  "database": "/var/lib/weirwall/grants.sqlite",
  "key_file": "/etc/weirwall/identity.key",
  "max_instances": 16,
  "access_ttl_seconds": 300,
  "weirs": {
    "backend": {"wasm": "builtin:unixsocket", "configuration": "/run/pasiv.sock"},
    "counts": {
      "wasm": "target/wasm32-unknown-unknown/release/examples/count.wasm",
      "memory_size": 65536,
      "configuration": "production",
      "upstreams": {"pasiv": "backend"}
    }
  },
  "static_tokens": {
    "monitor": {
      "token_sha256": "REPLACE_WITH_BASE64_DIGEST",
      "weirs": ["counts"]
    }
  }
}
```

The example grants only the VM count in `production`. The session reports
`{"sub":"monitor","weirs":["counts"]}`. The static credential name identifies
the client in session responses. The weir receives no OIDC user.

Static credentials have no expiry. Exchange one for a scoped weir token using
the commands below. Request a new token
after `access_ttl_seconds`. Removing the credential or changing its digest
invalidates its scoped weir tokens and disables dependent grants on restart.
Restoring the same digest and assignment reconnects unrevoked grants.
Disabled grants count toward `max_instances` and can still be revoked
with `DELETE /weir`. Old static grants without a weir name must be reissued.

## Authenticate and renew

The CLI sends an empty `POST /session` to Weirwall and saves the returned token
pair privately. A typical response looks like this.

```json
{
  "access_token": "access_…",
  "refresh_token": "refresh_…",
  "expires_in": 300,
  "login_url": "https://weirwall.example/login?request=login_…"
}
```

Open `login_url` in the user's browser or print it for the user to open on
another device. Treat the link as private. It contains neither bearer token.
Only open links from your own terminal. Opening the link immediately redirects
to the configured provider. If you are already signed in, the provider may
authorize the originating CLI without any further interaction. The link is
single-use, so if a link scanner opens it first, start a new login.
The browser must accept cookies. Weirwall checks the state and browser cookie,
exchanges the code using PKCE, validates the ID token signature, issuer,
audience, nonce and lifetime, and checks that UserInfo identifies the same
subject. Sign-in requires at least one assignment. The browser never
receives the CLI tokens. Weirwall stores the provider credentials encrypted
and the CLI keeps the original token pair.

| Request | Input | Result |
| --- | --- | --- |
| `POST /session` | Empty | Pending Weirwall token pair and login URL |
| `GET /session` | Login access token or static credential as Bearer | 202 while pending, then 200 with `{"sub":"alice","weirs":["counts","pasiv"]}` |
| `POST /session/token` | Login access token or static credential as Bearer and JSON `{"weir":"counts"}` | 200 with `{"token":"access_…","expires_in":240}`, or 403 for an unavailable name |
| `GET /session` | Scoped weir token as Bearer | 200 with `{"sub":"alice","weir":"counts"}` |
| `POST /session/refresh` | Current Weirwall refresh token as Bearer | Replacement pair |
| `POST /session/keepalive` | Current scoped weir token as Bearer, empty body | 200 with `{"expires_in":240}`, extends the token and its active streams |
| `DELETE /session` | Current login access or refresh token as Bearer | 204, invalidates the pair or cancels login |
| `POST /weir/keepalive` | Delegated weir token as Bearer, empty body | 204, resets that grant's keepalive interval |
| `DELETE /weir` | Delegated weir token as Bearer | 204, revokes that token and all descendant grants |

A pending session cannot access services, delegate or refresh. The access
lifetime in `expires_in` seconds starts at creation. Complete login before
it expires. Pending sessions are discarded on restart. If the callback
fails, start a new session. For an expired login access token, use the
refresh token to renew the pair.

Use a login access token or static credential to list assignments and
request a separate token for each weir. In a private shell, set `WEIRWALL_URL`
and `LOGIN_ACCESS` to request a token for the `counts` deployment.

```sh
curl -fsS -H "Authorization: Bearer $LOGIN_ACCESS" "$WEIRWALL_URL/session"
WEIRWALL_TOKEN=$(curl -fsS -H "Authorization: Bearer $LOGIN_ACCESS" \
  -H 'Content-Type: application/json' -d '{"weir":"counts"}' \
  "$WEIRWALL_URL/session/token" | jq -er .token)
export WEIRWALL_TOKEN
```

Use the scoped weir token for `/call`, `/stream` and delegation. It cannot
issue session tokens or refresh a login. Both login and static credentials
require this exchange, even with a single deployment. OIDC scoped weir tokens
expire with the login access token and are invalidated on rotation or logout.
Request fresh scoped weir tokens after rotation.

For a long-running stream, send `POST /session/keepalive` with its scoped
token before the access deadline, for example every 30 seconds. The same
token and existing streams remain valid. OIDC renewal cannot extend beyond
the login's refresh deadline; sign in again after that. Static scoped tokens
can be kept alive while their parent credential remains configured. A late
keepalive returns 401 and cannot restore an expired token.

Serialize client refreshes and replace both tokens together. Each rotation
starts a new refresh lifetime and invalidates the previous access token,
including its streams. Replaying a spent refresh token revokes the entire
client session. After losing a refresh response, sign in again. Other
client sessions and delegated weir tokens have independent lifetimes.

The OIDC root weir gets the provider subject in the environment supplied with
each event. The namespace example grants every signed-in user all Pasiv
operations within `user-<sub>`. Reserve this prefix for the provider. The
proxy example grants full access to whatever its `pasiv` alias targets.

## Use a token

Set `WEIRWALL_TOKEN` to a scoped or delegated weir token in a private shell.

```sh
export WEIRWALL_URL=https://weirwall.example
dir=$(mktemp -d)
target/debug/weirwall bridge "$WEIRWALL_URL" "$dir/pasiv.sock"
```

Point an existing Pasiv client at this socket. Use a fresh path in a
private directory. The bridge opens one authenticated `GET /stream` with
`Upgrade: weirwall/1` per connection. After HTTP 101, both directions carry raw
CBOR sequences. Each item passes through the weir, including
follow-up input and each upstream response. For one request and one
response, send a single CBOR item to `POST /call`.

## Register a weir

Send a CBOR `weirwall_weir::RegisterWeir` with `POST /weir`. Its `spec` fields
appear directly in the CBOR map. Supply `wasm` as a byte string, `upstreams`
as a map of 1–128 nonempty aliases to weir tokens, and `memory_size` in
bytes. The `configuration` and `secrets` fields are optional.
Both accept CBOR, default to `null` and share a 256 KiB encoded limit.
Weirwall stores configuration in plaintext and encrypts secrets with the
database key. Treat the whole body as secret.

Two optional fields control expiry. Each accepts a positive integer in seconds
(1–4294967295). Omit both to give the grant no deadline of its own.

- `ttl_seconds` sets a fixed lifetime from registration. Keepalives never extend it.
- `keepalive_seconds` sets the maximum gap between explicit keepalives. The
  first interval starts at registration. Send `POST /weir/keepalive` with
  the grant's weir token as Bearer before each deadline. A successful request starts
  a fresh interval for that grant alone. Calls, streams and keepalives for
  descendants do not reset it.

The first deadline reached deletes the grant and all descendants, closes
their active operations and frees their slots under `max_instances`.
Deadlines persist across restarts. Weirwall removes grants that expired
while it was offline at startup. A late keepalive returns 401 and cannot
restore the grant. A live grant without `keepalive_seconds` returns 400.

With Python's `cbor2` installed, this issues a count-only token for up to
one hour. Send the keepalive request regularly, for example every 30 seconds
for the 60-second interval below.

```sh
child=$(python3 - <<'PYTHON' | curl -fsS -H 'Content-Type: application/cbor' --data-binary @- "$WEIRWALL_URL/weir" | jq -er .token
import cbor2, os, pathlib, sys
wasm = pathlib.Path("target/wasm32-unknown-unknown/release/examples/count.wasm")
cbor2.dump(dict(wasm=wasm.read_bytes(), upstreams={"pasiv": os.environ["WEIRWALL_TOKEN"]},
                memory_size=65536, configuration="default",
                ttl_seconds=3600, keepalive_seconds=60),
           sys.stdout.buffer)
PYTHON
)
printf '\366' | curl -fsS -H "Authorization: Bearer $child" \
  --data-binary @- "$WEIRWALL_URL/call" | od -tx1
curl -fsS -X POST -H "Authorization: Bearer $child" "$WEIRWALL_URL/weir/keepalive"
```

The JSON result contains the weir `token` and a separate `log_token`.
Save the latter privately at registration if you need to read logs. The
example above discards it. A delegation survives restart, client
logout and access-token expiry. It keeps the original name-to-policy bindings.
Names are case-sensitive and local to each registration. For example, the
combine weir opens `count` and `pasiv` with the tokens bound to those names.
The name `pasiv` has no special meaning to Weirwall.
Changing a root policy affects its dependent grants on restart.

`DELETE /weir` permanently revokes the supplied token and all grants that
depend on it, directly or indirectly. Weirwall closes active operations for
all revoked tokens and reclaims their policies. If a grant has multiple
upstreams, revoking any one of them revokes the entire grant. Unrelated
grants remain valid.

At `max_instances` stored policies, issuance returns 503.
Registrations with byte-for-byte identical Wasm share one stored assembly
and runtime. Each registration still counts toward `max_instances` and
keeps its own configuration and upstreams. All connections use the largest
memory size requested for that assembly until its last grant is reclaimed.
Open connections grow on their next invocation. Synchronous handlers get
zero-filled extra bytes. The SDK extends the async heap in place.
Weirwall recompiles each assembly once on startup. Connections and their
memory are transient.

## Write a policy

Create a Rust library with `crate-type = ["cdylib"]` and a path dependency
on `weirwall-weir` in `weir/`. Build for `wasm32-unknown-unknown` in release
mode without imports or a start function.

```rust
use weirwall_weir::{Bytes, Context, Denial};

async fn handle(ctx: &Context, input: Bytes) -> Result<(), Denial> {
    if ctx.env().user.is_none() {
        return Err(Denial::new(403, "authorization denied"));
    }
    let connection = ctx.open("pasiv");
    connection.send(input);
    if let Some(bytes) = connection.recv().await? {
        ctx.respond(bytes);
    }
    Ok(())
}

weirwall_weir::export!(handle);
```

The SDK calls `handle` once per client connection with the first request.
Rust compiles the async function into a future. The SDK polls the same
future on each subsequent client message, upstream response or state update
result. Returning from `handle` ends the connection and cancels outstanding work.

Return `Err(Denial::new(code, message))` to deny the operation. The SDK
emits `Action::Deny { code, message }` for a denial and `Action::End` for
`Ok(())`. The host ignores later actions. Codes must be in 400–599 and
messages may contain up to 4096 UTF-8 bytes. Invalid denials fail without exposing their contents.
Messages are public, so keep credentials and internal diagnostics out of them.

`POST /call` returns the first response. A denial before any data sets the
HTTP status and sends the message as UTF-8 plain text. Ending without a
response still gives an empty 403. On an upgraded `/stream`, Weirwall sends
any earlier data, then a final CBOR map such as
`{"code": 403, "error": "authorization denied"}` and closes the stream.

`connection.recv().await` returns `Result<Option<Bytes>, UpstreamError>`.
Data arrives as `Ok(Some(bytes))` and end of stream as `Ok(None)`.
The `?` operator forwards an upstream's public denial unchanged and turns
an internal failure into a generic 502. Match `UpstreamError::Denied(denial)`
or `UpstreamError::Internal` to handle them yourself. Low-level handlers
receive `UpstreamResponse::Denied` or `UpstreamResponse::Error`.

The host supplies an environment with each event. `ctx.env()` returns an
owned copy for the current invocation.
You can modify that copy locally. Call it again after an await to see any
updates from the host. A saved copy retains the values it had when read.

Read `ctx.env().configuration` and `ctx.env().secrets` as
`weirwall_weir::Value`. The count example accepts a text namespace as
configuration. A weir that needs a private value can register with, for
example, `secrets={"api_key": os.environ["API_KEY"]}` in the Python call
above. Only give secrets to trusted weir code, which can read and forward
them. Named deployments read both fields from the private JSON file as plaintext.
Omitted values default to `Value::Null`. Delegations never
inherit either value from their upstreams.

The environment contains a user only when all roots have the same
subject. Read `user.sub` directly or decode `user.claims` with
`weirwall_weir::from_slice` to access the CBOR UserInfo response.
All grants for a subject use the latest verified identity record. A
subsequent login for that subject replaces its provider grant. Weirs
can read all claims, so expose only claims suitable for token holders.

Weirwall checks each underlying identity on demand, including on stream events.
After the claims TTL Weirwall fetches UserInfo again. It reuses the provider
access token while its known lifetime allows. On expiry, unknown lifetime
or a 401, Weirwall refreshes the grant before fetching UserInfo. A shorter
access token lifetime also shortens the claims TTL.
Concurrent requests for one subject share the refresh. Group freshness
depends on provider behavior and claim mappings. A policy requiring group
membership should deny missing or malformed groups and check the current
environment before each privileged action.

Weirwall denies access while fresh claims are unavailable. A transient failure
can be retried. After a permanent failure such as `invalid_grant` or a
subject mismatch, client sessions are invalidated and delegated grants
remain blocked until a new login for that subject.

Unknown CBOR environment fields are ignored. The SDK owns queued payloads
so they can cross an await. Each `ctx.open(name)` returns a distinct
`Connection`. The first `connection.send(bytes)` starts the operation and
later sends continue it. Use `connection.recv().await` for that stream's
next response or `ctx.recv().await` for the next client request.
The context buffers client requests. Each connection buffers its own replies
in arrival order. Dropping a connection discards its buffered replies and
ignores later replies for that ID. To relay in both directions, wait on
both receives with `futures_util::future::select`. See the proxy, namespace,
count and combine examples in `weir/examples/`.

For explicit state machines use `weirwall_weir::export!(sync call)` with
`fn call(env: Env, state: &mut [u8], event: Event<&[u8]>) -> Vec<Action>`.
The per-connection byte buffer starts zeroed. Borrowed input lasts for one invocation. Actions
run in order after logs commit. An empty list waits for another event.

## Private weir logs

Call `ctx.log(value)` with an `weirwall_weir::Value` or emit
`Action::Log(value)` from a synchronous handler. See `weir/examples/log.rs`.
Weirwall commits all records from one invocation together before processing
other actions, even if a response was queued first. Actions after a denial
or end are ignored. If encoding, compression or storage fails, the weir
immediately returns a 500 denial and skips its remaining actions.

Each CBOR map contains the guest value under `record`, a host `timestamp`
in Unix milliseconds and `weir_id`, the 32-byte SHA-256 digest of the token
presented to `/call` or `/stream`. Every upstream sees that same ID in its
own logs. Weirwall includes `sub` when the logging weir has an OIDC user,
including through delegation. The same identity rules as `env.user` apply.

Use the creator's `log_token` as the bearer for `GET /weir/logs`. It reads
only that registration and cannot invoke or delegate. Never share it with
callers or put it in guest configuration. For a deployment root, generate a
private random token prefixed with `log_` and set `log_token_sha256` in its
configuration to the standard Base64 encoding of the full token's SHA-256
digest.

An OIDC user can also call `GET /weir/logs` with their unscoped session
`access_token`. This returns all batches attributed to their subject across
roots and delegations, even after expiry or revocation of a weir. Signing
in again restores access to the same history. Shared roots return only
that user's batches. Records without a subject are available only through
the creator's log token. Weir tokens and static credentials cannot read logs.
Keep separate cursors for each user and each creator log token.

Each 200 response carries one zstd-compressed CBOR sequence
(`Content-Type: application/cbor-seq`, `Content-Encoding: zstd`). Pass its
`Weirwall-Log-Sequence` header as `?after=N` to read the next batch. A 204
means no further records are available. The private SQLite database retains
compressed logs across restarts, expiry and revocation. Logs have no
automatic retention limit. Avoid logging secrets and monitor disk usage.

## Shared weir state

A configured or delegated registration starts with `env.state = State { revision: 0, value: Value::Null }`.
Weirwall encrypts the CBOR state in SQLite and restores it on restart.
Registrations using the same Wasm have independent state. All users and
delegations reaching a configured weir share its state by name. Reusing the
name also reuses its state.

Each event supplies the latest committed snapshot. Save `let state = ctx.env().state;`
when reading the value. Pass that snapshot's revision to
`ctx.update(state.revision, value).await`, even if you waited for other
events while computing the replacement. Every successful write advances
the revision, including writes of the same value.

`UpdateResult::Success` means the replacement committed.
`UpdateResult::Conflict` means the supplied revision was stale and nothing
was written. Read the environment again and recompute any retry from fresh
state. A conflict cannot undo an upstream request.

For synchronous handlers, emit `Action::Update { revision, value }` and wait for
`Event::Updated(result)`. Only one update may be outstanding. Keep the
whole environment within 1 MiB, allowing room for varying user claims.
An oversized write fails the operation without committing. See
`weir/examples/state.rs` for a read and update loop.

## Forking a weir

A provisioning handler can give a client a token scoped to one instance.
After authorizing the request and provisioning the instance, use the ID
returned by the trusted upstream.

```rust
let token = ctx.fork(Value::Text(instance_id)).await?;
ctx.respond(to_vec(&token).unwrap());
```

Only the invoking handler receives the new bearer token. The second line
explicitly shares it with the client. The child runs the same code with
the same configuration, secrets, upstreams and identity. Its independent
encrypted state starts at revision zero with the value passed to `fork`.
The handler must check that state on every request and reject attempts
to provision again or access another instance. See `weir/examples/fork.rs`.

The fork follows the token that initiated the operation, including when
an upstream performs the fork. A scoped token's expiry, logout or rotation
invalidates its forks. A delegated token's deadlines, keepalive and
revocation govern its forks. A fork has no independent keepalive.
Use `DELETE /weir` with the fork token to revoke just that branch.
Forks persist across restarts and count toward `max_instances`.

Synchronous handlers emit `Action::Fork { state }` and receive
`Event::Forked(result)`. Only one fork may be outstanding per connection.
The complete child environment must fit within 1 MiB.

## Memory and limits

The host calls `weirwall_init` with the initial `memory_size` as a Wasm i32,
then snapshots the loaded sandbox. Before every message it restores that
snapshot. Hyperlight passes three byte buffers at fixed addresses in Wasm
memory, in order of connection image, CBOR environment and CBOR event.
The `weirwall` entry point takes a full-size image and returns the updated
image followed by a CBOR action array.

Async SDK modules also export `weirwall_compact`. When present, the host
calls it with the current memory limit as a fourth i32 argument. The first
image is four zero bytes. Later calls receive the previous image at the same
address. The SDK extends the heap to the limit before polling and removes
only the free tail afterward. Allocations stay in place, so gaps below live
allocations still count toward transfer size. The result starts with a
little-endian u32 image length, followed by that many image bytes and the
CBOR action array. The host validates both before replacing the saved image.

Globals and scratch allocations reset. The async context includes its pinned
future, queues, allocator metadata and heap. Size it for peak live allocations
including incoming items. Exhaustion traps that connection. Never reuse
images across modules or supply them from outside the host.

Wasm and individual CBOR items are limited to 4 MiB each, compiled modules
to 16 MiB and connection memory to 64 MiB. The encoded environment can occupy
up to 1 MiB. The event has room for a 4 MiB payload plus 128 bytes of
framing. The encoded action batch can occupy up to 5 MiB.
Initialization and each invocation get two CPU seconds apiece.
An invocation can return up to 128 actions. Each connection can open 128
upstream connections across the delegation tree. The first stream item and
the `/call` request body have a 30-second idle timeout. Calls and streams
end when the weir token expires or is revoked. While waiting to send an
upstream request, a weir can buffer two extra replies. A third reply during
that wait ends the operation to prevent deadlock.

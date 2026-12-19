# Inlet

Inlet runs on x86-64 and AArch64 Linux. The service account needs KVM and
access to Pasiv's Unix socket. Anyone who can reach that socket directly
can bypass Inlet. Keep it private.

## Build and run

Use stable Rust with rustup, Clang, libclang and LLVM tools on the build
host. Set `LIBCLANG_PATH` if libclang is outside the normal library paths.
Hyperlight builds its embedded guest with a separate Rust toolchain.

```sh
rustup toolchain install 1.94.1 --profile minimal --component rust-src,clippy
rustup target add wasm32-unknown-unknown
cargo build -p inlet-weir --examples --release --target wasm32-unknown-unknown
cargo build
cargo test --workspace
cargo test -- --ignored
```

The ignored delegation tests need KVM and the example modules. They use a
local OIDC provider and never contact a live Pasiv daemon.

Create a private JSON file, e.g. `inlet.json`, with mode 0600. Paths are
relative to the working directory. For a deployment without interactive
login, see [Static tokens](#static-tokens). For login, register Inlet with one OIDC provider
that supports authorization code flow with S256 PKCE and refresh tokens.
Set `public_url` to Inlet's public origin, without a trailing slash. Register
`<public_url>/callback` as the redirect URI with the provider. Use the exact issuer
(including any trailing slash). At startup Inlet discovers the authorization, token,
UserInfo and JWKS endpoints. The provider must issue RS256 or ES256 ID tokens
and return JSON UserInfo with a stable, case-sensitive `sub` and any required
claims such as `groups`. Include `openid` and request offline access using
the provider's scopes. Omit `client_secret` for a public client. When set,
Inlet authenticates with HTTP Basic at the token endpoint.

```json
{
  "listen": "127.0.0.1:8080",
  "public_url": "https://inlet.example",
  "pasiv": "/run/pasiv.sock",
  "weir": "target/wasm32-unknown-unknown/release/examples/namespace.wasm",
  "session_size": 1048576,
  "database": "/var/lib/inlet/grants.sqlite",
  "key_file": "/etc/inlet/identity.key",
  "claims_ttl_seconds": 60,
  "access_ttl_seconds": 300,
  "refresh_ttl_seconds": 2592000,
  "max_instances": 16,
  "oidc": {
    "issuer": "https://id.example",
    "client_id": "inlet",
    "client_secret": "replace-me",
    "scopes": ["openid", "offline_access", "profile", "groups"]
  }
}
```

Generate the key **once** in a private directory. Use a separate private
directory for SQLite. Both files must be owned by the service account
and inaccessible to other users.

```sh
(umask 077; set -C; openssl rand 32 > /etc/inlet/identity.key)
```

Back up the key separately. Inlet encrypts provider credentials and cached
claims with AES-256-GCM using the subject as associated data. It stores
SHA-256 digests of Inlet credentials. Subjects, policy links and Wasm are
visible in the database. Protect database integrity and allow only one
server per file. Inlet upgrades existing subject and delegation links on
startup to support static upstreams. Each subject stores a
digest of its issuer and client ID. Inlet refuses to open grants from another
registration, including subjects whose credentials have been disabled.

Run `target/debug/inlet serve inlet.json`. The listener speaks HTTP. For HTTP-only
use, set `listen` to a reachable address and use the same origin, such as
`http://inlet.lan:8080`, for `public_url`, `INLET_URL` and the bridge.
Register `http://inlet.lan:8080/callback` with a provider that accepts HTTP
redirects. If the provider also runs over HTTP, set `oidc.issuer` to its
exact HTTP issuer URL.

If the provider rejects an insecure redirect for a public client, terminate
TLS at the proxy, use the HTTPS origin for `public_url` and `INLET_URL`, and
register the matching HTTPS callback. An internal DNS name does not qualify
for a localhost exception. If the provider allows HTTP for confidential
clients on an isolated network, register Inlet as confidential with
`client_secret_basic` and set `oidc.client_secret` to the issued secret.
Setting a secret in Inlet alone cannot change the provider's registration.

Plain HTTP exposes credentials and session traffic to anyone who can
observe the connection. Use it only on a trusted, isolated network. For
other deployments, put Inlet behind HTTPS and forward HTTP/1.1 Upgrade
and Connection headers.
Keep authorization headers, cookies, login and callback query strings, and
bodies out of logs. Rate-limit session creation at the proxy.
Limit connections and upload rates at the proxy. Set service resource limits
appropriate for the instance count and workload.

Inlet accepts and stores Wasm. Each compilation starts a fresh copy of
Inlet via `/proc/self/exe`. Before reading the Wasm, the worker closes all
descriptors except its private memory file and installs a seccomp allowlist.
It cannot open files, create sockets, launch processes or map executable
memory. The worker has a 1 GiB address-space limit, 10 CPU seconds and a
15-second wall-clock deadline. Input is limited to 4 MiB and compiled output
to 16 MiB. Only Hyperlight loads the compiled code.

The service needs Linux with `memfd_create`, `close_range` and seccomp
filter support. Compilation fails if the sandbox cannot be installed.

## Assign OIDC weirs

For a single weir available to everyone, keep the configuration above.
To allow several weirs per login, replace the top-level `weir` and `session_size` fields
with an `oidc_weirs` object. For example, Alice can use both weirs,
Bob gets only `pasiv`, and everyone else is denied.

```json
{
  "oidc_weirs": {
    "pasiv": {
      "weir": "target/wasm32-unknown-unknown/release/examples/namespace.wasm",
      "session_size": 1048576,
      "subjects": ["alice", "bob"]
    },
    "operations": {
      "weir": "/etc/inlet/operations.wasm",
      "session_size": 65536,
      "subjects": ["alice"]
    }
  }
}
```

Use exact, case-sensitive provider `sub` values. Omitting `subjects` grants
that weir to **every signed-in user**. An empty list grants it to nobody.
Weir names can contain ASCII letters, digits, dots, underscores and hyphens.
The Pasiv CLI automatically requests a token for the weir named `pasiv`.
The original single-weir configuration uses this name too.

Restart Inlet to apply changes. A saved login can list and use newly assigned
weirs immediately, even when replacing the single weir with different names.
Keep names stable for scoped tokens and delegations. Removing an assignment
revokes its scoped tokens and disables dependent grants. Restoring it
reconnects unrevoked grants. Replacing the Wasm under an existing name
changes the policy for its existing tokens.

## Static tokens

Add a `static_tokens` array to the login configuration above, or use the
following configuration on its own. Both modes use the database and key
for persistent delegations. Without `oidc`, Inlet disables login, session
and refresh routes.

Generate a separate bearer token for each entry in a private shell. Give
the client the full `INLET_TOKEN` value. Put only the command's output
in `token_sha256` (standard Base64 of the SHA-256 digest, including the
`static_` prefix in the input and no newline).

```sh
export INLET_TOKEN="static_$(openssl rand -hex 32)"
printf '%s' "$INLET_TOKEN" | openssl dgst -sha256 -binary | openssl base64 -A
```

```json
{
  "listen": "127.0.0.1:8080",
  "pasiv": "/run/pasiv.sock",
  "database": "/var/lib/inlet/grants.sqlite",
  "key_file": "/etc/inlet/identity.key",
  "max_instances": 16,
  "static_tokens": [
    {
      "token_sha256": "REPLACE_WITH_BASE64_DIGEST",
      "weir": "target/wasm32-unknown-unknown/release/examples/count.wasm",
      "session_size": 65536,
      "configuration": "production"
    }
  ]
}
```

Each entry is a root weir with direct access to the Pasiv socket and no
OIDC user. The example grants only the VM count in `production`. The proxy
example would grant unrestricted socket access. Optional `configuration`
and `secrets` accept JSON values and default to null. Both are plaintext
in the private deployment file. Entries sharing a weir path and session
size share a runtime and receive separate environments.

Static tokens can call, stream and delegate. They have no expiry. Edit the
file and restart Inlet to change or remove them. Removing a token disables
every grant that depends on it, even indirectly or through just one of
several upstreams. Inlet keeps these grants in SQLite and counts them
toward `max_instances`. Restoring the same token digest reconnects unrevoked
grants to the currently configured weir. A new token digest starts a
separate chain. Use `DELETE /weirs` to revoke individual delegated tokens,
including while their static upstream is absent.

## Authenticate and renew

The CLI sends an empty `POST /session` to Inlet and saves the returned token
pair privately. A typical response looks like this.

```json
{
  "access_token": "access_…",
  "refresh_token": "refresh_…",
  "expires_in": 300,
  "login_url": "https://inlet.example/login?request=login_…"
}
```

Open `login_url` in the user's browser or print it for the user to open on
another device. Treat the link as private. It contains neither bearer token.
Only open links from your own terminal. Opening the link immediately redirects
to the configured provider. If you are already signed in, the provider may
authorize the originating CLI without any further interaction. The link is
single-use, so if a link scanner opens it first, start a new login.
The browser must accept cookies. Inlet checks the state and browser cookie,
exchanges the code using PKCE, validates the ID token signature, issuer,
audience, nonce and lifetime, and checks that UserInfo identifies the same
subject. Sign-in requires at least one assignment. The browser never
receives the CLI tokens. Inlet stores the provider credentials encrypted
and the CLI keeps the original token pair.

| Request | Input | Result |
| --- | --- | --- |
| `POST /session` | Empty | Pending Inlet token pair and login URL |
| `GET /session` | Login access token as Bearer | 202 while pending, then 200 with `{"sub":"alice","weirs":["operations","pasiv"]}` |
| `POST /session/token` | Login access token as Bearer and JSON `{"weir":"operations"}` | 200 with `{"access_token":"access_…","expires_in":240}`, or 403 for an unavailable name |
| `GET /session` | Scoped access token as Bearer | 200 with `{"sub":"alice","weir":"operations"}` |
| `POST /refresh` | Current Inlet refresh token as Bearer | Replacement pair |
| `DELETE /session` | Current login access or refresh token as Bearer | 204, invalidates the pair or cancels login |
| `DELETE /weirs` | Delegated token as Bearer | 204, revokes that token |

A pending session cannot access services, delegate or refresh. The access
lifetime in `expires_in` seconds starts at creation. Complete login before
it expires. Pending sessions are discarded on restart. If the callback
fails, start a new session. For an expired login access token, use the
refresh token to renew the pair.

Use the saved login access token to list assignments and request a separate
token for each weir. For example, with `INLET_URL` and `LOGIN_ACCESS` set
in a private shell, Alice can request an operations token.

```sh
curl -fsS -H "Authorization: Bearer $LOGIN_ACCESS" "$INLET_URL/session"
INLET_TOKEN=$(curl -fsS -H "Authorization: Bearer $LOGIN_ACCESS" \
  -H 'Content-Type: application/json' -d '{"weir":"operations"}' \
  "$INLET_URL/session/token" | jq -er .access_token)
export INLET_TOKEN
```

Use the scoped token for `/call`, `/stream` and delegation. It cannot
issue session tokens or refresh the login. It expires with the login access
token and is invalidated on rotation or logout. Request fresh scoped tokens
after rotation. Only the original single-weir configuration also accepts
the login access token directly for operations and includes `"weir":"pasiv"`
alongside `weirs` in the login response to `GET /session`.

Serialize client refreshes and replace both tokens together. Each rotation
starts a new refresh lifetime and invalidates the previous access token,
including its streams. Replaying a spent refresh token revokes the entire
client session. After losing a refresh response, sign in again. Other
client sessions and delegated tokens have independent lifetimes.

The OIDC root weir gets the provider subject in the environment supplied with
each event. The namespace example grants every signed-in user all Pasiv
operations within `user-<sub>`. Reserve this prefix for the provider. The
proxy example as a root grants full socket access.

## Use a token

Set `INLET_TOKEN` to an Inlet access, static or delegated token in a private shell.

```sh
export INLET_URL=https://inlet.example
dir=$(mktemp -d)
target/debug/inlet bridge "$INLET_URL" "$dir/pasiv.sock"
```

Point an existing Pasiv client at this socket. Use a fresh path in a
private directory. The bridge opens one authenticated `GET /stream` with
`Upgrade: pasiv/1` per connection. After HTTP 101, both directions carry raw
Pasiv CBOR sequences. Each item passes through the weir, including
follow-up input and each upstream response. For one request and one
response, send a single CBOR item to `POST /call`.

## Register a weir

Post a CBOR `inlet_weir::RegisterWeir` to `/weirs`. The body contains
the Wasm byte string, a map of 1–128 nonempty upstream names to bearer tokens,
the session size in bytes and optional `configuration` and `secrets` values.
Both accept CBOR, default to `null` and share a 256 KiB encoded limit.
Inlet stores configuration in plaintext and encrypts secrets with the
database key. Treat the whole body as secret. For example,
with Python's `cbor2` installed, this issues a count-only token.

```sh
child=$(python3 - <<'PYTHON' | curl -fsS -H 'Content-Type: application/cbor' --data-binary @- "$INLET_URL/weirs" | jq -er .token
import cbor2, os, pathlib, sys
wasm = pathlib.Path("target/wasm32-unknown-unknown/release/examples/count.wasm")
cbor2.dump(dict(wasm=wasm.read_bytes(), upstreams={"pasiv": os.environ["INLET_TOKEN"]},
                session_size=65536, configuration="default"), sys.stdout.buffer)
PYTHON
)
printf '\366' | curl -fsS -H "Authorization: Bearer $child" \
  --data-binary @- "$INLET_URL/call" | od -tx1
```

The JSON result contains `token`. A delegation survives restart, client
logout, access-token expiry and revocation of its upstream tokens. It
keeps the original name-to-policy bindings. Names are case-sensitive and
local to each registration. For example, the combine weir opens `count`
and `pasiv` using the tokens registered under those names.
Only deployment roots can reach Pasiv directly via `session.open("pasiv")`.
Changing a root policy affects its dependent grants on restart.

Revocation closes operations using that token. Revoke each descendant
separately to remove its access. Inlet reclaims a policy once no live
grant needs it. At `max_instances` stored policies, issuance returns 503.
Registrations with byte-for-byte identical Wasm share one stored assembly
and runtime. Each registration still counts toward `max_instances` and
keeps its own configuration and upstreams. All connections use the largest
session size requested for that assembly until its last grant is reclaimed.
Open connections grow on their next invocation. The host zeroes the extra
bytes and the SDK extends the async heap in place.
Inlet recompiles each assembly once on startup. Connections and their
session memory are transient.

## Write a policy

Create a Rust library with `crate-type = ["cdylib"]` and a path dependency
on `inlet-weir` in `weir/`. Build for `wasm32-unknown-unknown` in release
mode without imports or a start function.

```rust
use inlet_weir::{Bytes, Session, UpstreamResponse};

async fn handle(session: &Session, input: Bytes) {
    if session.env().user.is_none() {
        return session.deny(403, "authorization denied");
    }
    let connection = session.open("pasiv");
    connection.send(input);
    match connection.recv().await {
        UpstreamResponse::Data(bytes) => session.respond(bytes),
        UpstreamResponse::Denied { code, message } => session.deny(code, message),
        UpstreamResponse::Error => session.deny(502, "upstream error"),
        UpstreamResponse::End => (),
    }
}

inlet_weir::export!(handle);
```

The SDK calls `handle` once per client connection with the first request.
Rust compiles the async function into a future. The SDK polls the same
future on each subsequent client message or upstream response. Returning
from `handle` ends the connection and cancels outstanding work.

Use `session.deny(code, message)` or `Action::Deny { code, message }` to
end the operation. Return immediately after calling `deny`. The host ignores
later actions. Codes must be in 400–599 and messages may contain up to
4096 UTF-8 bytes. Invalid denials fail without exposing their contents.
Messages are public, so keep credentials and internal diagnostics out of them.

`POST /call` returns the first response. A denial before any data sets the
HTTP status and sends the message as UTF-8 plain text. Ending without a
response still gives an empty 403. On an upgraded `/stream`, Inlet sends
any earlier data, then a final CBOR map such as
`{"code": 403, "error": "authorization denied"}` and closes the stream.

A delegated weir receives a denial as a terminal `UpstreamResponse::Denied`.
It can forward the denial as shown above or replace it with its own message.
Transport and execution failures yield `UpstreamResponse::Error` without
internal details.

The host supplies an environment with
each event. `session.env()` returns an owned copy for the current invocation.
You can modify that copy locally. Call it again after an await to see any
updates from the host. A saved copy retains the values it had when read.

Read `session.env().configuration` and `session.env().secrets` as
`inlet_weir::Value`. The count example accepts a text namespace as
configuration. A weir that needs a private value can register with, for
example, `secrets={"api_key": os.environ["API_KEY"]}` in the Python call
above. Only give secrets to trusted weir code, which can read and forward
them. The OIDC root receives `Value::Null` for both fields. Delegations never
inherit either value from their upstreams.

The environment contains a user only when all roots have the same
subject. Read `user.sub` directly or decode `user.claims` with
`inlet_weir::from_slice` to access the CBOR UserInfo response.
All grants for a subject use the latest verified identity record. A
subsequent login for that subject replaces its provider grant. Weirs
can read all claims, so expose only claims suitable for token holders.

Inlet checks each underlying identity on demand, including on stream events.
After the claims TTL Inlet fetches UserInfo again. It reuses the provider
access token while its known lifetime allows. On expiry, unknown lifetime
or a 401, Inlet refreshes the grant before fetching UserInfo. A shorter
access token lifetime also shortens the claims TTL.
Concurrent requests for one subject share the refresh. Group freshness
depends on provider behavior and claim mappings. A policy requiring group
membership should deny missing or malformed groups and check the current
environment before each privileged action.

Inlet denies access while fresh claims are unavailable. A transient failure
can be retried. After a permanent failure such as `invalid_grant` or a
subject mismatch, client sessions are invalidated and delegated grants
remain blocked until a new login for that subject.

Unknown CBOR environment fields are ignored. The SDK owns queued payloads
so they can cross an await. Each `session.open(name)` returns a distinct
`Connection`. The first `connection.send(bytes)` starts the operation and
later sends continue it. Use `connection.recv().await` for that stream's
next response or `session.recv().await` for the next client request.
The session buffers client requests. Each connection buffers its own replies
in arrival order. Dropping a connection discards its buffered replies and
ignores later replies for that ID. To relay in both directions, wait on
both receives with `futures_util::future::select`. See the proxy, namespace,
count and combine examples in `weir/examples/`.

For explicit state machines use `inlet_weir::export!(sync call)` with
`fn call(env: Env, state: &mut [u8], event: Event<&[u8]>) -> Vec<Action>`.
The state starts zeroed. Borrowed input lasts for one invocation. Actions
run in order. An empty list waits for another event.

## Memory and limits

The host calls `inlet_init` with the initial session size as a Wasm i32,
then snapshots the loaded sandbox. Before each `inlet` invocation it restores
that snapshot. Hyperlight passes three byte buffers in order, each at a
fixed address in Wasm memory. They hold the current session image, the CBOR
environment and the CBOR event. Only the active lengths cross the sandbox
boundary. Output is the updated image followed by a CBOR action array.
Globals and scratch allocations reset. The async session includes its pinned
future, queues, allocator metadata and heap. Size it for peak live allocations
including incoming items. Exhaustion traps that connection. Never reuse
images across modules or supply them from outside the host.

Wasm and individual CBOR items are limited to 4 MiB each, compiled modules
to 16 MiB and session state to 64 MiB. The encoded environment can occupy
up to 1 MiB. The event has room for a 4 MiB payload plus 128 bytes of
framing. The encoded action batch can occupy up to 5 MiB.
Each invocation has two seconds and can return up to 128 actions. Each
connection can open 128 upstream connections across the delegation tree.
The first stream item and single calls have a 30-second timeout. Access-token streams
end at expiry. Revocation closes streams using the revoked credential.

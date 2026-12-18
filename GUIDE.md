# Siev

Siev runs on x86-64 Linux. The service account needs KVM and access to
Pasiv's Unix socket. Anyone who can reach that socket directly can bypass
Siev. Keep it private.

## Build and run

Use stable Rust with rustup, Clang, libclang and LLVM tools on the build
host. Set `LIBCLANG_PATH` if libclang is outside the normal library paths.
Hyperlight builds its embedded guest with a separate Rust toolchain.

```sh
rustup toolchain install 1.94.1 --profile minimal --component rust-src,clippy
rustup target add wasm32-unknown-unknown
cargo build -p siev-authlet --examples --release --target wasm32-unknown-unknown
cargo build
cargo test --workspace
cargo test -- --ignored
```

The last test needs KVM and the example modules. It starts a local OAuth
provider and a Pasiv socket fixture. It never contacts a live Pasiv daemon.

Create a private JSON file, e.g. `siev.json`, with mode 0600. Paths are
relative to the working directory. Register the exact callback URI with
an OAuth provider supporting authorization code, S256 PKCE, client credentials
in the token request body and a UserInfo endpoint returning a stable string
`sub`. Keep the provider fixed for a given namespace mapping.

```json
{
  "listen": "127.0.0.1:8080",
  "pasiv": "/run/pasiv.sock",
  "authlet": "target/wasm32-unknown-unknown/release/examples/namespace.wasm",
  "session_size": 1048576,
  "ttl_seconds": 3600,
  "max_instances": 16,
  "oauth": {
    "authorize_url": "https://id.example/authorize",
    "token_url": "https://id.example/token",
    "userinfo_url": "https://id.example/userinfo",
    "redirect_uri": "https://siev.example/callback",
    "client_id": "replace-me",
    "client_secret": "replace-me",
    "scope": "openid"
  }
}
```

Run `target/debug/siev serve siev.json`. The listener speaks HTTP. For remote
use put it behind HTTPS and forward HTTP/1.1 Upgrade and Connection headers.
Keep bearer tokens, callback query strings and response bodies out of logs.
Limit connections and upload rates at the proxy. The in-process compiler
handles untrusted bytecode before execution in Hyperlight. Set process
resource limits appropriate for the instance count and workload.

Open `https://siev.example/login` in a browser. After sign-in, copy the returned
`token` into `SIEV_TOKEN` in a private shell. The configured root authlet gets the provider subject
in the environment supplied with each event. The namespace example grants
every signed-in user all Pasiv operations within `user-<sub>`. Reserve this
prefix for the provider. The proxy example as a root grants full socket access.

## Use a token

```sh
export SIEV_URL=https://siev.example
dir=$(mktemp -d)
target/debug/siev bridge "$SIEV_URL" "$dir/pasiv.sock"
```

Point an existing Pasiv client at this socket. Use a fresh path in a
private directory. The bridge opens one authenticated `GET /stream` with
`Upgrade: pasiv/1` per connection. After HTTP 101, both directions carry raw
Pasiv CBOR sequences. Each item passes through the authlet, including
follow-up input and each upstream response. For one request and one
response, send a single CBOR item to `POST /call`.

## Register an authlet

Post a CBOR `siev_authlet::RegisterAuthlet` to `/authlets`. The body contains
the Wasm byte string, an ordered array of 1–128 upstream bearer tokens, and
the session size in bytes. Treat the whole body as secret. For example,
with Python's `cbor2` installed, this issues a count-only token.

```sh
child=$(python3 - <<'PYTHON' | curl -fsS -H 'Content-Type: application/cbor' --data-binary @- "$SIEV_URL/authlets" | jq -er .token
import cbor2, os, pathlib, sys
wasm = pathlib.Path("target/wasm32-unknown-unknown/release/examples/count.wasm")
cbor2.dump(dict(wasm=wasm.read_bytes(), upstreams=[os.environ["SIEV_TOKEN"]],
                session_size=65536), sys.stdout.buffer)
PYTHON
)
printf '\366' | curl -fsS -H "Authorization: Bearer $child" \
  --data-binary @- "$SIEV_URL/call" | od -tx1
```

The JSON result contains `token` and `expires_in`. The child expires with
the earliest upstream. Slot numbers start at zero. Only a configured root
can reach Pasiv directly, through slot zero. Every other slot routes through
the corresponding upstream policy. Tokens disappear on restart. At capacity,
issuance returns 503 until a slot expires.

## Write a policy

Create a Rust library with `crate-type = ["cdylib"]` and a path dependency
on `siev-authlet` in `authlet/`. Build for `wasm32-unknown-unknown` in release
mode without imports or a start function.

```rust
use siev_authlet::{Session, UpstreamResponse};

async fn call(session: &Session) {
    if session.env().user.is_none() {
        return;
    }
    let input = session.recv().await;
    if let UpstreamResponse::Data(bytes) = session.request(0, input).await {
        session.respond(bytes);
    }
}

siev_authlet::export!(call);
```

Each connection starts one future. The host supplies an environment with
each event. `session.env()` returns an owned copy for the current invocation.
You can modify that copy locally. Call it again after an await to see any
updates from the host. A saved copy retains the values it had when read.

The environment contains a user only
when every root has the same case-sensitive subject. `user.sub` gives direct
access to the subject. Decode `user.claims` with `siev_authlet::from_slice`
to read the entire CBOR UserInfo map, including `sub`. This is a snapshot
from login. When profiles for the same subject differ, the first upstream's
snapshot wins. Delegated authlets can read every claim, so request only
scopes whose claims may be shared with token holders.

Unknown CBOR environment fields are ignored. The SDK owns queued payloads so they can cross an await. Use
`open` to start multiple requests, `response(id)` to read a specific stream,
or `event()` to receive the next request or response in arrival order.
`send(slot, id, bytes)` continues an active stream on the same slot.
Responses carry data, end or error. Returning ends the connection and
cancels outstanding work. See the proxy, namespace, count and combine
examples in `authlet/examples/`.

For explicit state machines use `siev_authlet::export!(sync call)` with
`fn call(env: Env, state: &mut [u8], event: Event<&[u8]>) -> Vec<Action>`.
The state starts zeroed. Borrowed input lasts for one invocation. Actions
run in order. An empty list waits for another event.

## Memory and limits

The host calls `siev_init` with CBOR `session_size`, then snapshots the
loaded sandbox. Before each `siev` invocation it restores that snapshot.
Input is the fixed-size session image followed by two CBOR items, the
environment and the event, in that order. Output is
the updated image followed by a CBOR action array. The SDK reserves the same
linear-memory address for every poll.
Globals and scratch allocations reset. The async session includes its pinned
future, queues, allocator metadata and heap. Size it for peak live allocations
including incoming items. Exhaustion traps that connection. Never reuse
images across modules or supply them from outside the host.

Wasm and individual CBOR items are limited to 4 MiB each, compiled modules
to 16 MiB and session state to 12 MiB. The environment and event together
can occupy up to 5 MiB, as can the encoded action batch.
Each invocation has two seconds and can return up to 128 actions. Each
connection can open 128 upstream connections across the delegation tree.
The first stream item and single calls have a 30-second timeout. Streams
end at token expiry.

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
`token` into `SIEV_TOKEN` in a private shell. The configured authlet runs once
per login and can reject the subject in `init`. The namespace example grants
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
Pasiv CBOR sequences. A forwarding policy authorizes the initial item and
the entire operation it opens. Follow-up items on that connection pass
through without additional policy checks. This relies on Pasiv's
one-operation-per-connection contract.

For one request and one response, send a single CBOR item to `POST /call`.
For example, the following creates a count-only token and sends CBOR null
to it. The result is a CBOR integer.

```sh
child=$(curl -fsS -H "Authorization: Bearer $SIEV_TOKEN" \
  --data-binary @target/wasm32-unknown-unknown/release/examples/count.wasm \
  "$SIEV_URL/authlets" | jq -er .token)
printf '\366' | curl -fsS -H "Authorization: Bearer $child" \
  --data-binary @- "$SIEV_URL/call" | od -tx1
```

Every token can upload a core Wasm module to `POST /authlets` and receive
`{"token":"…","expires_in":…}`. A child can only call the issuing instance.
A grandchild of the count policy can never ask Pasiv directly. All descendants
share the root expiry. Tokens and instance state live in memory and disappear
on restart. At capacity, issuance returns 503 until a slot expires.

## Write a policy

Create a Rust library with `crate-type = ["cdylib"]` and a path dependency
on `siev-authlet` in `authlet/`. Build for `wasm32-unknown-unknown` in release
mode. Use ordinary Rust fields for per-token state. No imports or start
function are allowed. For example, to force a fixed namespace:

```rust
use siev_authlet::{Action, Authlet, Bytes, with_namespace};

#[derive(Default)]
struct Team;

impl Authlet for Team {
    fn request(&mut self, bytes: Bytes) -> Action {
        with_namespace(&bytes, "build")
    }
}

siev_authlet::export!(Team);
```

See `authlet/examples/` for complete policies. Use `Forward(bytes)` to
pass the operation through unchanged, `Deny` to refuse it, or `Reply(bytes)`
to return one value locally. With `Call { request, context }`, the host
passes the first upstream item back to `response(context, response)`.
Return another Call to aggregate multiple results. Keep intermediate
results in context because operations can interleave between callbacks.
A denial or failure upstream ends the operation.

Uploads, policy request and reply items, and contexts are limited to
4 MiB each. Compiled modules are limited to 16 MiB. A guest invocation
gets two seconds. Initial dispatch has a 30-second deadline and a budget of
128 steps, including parent calls and resumptions. Open streams end at
token expiry. Forwarded stream responses bypass the single-item size limit.

# HTTP upstream spike

A standalone Linux harness runs an import-free Rust Weir guest. It leaves the
Inlet server, registration rules and other workspaces unchanged. The only guest
entry point is a demo GET that returns the HTTP status and body length.

## Guest API

```rust
let request = http::Request::post("https://example.com/items")
    .header("content-type", "application/json")
    .body(br#"{"id":42}"#.to_vec())?;
let response: http::Response<Vec<u8>> = weir_http::send(session, request).await?;
```

Use the async adapter for code that can accept an injected transport. The host
owns DNS, TCP, TLS and connection pooling. A library using Tower could wrap
`send` in a local service if it accepts a borrowed, non-Send future.
`Session` uses Rc and RefCell. Libraries requiring a concrete reqwest client
would need a transport hook. Reqwest 0.12's browser Wasm backend calls JS
fetch, and Inlet rejects Wasm imports.

Each request opens a fresh ID on the named upstream `http`. One CBOR Call goes
out in Action::Request and one CBOR Reply comes back in UpstreamResponse::Data.
Transport failures use UpstreamResponse::Error. The guest completes after that
event. HTTP errors such as 404 remain ordinary responses. The wire format
preserves repeated headers and binary values. It omits HTTP version, extensions
and trailers. Bodies are buffered. No upgrades, CONNECT or streaming.

## Reproduce

From `inlet/spikes/http` with the wasm32-unknown-unknown target installed, run

```sh
cargo build --locked --release --lib --target wasm32-unknown-unknown
cargo test --locked
cargo test --locked buffered_response -- --ignored --nocapture
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_OPT_LEVEL=2 cargo build --locked --release
for scheme in http https; do
    for requests in 1 8; do
        target/release/weir-http "$scheme://example.com/" "$requests" 32
    done
done
```

Arguments are URL, concurrent requests (1–32) and session KiB (default 512).
The 32 KiB setting is for small demo responses only. An undersized session can
trap the guest. The offline buffered_response test tries a 64 KiB synthetic
404 body and two repeated headers. A 128 KiB session trapped and 192, 256
and 512 KiB succeeded. Header counts and other guest allocations matter too.

## Resource model

The harness instantiates Wasmi afresh on each poll and transfers only the session
image, mimicking snapshot restore. It runs the first polls sequentially, executes
the HTTP requests concurrently on a single Tokio thread with one shared client,
then resumes the guests sequentially. Every suspended guest retains one session
image. Two polls transfer four images in total, or 128 KiB at the measured size.
At 512 KiB, eight suspended sessions alone account for 4 MiB. Budget separately
for queued messages, request and response buffers, sockets and TLS.

Inlet's guest allocator reserves 64 MiB for the maximum session plus 1 MiB for
the environment and about 4 MiB for the event. Wasmi touches that space when
allocating linear memory. This dominates the process high-water mark, even for
a single small request. Inlet shares a Hyperlight runtime across sessions of
the same policy. The harness does not measure Hyperlight or its snapshot costs.

## Sample measurements

One optimized Linux x86-64 process per row, one cold batch per process, the
same 409,529-byte Wasm module and 32 KiB session size. All 18 GETs returned
200 with a 577-byte body.

| Scheme | Concurrent | Batch wall ms | Client + network CPU ms | RSS increase MiB | Process peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP | 1 | 18.9 | 1.68 | 2.13 | 77.5 |
| HTTP | 8 | 18.7 | 4.42 | 2.39 | 78.2 |
| HTTPS | 1 | 28.9 | 4.19 | 2.68 | 78.4 |
| HTTPS | 8 | 46.1 | 24.78 | 3.19 | 79.1 |

Wall time covers dispatch through receipt of all replies. CPU includes client
setup and excludes both Wasm polls. RSS increase is Linux VmRSS after receipt
minus VmRSS before creating the shared client, including code pages, DNS,
pool and buffered replies. It misses transient allocations. Process peak is
VmHWM across all phases. These cold samples cannot establish a marginal
per-socket cost, steady-state throughput or a production latency distribution.

## Boundaries

The host checks canonical IP literals and supplies only filtered socket addresses
from DNS to the connector. It skips proxies and returns redirects to the guest.
It rejects URL credentials, host overrides and framing headers. The timeout is
10 seconds, with a 64 KiB encoded request limit, 64 KiB response body limit and
80 KiB encoded reply limit. The reply limit is checked after encoding. These
are prototype limits, not guarantees on peak allocations.

Before deployment, bind the upstream to an explicit capability, constrain
network routes at the egress boundary and budget requests, bytes, open sockets
and idle connections across destinations and tenants. Public IP classification
alone cannot identify private services on public addresses or local routing
overrides. Keep Inlet credentials out of the outbound client. A guest with
access to secrets and arbitrary public HTTP can send those secrets off site.

## Alternative transport with TLS on the host

The `connect` guest runs Hyper's HTTP/1 client. A small adapter implements
`hyper::rt::Read` and `Write` over a Weir connection. The same guest task
polls the Hyper driver and the request future. The demo sends one GET, counts
body frames as they arrive, and returns the status and byte count. Hyper handles
HTTP framing, including chunk decoding. The host TLS path uses tokio-rustls
with public roots, checks the certificate against the requested name and
connects directly to a filtered public address. There is no plaintext fallback.

The complete protocol for one stream uses the existing Weir actions and events.

1. Open `session.open("tls")`. The first Request carries a CBOR map
   `{host: "example.com", port: 443}`.
2. Further Requests on the same ID carry CBOR byte strings. The first can
   accompany the connect action in the same poll. The host completes the TLS
   handshake before writing any queued bytes. There is no connected event.
3. Each Data event carries one CBOR byte string of decrypted stream data, up
   to 8192 bytes. Boundaries are arbitrary. End signals EOF and Error signals
   failure. The guest finishes when Hyper completes the response. The harness
   then drops the socket.

The host sees the plaintext stream but has no HTTP metadata in this protocol.
A TLS capability allows other application protocols too. The guest controls
the HTTP Host header independently of the TLS name. HTTP method, header and
redirect policy cannot be enforced by this transport alone.

The harness starts one socket per operation. It batches first reads to sample
memory, then drives subsequent reads sequentially, with a ten-second timeout
per transfer and a 128-poll limit. It does not implement pooling, half-close,
HTTP/2 negotiation, general full-duplex scheduling or write backpressure.
A production implementation would need connection and byte budgets, a total
deadline and a way to close one stream while keeping the guest alive.

### Run both variants

```sh
cargo build --locked --release --lib --example connect --target wasm32-unknown-unknown
cargo test --locked -- --include-ignored
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_OPT_LEVEL=2 cargo build --locked --release
target/release/weir-http https://example.com/ 8 32
target/release/weir-http https://example.com/ 8 32 tls
```

### Side-by-side results

One cold process per row after rebuilding both guests. All GETs returned 200
and 577 body bytes. The HTTP guest was 409,229 bytes and the Hyper guest
417,280 bytes. Both used 32 KiB sessions for these small replies.

| HTTP implementation | Requests | Network CPU ms | Guest CPU ms | RSS increase MiB | Polls total |
| --- | ---: | ---: | ---: | ---: | ---: |
| Host reqwest | 1 | 4.36 | 0.38 | 2.81 | 2 |
| Guest Hyper | 1 | 3.93 | 0.37 | 2.03 | 2 |
| Host reqwest | 8 | 26.03 | 2.82 | 3.35 | 16 |
| Guest Hyper | 8 | 24.73 | 2.99 | 2.45 | 17 |

Guest CPU measures time inside Wasmi's inlet calls, excluding initialization
and image transfers. Network CPU and RSS are sampled through the first read
in TLS mode and through the complete response in HTTP mode. One of eight TLS
requests needed a second read, excluded from its network measurement. Treat
these as rough costs. They do not measure warm reuse or establish a winner.
The TLS build uses the same ring provider as the original reqwest setup.
Rustls warns that this provider lacks post-quantum support.

For the synthetic 64 KiB 404 body the buffered test succeeded with a 192 KiB
session and two polls (768 KiB of session copies). The Hyper test streamed the
body using a 64 KiB session, consuming two fragments for the headers, eight
8 KiB body fragments and one terminator. Including the initial poll that is
12 polls and 1,536 KiB of session copies. The copy calculation counts input
and output images, excluding event and action data. Fragmentation, session
size and whether the guest retains the body all affect this tradeoff.

## Inlet on KVM

The ignored tests in `kvm.rs` run each guest as a static root using the real
Inlet compiler worker, Hyperlight sandbox, snapshot restore, authentication,
HTTP router and operation dispatcher. A test-only binding supplies the selected
root upstream. No production token gains network access. The TLS binding
forwards each read of up to 8192 bytes as one event.

From the Inlet directory, with normal Inlet build prerequisites, public HTTPS
access and permission to open /dev/kvm, run each test in a separate process.

```sh
(cd spikes/http && cargo build --locked --target-dir target --release --lib --example connect --target wasm32-unknown-unknown)
cargo test --locked -- --ignored --exact transport::kvm::guest_http --nocapture
cargo test --locked -- --ignored --exact transport::kvm::host_http --nocapture
```

On this x86-64 machine the tests ran as the regular user with group kvm.
The Wasm guests used the release profile. The native Inlet test executable
used Cargo's unoptimized test profile. These timings describe this setup.
They cannot predict release throughput.

### Live HTTPS

Each test sent one authenticated POST to /call, then eight concurrent POSTs
sharing the same runtime. All 18 returned the expected CBOR summary of status
200 and 577 bytes from example.com. Both guests used 32 KiB sessions.

| HTTP implementation | Load | Single wall | Eight wall | Eight CPU | RSS after eight | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Host reqwest | 4.80 s | 50.9 ms | 308 ms | 81 ms | 90.6 MiB | 120.8 MiB |
| Guest Hyper | 5.38 s | 47.6 ms | 322 ms | 91 ms | 90.8 MiB | 120.8 MiB |

Load includes Server::open, compilation and sandbox initialization. Peak RSS
occurred during startup. Memory and CPU refer to the whole test process,
including the loopback client. One sample per batch, with connection reuse
possible for reqwest. Different sessions can wait for network I/O concurrently
but calls into one runtime share its sandbox mutex.

### Replay without network I/O

Each test then drives the loaded instance through Connection::invoke on a
fresh session seven times per case. Medians include snapshot restore, session
and event transfers, guest execution and action decoding. They exclude the
HTTP router, authentication and outbound I/O.

| Body | HTTP implementation | Session | Polls | Wall | Process CPU |
| --- | --- | ---: | ---: | ---: | ---: |
| 577 B | Host reqwest | 32 KiB | 2 | 36.1 ms | 7.93 ms |
| 577 B | Guest Hyper | 32 KiB | 2 | 35.9 ms | 7.85 ms |
| 64 KiB | Host reqwest | 192 KiB | 2 | 39.9 ms | 12.51 ms |
| 64 KiB | Guest Hyper | 64 KiB | 12 | 239.5 ms | 51.15 ms |

The large Hyper case deliberately splits the headers across two events,
delivers eight 8 KiB fragments, then a chunk terminator. The host HTTP case
delivers one complete reply. This compares two buffering strategies, with
different session sizes. A 64 KiB response need not take exactly 12 polls.

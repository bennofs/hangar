# Unison weir spike

The question is whether code emitted by Warp can run through Inlet's existing
compiler and Hyperlight sandbox. This experiment uses a zero-length session
and a single byte in each request and response. The WAT adapter assumes this
exact CBOR shape. Do not register these fixtures as policies.

## Reproduce

Use the normal Inlet build prerequisites and KVM access. Put UCM 2.0.2,
wasm-tools 1.264.0 and Binaryen wasm-opt 134 on PATH. From the repository root
run

```sh
spikes/unison/build.sh
cargo test unison_probe -- --ignored --nocapture
```

The first build downloads Warp 1.4.2 from Unison Share into an isolated
codebase under `target/unison/db`. Remove that directory to retry an
interrupted installation. UCM output is in `target/unison/build.log`.
The test prints a diagnostic for each module. It needs the generated files
to exercise the spike.

## How it works

The Unison program exposes three functions so Warp includes them in one
module. The build keeps debug names, removes the JavaScript-facing exports,
and adds one direct call per guest to a named internal Unison function.
The adapter boxes the input as a Warp Nat and writes the low byte of the
result. Binaryen can then discard unreachable runtime code and imports.
This relies on Warp's internal names, Nat representation and wasm-tools
text formatting. It is a compiler experiment, not a stable interface.

## Results

| Module | Bytes | Inlet result |
| --- | ---: | --- |
| Raw Warp | 86,653 | Rejected at the import check, 665 imports |
| Identity | 173 | Passed six Hyperlight calls |
| Increment | 176 | Passed six Hyperlight calls, including 255 wrapping to 0 |
| Clamp to 127 | 216 | No imports, rejected during precompilation because Wasm GC is disabled |

The clamp retains boxed Nat values across the two branches. The final Wasm
contains struct allocations and field reads. Even this small example shows
that removing JavaScript dependencies alone is insufficient. The experiment
does not establish that every conditional fails.

For a general SDK, first test a compiler path that lowers Unison values to
scalars or linear memory without relying on optimization to erase allocations.
Use clamp as the first regression case, followed by a variable-length byte
payload and a real Event/Action codec. No Inlet runtime changes were needed
for the two passing examples.

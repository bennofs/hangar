#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
out=target/unison
mkdir -p "$out"
(
    cd "$out"
    if [[ ! -d db ]]; then
        printf '%s\n' 'lib.install @dfreeman/warp/releases/1.4.2' exit |
            ucm -C db --no-file-watch
    fi
    printf '%s\n' 'load ../../spikes/unison/probe.u' 'run spikeBuild' exit |
        ucm -c db --no-file-watch > build.log
)
# UCM can put terminal control sequences before the base64 magic.
grep -oE 'AGFzbQ[A-Za-z0-9+/=]+' "$out/build.log" | base64 -d > "$out/warp.wasm" || {
    cat "$out/build.log" >&2
    exit 1
}
wasm-tools print "$out/warp.wasm" > "$out/warp.wat"
for name in identity bump clamp; do
    # Keep Warp's declarations and replace the JS-facing exports.
    {
        sed '/^  (export /d;$d' "$out/warp.wat"
        sed "s/PROBE/$name/" spikes/unison/guest.wat
        echo ')'
    } > "$out/$name.wat"
    wasm-tools parse "$out/$name.wat" -o "$out/$name.raw.wasm"
    wasm-opt "$out/$name.raw.wasm" --all-features --disable-custom-descriptors \
        --closed-world -O4 -O4 -o "$out/$name.wasm"
done

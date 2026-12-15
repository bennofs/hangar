# Sourced before allocating test resources. sudo often omits Nix from PATH.
if ! command -v jq >/dev/null; then
  nix_build=$(command -v nix-build || echo /nix/var/nix/profiles/default/bin/nix-build)
  if [[ -x $nix_build ]] && jq_bin=$(
    cd "$(dirname "${BASH_SOURCE[0]}")/.." &&
    "$nix_build" --no-out-link --expr 'import (import ./pin.nix) {}' -A jq.bin
  ); then
    export PATH="$jq_bin/bin:$PATH"
  fi
  unset nix_build jq_bin
fi
if ! jq --version >/dev/null 2>&1; then
  echo "Tests require jq. Install jq on the test host or make nix-build available to root." >&2
  exit 2
fi

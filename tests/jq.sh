# Sourced before allocating test resources. sudo often omits Nix from PATH.
if ! command -v jq >/dev/null; then
  if jq_bin=$(PATH="$PATH:/nix/var/nix/profiles/default/bin" "$(dirname "${BASH_SOURCE[0]}")/../build" .#jq); then
    export PATH="$jq_bin/bin:$PATH"
  fi
  unset jq_bin
fi
if ! jq --version >/dev/null 2>&1; then
  echo "Tests require jq. Install jq on the test host or make nix available to root." >&2
  exit 2
fi

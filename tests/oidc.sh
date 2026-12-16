#!/usr/bin/env bash
# Independent KVM-required access checks with an ephemeral local issuer.
set -euo pipefail
test -c /dev/kvm
test "$(id -u)" = 0
bin=$1
source "$(dirname "$0")/jq.sh"
PASIV_ROOT=$(mktemp -d "${2:?provide a reflink directory}/pasiv.XXXXXXXX")
export PASIV_ROOT
export PASIV_RUN=$(mktemp -d /run/pasiv.XXXXXXXX)
export PASIV_LOCAL_UID=${SUDO_UID:-65534}
export PASIV_CLIENT_ID=pasiv-cli PASIV_AUDIENCE=pasiv-test
export XDG_STATE_HOME="$PASIV_RUN/state"
mkdir -m 700 "$XDG_STATE_HOME"
chown "$PASIV_LOCAL_UID" "$XDG_STATE_HOME"
export PASIV_JWKS=$PASIV_ROOT/keys.json
unset PASIV_TOKEN PASIV_SCOPE PASIV_HOST
export XDG_CONFIG_HOME="$PASIV_RUN/config"
mkdir -p "$XDG_CONFIG_HOME/pasiv"
chmod 755 "$PASIV_RUN"
cleanup() {
  if [[ -n ${broker:-} ]]; then kill "$broker" || :; wait "$broker" || :; fi
  if [[ -n ${provider:-} ]]; then kill "$provider" || :; wait "$provider" || :; fi
  rm -rf "$PASIV_ROOT" "$PASIV_RUN"
}
trap cleanup EXIT
export CURL_CA_BUNDLE="$PASIV_RUN/ca.pem" NO_PROXY=127.0.0.1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$PASIV_ROOT/tls.key" -out "$CURL_CA_BUNDLE" 2>/dev/null
chmod 644 "$CURL_CA_BUNDLE"
python3 "$(dirname "$0")/device_issuer.py" & provider=$!
for _ in {1..100}; do if test -s "$PASIV_ROOT/issuer"; then break; fi; sleep .05; done
PASIV_ISSUER=$(cat "$PASIV_ROOT/issuer")
export PASIV_ISSUER
p() { setpriv --reuid "$PASIV_LOCAL_UID" --regid "$PASIV_LOCAL_UID" --clear-groups "$bin" "$@"; }
b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# The signing key exists only in this test's private directory.
issuer=$PASIV_ROOT/issuer.pem
openssl genrsa -out "$issuer" 2048 2>/dev/null
modulus=$(openssl rsa -in "$issuer" -noout -modulus)
n=$(printf '%b' "$(sed 's/../\\x&/g' <<<"${modulus#Modulus=}")" | b64)
printf '{"keys":[{"kty":"RSA","kid":"fixture","e":"AQAB","n":"%s"}]}' "$n" >"$PASIV_JWKS"
header=$(printf '{"alg":"RS256","kid":"fixture"}' | b64)
claims=$(printf '{"iss":"%s","aud":"%s","sub":"member","exp":%d}' "$PASIV_ISSUER" "$PASIV_AUDIENCE" "$(($(date +%s)+600))" | b64)
sig=$(printf '%s' "$header.$claims" | openssl dgst -sha256 -sign "$issuer" | b64)
token=$header.$claims.$sig
claims=$(printf '{"iss":"%s","aud":"%s","sub":"member","exp":%d}' "$PASIV_ISSUER" "$PASIV_AUDIENCE" "$(($(date +%s)+1200))" | b64)
sig=$(printf '%s' "$header.$claims" | openssl dgst -sha256 -sign "$issuer" | b64)
printf %s "$header.$claims.$sig" >"$PASIV_ROOT/renewed"
# Pass a kernel-assigned loopback listener using systemd's descriptor protocol.
python3 - "$(dirname "$bin")/pasivd" <<'PYTHON' &
import os, socket, sys
listener = socket.create_server(("127.0.0.1", 0))
with open(os.environ["PASIV_ROOT"] + "/address", "w") as out:
    print("127.0.0.1:%d" % listener.getsockname()[1], file=out)
os.dup2(listener.fileno(), 3)
os.set_inheritable(3, True)
os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS="1")
os.execl(sys.argv[1], sys.argv[1])
PYTHON
broker=$!
for _ in {1..100}; do if p ls >/dev/null 2>&1; then break; fi; sleep .02; done
address=http://$(cat "$PASIV_ROOT/address")
if p --host "$address" ls >"$PASIV_ROOT/output" 2>&1; then exit 1; fi
grep -Fq 'authentication required' "$PASIV_ROOT/output"
p scope team
if PASIV_TOKEN="$token" p --scope team ls; then exit 1; fi
invite=$(p --scope team key create)
PASIV_TOKEN="$invite" p --scope team ls
if PASIV_TOKEN="$invite" p --scope team key create; then exit 1; fi
# Check the error explicitly so a failed download cannot pass as a denial.
expect_import_error() {
  local expected=$1
  shift
  if p --scope team import test "$@" >"$PASIV_ROOT/output" 2>&1; then exit 1; fi
  grep -Fq "$expected" "$PASIV_ROOT/output"
}
truncate -s 512 "$PASIV_RUN/sector.raw"
PASIV_TOKEN="$invite" expect_import_error 'human membership required' "$PASIV_RUN/sector.raw" --raw --public
PASIV_HOST="$address" PASIV_TOKEN="$invite" p import uploaded "$PASIV_RUN/sector.raw" --raw
if PASIV_TOKEN="$token" p cp private --from team/uploaded; then exit 1; fi
if PASIV_TOKEN="$token" p scope team --join --key invalid; then exit 1; fi
p --scope team cp published --from uploaded --public
PASIV_TOKEN="$token" p cp local --from global/published
PASIV_TOKEN="$token" p cp published --from local --replace --public
if PASIV_TOKEN="$invite" p --scope global rm published; then exit 1; fi
p --scope global rm published
PASIV_TOKEN="$token" PASIV_INVITE="$invite" p scope team --join
PASIV_TOKEN="$token" p cp private --from team/image/uploaded
# Both human credentials reach registry validation without needing network access.
expect_import_error 'invalid registry import' docker://
PASIV_TOKEN="$token" expect_import_error 'invalid registry import' docker://
p --scope team key revoke "$(p --scope team key ls | jq -r '.[0]')"
PASIV_TOKEN="$token" p --scope team ls
if PASIV_TOKEN="$invite" p ls; then exit 1; fi
if PASIV_TOKEN="$token.invalid" p ls; then exit 1; fi
kill "$broker"; wait "$broker" || :
unset PASIV_LOCAL_UID
"$(dirname "$bin")/pasivd" --listen "${address#http://}" & broker=$!
for _ in {1..100}; do if PASIV_TOKEN="$token" "$bin" ls >/dev/null 2>&1; then break; fi; sleep .02; done
test ! -e "$PASIV_RUN/local"
PASIV_TOKEN="$token" "$bin" --scope team ls
PASIV_LOCAL_UID=${SUDO_UID:-65534}
printf '%s\n' "$address" >"$XDG_CONFIG_HOME/pasiv/host"
PASIV_HOST=unix PASIV_TOKEN="$token" p --host "$address" ls
printf %s "$token" >"$PASIV_ROOT/access"
p login >"$PASIV_ROOT/output" 2>&1 || { cat "$PASIV_ROOT/output"; exit 1; }
grep -Fq "$PASIV_ISSUER/verify" "$PASIV_ROOT/output"
grep -Fq TEST-CODE "$PASIV_ROOT/output"
if grep -Fq "$token" "$PASIV_ROOT/output"; then exit 1; fi
test "$(stat -c %a "$XDG_STATE_HOME"/pasiv/*)" = 600
# A TCP login must not authorize requests to the Unix API.
if PASIV_HOST=unix p ls; then exit 1; fi
PASIV_HOST=unix p logout
sleep 1
if PASIV_TOKEN=invalid p ls; then exit 1; fi
PASIV_TOKEN="$token" p --scope team ls
test ! -e "$PASIV_ROOT/refresh-count"
p --scope team ls & first=$!
p --scope team ls & second=$!
wait "$first"
wait "$second"
test "$(cat "$PASIV_ROOT/refresh-count")" = 1
state=$(find "$XDG_STATE_HOME/pasiv" -type f -print -quit)
test "$(stat -c %a "$state")" = 600
jq -e --rawfile renewed "$PASIV_ROOT/renewed" '.access_token == $renewed and .refresh_token == "rotated"' "$state"
sleep 2
p --scope team ls
test "$(cat "$PASIV_ROOT/refresh-count")" = 2
jq -e '.refresh_token == "rotated"' "$state"
sleep 2
if p ls >"$PASIV_ROOT/output" 2>&1; then exit 1; fi
grep -Fq 'run pasiv login' "$PASIV_ROOT/output"
touch "$PASIV_ROOT/no-refresh"
p login
p --scope team ls
printf %s invalid >"$PASIV_ROOT/access"
if p login; then exit 1; fi
touch "$PASIV_ROOT/deny"
if p login >"$PASIV_ROOT/output" 2>&1; then exit 1; fi
grep -Fq 'login declined' "$PASIV_ROOT/output"
p --scope team ls
p logout
test -z "$(find "$XDG_STATE_HOME/pasiv" -type f -print -quit)"
if p ls; then exit 1; fi
echo 'OIDC membership and device login checks passed'

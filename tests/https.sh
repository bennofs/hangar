#!/usr/bin/env bash
# End-to-end HTTPS and WebSocket checks on a dedicated systemd/KVM host.
set -euo pipefail
bin=$1
tmp=$(mktemp -d /run/pasiv-https.XXXXXXXX)
unit=${tmp##*/}
export PASIV_RUN=$tmp/run
export XDG_STATE_HOME=$tmp/state XDG_CONFIG_HOME=$tmp/config
unset PASIV_HOST PASIV_SCOPE PASIV_TOKEN
cleanup() {
  set +e
  if [[ -S $PASIV_RUN/local ]]; then
    "$bin" --host unix --scope team kill test >/dev/null 2>&1
  fi
  if [[ -n ${proxy:-} ]]; then kill "$proxy"; wait "$proxy"; fi
  systemctl stop "$unit.socket" "$unit.service" 2>/dev/null
  rm -rf "$tmp" "$store"
}
store=$(mktemp -d "${2:?provide a reflink directory}/pasiv.XXXXXXXX")
trap cleanup EXIT
read -r backend frontend < <(python3 - <<'PY'
import socket
listeners = [socket.create_server(('127.0.0.1', 0)) for _ in range(2)]
print(*(s.getsockname()[1] for s in listeners))
PY
)
systemd-run --collect --unit="$unit" --socket-property="ListenStream=127.0.0.1:$backend" \
  -E PASIV_ROOT="$store" -E PASIV_RUN -E PASIV_LOCAL_UID=0 "$(dirname "$bin")/pasivd"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=IP:127.0.0.1 -addext basicConstraints=CA:FALSE \
  -keyout "$tmp/tls.key" -out "$tmp/ca.pem" 2>/dev/null
cat >"$tmp/nginx.conf" <<CONF
daemon off;
pid $tmp/nginx.pid;
error_log stderr;
events {}
http {
  access_log off;
  server {
    listen 127.0.0.1:$frontend ssl;
    ssl_certificate $tmp/ca.pem;
    ssl_certificate_key $tmp/tls.key;
    location / {
      proxy_pass http://127.0.0.1:$backend;
      proxy_http_version 1.1;
      proxy_set_header Upgrade \$http_upgrade;
      proxy_set_header Connection "upgrade";
    }
  }
}
CONF
nginx -p "$tmp" -c "$tmp/nginx.conf" & proxy=$!
host=https://127.0.0.1:$frontend
for _ in {1..100}; do if test -s "$tmp/nginx.pid"; then break; fi; sleep .02; done
if "$bin" --host "$host" ls >"$tmp/output" 2>&1; then exit 1; fi
grep -q 'TLS handshake failed' "$tmp/output"
export SSL_CERT_FILE=$tmp/ca.pem
# The first HTTP request activates the service.
test "$(curl --noproxy '*' --cacert "$SSL_CERT_FILE" -sS -o /dev/null -w '%{http_code}' "$host/v1/instances")" = 401
"$bin" scope create team
key=$("$bin" --scope team key create)
remote() { PASIV_TOKEN=$key "$bin" --host "$host" "$@"; }
remote ls
remote run foreground --initrd --blank 4MiB -- echo ready | grep -qx ready
# Use an independent REST client with just the required fields and overrides.
curl --noproxy '*' --cacert "$SSL_CERT_FILE" -fsS -H "Authorization: Bearer $key" \
  --json '{"name":"test","initrd":true,"blank":4194304,"command":["sleep","120"]}' "$host/v1/vms" >/dev/null
printf 'over wss\n' | remote exec test cat | grep -qx 'over wss'
# Commands can exit while the client is still sending stdin.
for _ in {1..10}; do remote exec test true </dev/null; done
PASIV_TOKEN=$key PASIV_HOST=$host timeout 45 python3 "$(dirname "$0")/tunnel.py" "$bin" test
remote kill test
remote capture sample --from test --fresh
remote export sample "$tmp/disk"
test "$(stat -c %s "$tmp/disk")" = 4194304
remote rm test
echo 'HTTPS, systemd activation and WebSocket checks passed'

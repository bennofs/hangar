# Pasiv HTTP API

Use the same HTTP/1.1 routes over TCP or Unix sockets. The TCP listener and
`/run/pasiv/api` require `Authorization: Bearer <token>` for VM operations.
Supply an OIDC access token or a scope automation key. Use `X-Pasiv-Scope`
to select a scope. The optional owner-only `/run/pasiv/local` socket accepts
requests without a token. Keep it private.

```sh
curl --unix-socket /run/pasiv/local http://localhost/v1/instances
curl -H "Authorization: Bearer $PASIV_TOKEN" -H 'X-Pasiv-Scope: team' \
  https://vm.example.org/v1/instances
curl -H "Authorization: Bearer $PASIV_TOKEN" --json '{"name":"builder","from":"base","command":["sleep","600"]}' \
  https://vm.example.org/v1/vms
```

Requests carry a JSON object up to 4 MiB. Omit the body for operations with
no parameters. Encode each path parameter as one URL segment. Successful
operations return JSON directly, including `null` for empty results. Errors
include a non-success status and `{"error":"message"}`. The login endpoint
returns OIDC discovery settings without a token or validates a supplied OIDC
token. The CLI performs OAuth device authorization with the issuer.

## Routes

All paths below start with `/v1`. Parameter names in braces belong in the path.
Other arguments use the CLI option names with underscores. Provide memory in
MiB, disk sizes in bytes, commands as arrays of strings and network mode as
`Online` or `Relai`. The backend names are `Firecracker` and `CloudHypervisor`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | /ca.crt | Download the broker’s public Relai CA certificate as PEM without authentication |
| GET | /login | Discover or validate login |
| GET | /instances | List accessible scopes and the selected scope’s VMs and images |
| POST | /vms | Run detached with optional `from` and `fresh` (set `no_create` to require an existing VM) |
| GET, DELETE | /instances/{name} | Inspect or delete a VM or image |
| POST | /vms/{vm}/stop, /kill | Shut down with optional timeout in seconds, or force power off |
| PUT | /instances/{target}/network | Set mode for a VM, `scope` or `scope/NAME` |
| GET, PUT | /vms/{vm}/relai | Read or replace VM Relai settings |
| GET | /vms/{vm}/relai/usage | Active settings and current resource use |
| GET | /vms/{vm}/relai/logs | JSON Lines, optional `?follow=true` |
| GET | /vms/{vm}/relai/pcap | pcapng, optional `?follow=true` |
| PUT | /vms/{vm}/memory | Set mib and optional balloon |
| GET | /metrics, /vms/{vm}/metrics | Host or VM metrics |
| PUT, DELETE | /vms/{vm}/disk | Attach a donor or detach |
| POST | /vms/{vm}/trim | Trim disk |
| POST | /images | Copy VM or image `from` as image `name` with optional `fresh` |
| GET | /images/{image}/disk | Export disk and any saved memory |
| POST | /scopes | Create or join `name` with optional `key`. Set `join` to require an existing scope |
| GET, POST | /keys | List or issue an automation key |
| DELETE | /keys/{id} | Revoke a key |

`GET /v1/ca.crt` returns the same certificate for every scope as
`application/x-pem-file`. Fetch it over a trusted connection before installing
it in a guest. See [network policy](usage.md#network-policy) for an example.

Run requests accept `online: true`, `relai: true` or a `relai_config` TOML string that selects Relai. Online conflicts with either Relai option. Without an override, runs inherit the saved setting or default to Relai with an empty policy.

For network updates, send `{"mode":"Relai","config":"..."}` with the full TOML policy as a string. An empty string clears grants. Omitting `config` retains the saved policy. `{"mode":"Online"}` bypasses only the targeted policy. Only human members may change scope policy. See [network policy](usage.md#network-policy) for the supported fields and ordering.

For runs and copies, `from` accepts `NAME`, `SCOPE/NAME` or `SCOPE/KIND/NAME`. The scope header selects the destination. Without a source, new VMs use the image named `default` in that scope or in `global`.

Exports use `application/octet-stream`. The first line is a JSON object with the disk's logical size in `bytes`. For memory images it also contains `snapshot.settings` and `snapshot.state`, an ordered array of `[filename,size]` pairs. File streams follow in order, starting with the disk and continuing with each state file. Each newline-terminated JSON pair `[offset,length]` precedes exactly that many raw bytes. Holes read as zeros. Require a final `[size,0]` marker for each file before publishing the export. State filenames must be single path components.

## Relai settings and usage

Use `GET /v1/vms/{vm}/relai` to read the saved TOML string in `settings`
and the resulting values with defaults in `effective`. To replace the
overrides, send a JSON object to `PUT` at the same path.

```json
{"settings":"[limits]\nflows = 64\n[log]\nbudget = 16777216\n[pcap]\nenabled = true\n"}
```

PUT returns the same shape as GET. An empty string restores Pasiv defaults.
A run request can also supply `relai_settings` as a TOML string. Settings
belong to the VM and leave its network mode and both policies unchanged.
They can be edited while stopped. See [settings and capture](usage.md#relai-settings-and-capture)
for the allowed fields and storage lifetime.

`GET /v1/vms/{vm}/relai/usage` queries the running Relai instance. Compare
its `settings` object with GET’s `effective` to check for a pending reload.
The response includes the flow count and its `tcp`, `datagrams` and `inbound`
breakdown, plus `handshakes`, `workers`, cached `dns` pairs, active FETCH
`bodies`, queue depths in `queues` and separate `providers` counts.
Both `log` and `pcap` report `used_bytes`, `budget` in bytes and `blocked`.
The budget counts compressed file lengths and outstanding reservations.
Each output also reports `disk_bytes` from the filesystem blocks allocated
to its files. The two measurements can differ. `log.records` counts
pending records. `pcap.enabled` and `forwarding_paused` report live state.

Logs stream as `application/x-ndjson` and captures as `application/x-pcapng`.
Both endpoints flush pending output and return retained data. Append
`?follow=true` to keep reading until disconnect or Relai shutdown.
A capture stream can wait for capture to be enabled. Protect captures as
sensitive data because they can include TLS secrets.

## WebSockets

Upgrade a GET with the same authorization and scope headers. Send one text
message containing the JSON parameters. The first server text message is
`{"ready":true}` or `{"error":"message"}`.

| Path | Example first message |
| --- | --- |
| /v1/runs | `{"name":"shell","from":"base","command":["sh"],"tty":true}` |
| /v1/vms/{vm}/attach | `{}` |
| /v1/vms/{vm}/exec | `{"command":["cat"]}` |
| /v1/vms/{vm}/tunnel | `{"port":8080,"udp":false,"stdio":true}` |

After readiness, concatenate binary messages in each direction as a byte
stream. TCP tunnels carry raw bytes. UDP tunnels prefix each datagram with
its two-byte big-endian length. Run, attach and exec carry newline-delimited guest
[frames](../guest/src/lib.rs) for input, output, terminal events and exit
status. A text message containing the three characters `eof` ends one
direction while allowing the other side to finish sending its response.

Run and attach begin with an `Attached` frame whose boolean indicates whether
the workload uses a PTY. Send `"Detach"` to disconnect and wait for
`"Detached"`. Output starts at attachment and is never replayed. An `Exit` or
`ShellExit` frame carries the final status. Both run routes accept `no_create`
and allow boot settings and the command to be changed on a stopped VM.
Omit `tty` and `balloon` to inherit their saved values or send `false` to
disable them. Set `linux` to `true` to return to direct Linux boot with the
disk’s default command. A successful start saves the updated configuration.

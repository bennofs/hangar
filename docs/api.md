# Pasiv HTTP API

Use the same HTTP/1.1 routes over TCP or Unix sockets. The TCP listener and
`/run/pasiv/api` require `Authorization: Bearer <token>` for VM operations.
Supply an OIDC access token or a scope automation key. Use `X-Pasiv-Scope`
to select a scope. The optional owner-only `/run/pasiv/local` socket accepts
requests without a token. Keep it private.

```sh
curl --unix-socket /run/pasiv/local http://localhost/v1/vms
curl -H "Authorization: Bearer $PASIV_TOKEN" -H 'X-Pasiv-Scope: team' \
  https://vm.example.org/v1/vms
curl -H "Authorization: Bearer $PASIV_TOKEN" --json '{"name":"builder","image":"base","command":["sleep","600"]}' \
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
`Online` or `Offline`. The backend names are `Firecracker` and `CloudHypervisor`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | /login | Discover or validate login |
| GET, POST | /vms | List VMs or run detached (set `no_create` to require an existing VM) |
| GET, DELETE | /vms/{vm} | Inspect or delete |
| POST | /vms/{vm}/stop, /kill | Shut down with optional timeout in seconds, or force power off |
| POST | /vms/{vm}/fork | Fork with a new name and optional disk_only |
| PUT | /vms/{vm}/network | Set mode |
| PUT | /vms/{vm}/memory | Set mib and optional balloon |
| GET | /metrics, /vms/{vm}/metrics | Host or VM metrics |
| PUT, DELETE | /vms/{vm}/disk | Attach a donor or detach |
| POST | /vms/{vm}/trim | Trim disk |
| GET, POST | /images | List or capture from vm with name |
| GET, DELETE | /images/{image} | Inspect or delete |
| GET | /images/{image}/disk | Download sparse disk |
| POST | /images/{image}/shares | Share with scope |
| PUT | /images/{image}/default | Select default with optional global |
| POST | /images/{image}/restore | Restore with new name |
| GET, POST | /scopes | List or create by name |
| POST | /scopes/join | Join with invite |
| PUT | /scope/network | Set selected scope's mode |
| GET, POST | /keys | List or issue an automation key |
| DELETE | /keys/{id} | Revoke a key |

Disk downloads use `application/octet-stream`. A newline-terminated
`{"bytes":size}` header gives the logical disk size. Each subsequent
newline-terminated JSON pair `[offset,length]` precedes exactly that many
raw bytes. Holes read as zeros. Require the final `[size,0]` marker before
publishing the file. Image import is a CLI workflow using VM and image routes.

## WebSockets

Upgrade a GET with the same authorization and scope headers. Send one text
message containing the JSON parameters. The first server text message is
`{"ready":true}` or `{"error":"message"}`.

| Path | Example first message |
| --- | --- |
| /v1/runs | `{"name":"shell","image":"base","command":["sh"],"tty":true}` |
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
and reuse the saved configuration of a stopped VM.

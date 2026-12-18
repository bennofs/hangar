# Pasiv CLI

Build the client with `cargo build --locked` or `./build` (Nix). Install it
with `nix profile install .`.

## Sign in through Inlet

The CLI connects directly to Inlet. Set `INLET_URL` or pass
`--inlet-url` before the command. The default is `http://127.0.0.1:8080`.
Use HTTPS for remote connections. Inlet and any reverse proxy must support
HTTP/1.1 Upgrade with protocol `pasiv/1`.

```sh
export INLET_URL=https://inlet.example
pasiv login
# Open the private link printed by login and complete sign-in.
pasiv session
pasiv --namespace build ls
```

Only open a link from your own terminal. `pasiv session` prints `pending`
until browser approval, then shows the OIDC subject. `pasiv logout` revokes
the session or cancels pending login. Log out before switching users.
A new login replaces the locally saved credentials for that origin.

The CLI stores one private token pair per origin under
`$XDG_STATE_HOME/pasiv` (default `~/.local/state/pasiv`). It serializes
rotation across processes and refreshes on a 401 from `GET /session`.
Inlet invalidates existing streams on rotation. If a refresh response is
lost, log in again. The CLI discards the old pair before attempting rotation
because replaying a spent refresh token revokes the session.

For automation, set `INLET_TOKEN` to an Inlet access token in a private
environment. It overrides saved credentials and is never refreshed. Logout
with this variable set revokes the supplied session and leaves saved files
alone. Unset the variable before using browser login. Delegated tokens
cannot identify a user through `GET /session`.

Select a namespace suffix with `--namespace` or `PASIV_NAMESPACE`
(default `default`). For subject `alice`, suffix `build` selects
`alice::build`. The CLI reads the subject from Inlet for each command.
Subjects must be nonblank, contain no `::` and never end in a colon.
The suffix must be nonblank and the full namespace at most 255 UTF-8 bytes.

## Deploy the Pasiv weir

From `pasiv-cli` in the repository checkout, build the standalone policy
against the sibling Inlet SDK.

```sh
rustup target add wasm32-unknown-unknown
cargo test --locked --manifest-path weir/Cargo.toml
cargo build --locked --manifest-path weir/Cargo.toml --release --target wasm32-unknown-unknown
```

Set Inlet's root `weir` to the absolute path of
`weir/target/wasm32-unknown-unknown/release/pasiv_weir.wasm` and set
`session_size` to 1048576 bytes as in the Inlet example. Follow [Inlet setup](../../inlet/GUIDE.md)
for OIDC and socket permissions. Keep the Pasiv socket private and reserve
the qualified namespaces for this provider. Check existing namespace
ownership before enabling the policy.

The weir decodes the first CBOR request using a copy of Pasiv’s public
request types. The source blob is pinned in `weir/src/pasiv.rs`.
It requires version 1 and a namespace owned by the authenticated subject.
It rejects unknown operations and malformed request bodies. Pasiv checks
which resource kinds each operation supports and validates resource IDs.

Use `get` with `kind` and `id`. Reading the catalog requires `kind: "namespace"`
and an explicit `id: ""`. Only metadata supports `get_by_name`, which takes
`extension` and `name`. Both reads accept `watch`. Use `create` with `kind`
and `spec`, `update` with those fields plus `id` and `generation`, and
`delete` with `kind` and `id` for pods or metadata. Pasiv validates each
CBOR specification. Omit `spec.pod` to create a VM in a new pod. VM updates
can omit it or repeat the current pod ID. Metadata updates must preserve
the extension and optional name in `spec`.

Pasiv handles one operation per connection. The weir sends the original
request unchanged and relays subsequent messages in both directions.
Pasiv checks request semantics and handles stream frames. Review the
accepted operations and connection model when refreshing the snapshot.

## Start a VM

```sh
pasiv run tools --initrd --blank -d
pasiv exec tools sh -c 'uname -a'
pasiv exec tools -t sh
pasiv metrics tools
pasiv serial tools
pasiv stop tools
pasiv cp base -f tools
pasiv run demo --from base -- sh -c 'echo hello'
pasiv rm demo
```

A name identifies a pod. For process, network, serial and VM metrics commands,
a name or pod ID selects the main VM. Supply a VM ID to target a specific
VM, including a sidecar. Use `inspect NAME` to see the full pod and its
VM IDs under `vms[].vm`, or `inspect VM_ID` for one VM.

`kill NAME` and `kill POD_ID` power off the entire pod. `kill VM_ID` restarts
only that VM. Other pod lifecycle commands take a name or pod ID.

`run` starts a stopped VM, or creates one from `--from`, the selected scope's
`default` image, or `global/default`, in that order. Use `--no-create` to
require an existing VM. Use `--initrd --blank` for a new empty disk.
Boot modes are `--initrd`, `--linux` (container), `--systemd`, `--uefi`
and `--windows`. The two firmware modes require Cloud Hypervisor.
Use `--backend cloud-hypervisor` to select it for Linux.

Foreground runs return the process status. New foreground workloads stop the
VM on exit. When restoring memory, `run` attaches to the saved workload
unless you pass `-d`. The saved stop-on-exit setting still applies.
Use `-t` for a terminal, Ctrl-P Ctrl-Q to detach and `pasiv attach NAME` to
connect again. Each attachment replays and clears the last 64 KiB of output
produced while detached, then shows live output. If the workload has
already exited and its VM is still running, attach once to retrieve the
remaining output and exit status. With `-d`, `run` prints the pod ID and
keeps newly booted VMs up after the process exits. Firmware and systemd
boots run detached. `stop` waits indefinitely for graceful shutdown.
To force poweroff while it waits, run `kill` with the pod name or pod ID
from another terminal. Use `suspend` and `resume` to preserve the entire pod.

## Images and scopes

```sh
pasiv scope team
pasiv import base docker://docker.io/library/busybox:latest
pasiv --scope team run builder -f default/image/base -t -- /bin/sh
pasiv ls team
pasiv --scope team ls vm --json
pasiv import system ./root.raw --raw
pasiv export system ./copy.raw
```

Scopes group names within a server namespace. Select one with `--scope` or
`PASIV_SCOPE`. Names default to the `default` scope. The CLI uses the
`pasiv/cli/v1` extension for name bindings (`name/<scope>/<name>`) and
scope settings (`scope/<scope>`). VMs and images share names within a scope.
Deleting a pod releases its name. An unnamed metadata object owned by the
pod stores its scope and image details independently of the name binding.
Pods without such a record appear in the default scope.

`cp NAME -f SOURCE` creates a frozen image. Use `--replace` to retain the
previous image by ID and `--public` to put the new name in `global`.
A live managed copy can include RAM. Use `--fresh` on `cp` or `run` for a
disk-only copy.

`import` builds an image in a tools VM. Supply an OCI archive or a
`docker://` reference and optionally `--fs xfs` (default ext4). Use
`--client-pull` for local Skopeo. With `--raw`, supply a file or HTTPS URL.
Use `--digest sha256:…` to verify the result. Import replaces an existing
image by name. Export requires a new destination and a trusted Inlet on the same
Pasiv host at `127.0.0.1` or `[::1]`. Do not use a forwarded port.
It reads frozen single-VM files in the local state directory, checks the
image again before publishing and preserves holes. A saved-memory image
produces a directory with disk, settings and backend state. Exporting an
unmodified raw import preserves its original length.

## Resources and networking

VMs use host CPU, memory and disk capacity. Each VM has one disk.

Networking defaults to isolated. Use `run --online`, `network NAME online`
or `network scope online` to enable an uplink. Use `offline` to disable it.
Changing a VM's uplink requires a stopped VM without saved RAM.

## Testing

Run `cargo test --locked` for local tests. For the end-to-end suite, use
a dedicated host with Pasiv, local Inlet, jq and BusyBox installed. Sign in
as the account running the tests, with permission to read local image
files for export. Run from the checkout on that host.

```sh
PATH="$(./build)/bin:$PATH" bash tests/cli.sh
```

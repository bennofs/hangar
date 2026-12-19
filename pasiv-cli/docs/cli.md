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
pasiv --namespace build ls
```

Only open a link from your own terminal. `pasiv login` prints the private URL
to stdout and waits for browser approval, checking every two seconds. It
prints the authenticated subject to stderr and exits successfully once the
credentials are saved. Ctrl+C cancels the login. Cancellation or expiration
leaves any previous credentials in place. Use `pasiv logout` to revoke the
saved session before switching users.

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
`session_size` to 1048576 bytes as in the Inlet example. Inlet exposes the
Pasiv socket to the root weir as `pasiv`. Follow [Inlet setup](../../inlet/GUIDE.md)
for OIDC and socket permissions. Keep the Pasiv socket private and reserve
the qualified namespaces for this provider. Check existing namespace
ownership before enabling the policy.

The weir decodes the first CBOR request using a copy of Pasiv’s public
request types. The source blob is pinned in `weir/src/pasiv.rs`.
It requires version 1 and a namespace owned by the authenticated subject.
For `copy`, the optional `to_namespace` must also belong to that subject.
Omitting it selects the request namespace.
It rejects unknown operations and malformed request bodies. Pasiv checks
which resource kinds each operation supports and validates resource IDs.

Use `get` with `kind` and `id`. Reading the catalog requires `kind: "namespace"`
and an explicit `id: ""`. Only metadata supports `get_by_name`, which takes
`extension` and `name`. Both reads accept `watch`. Use `create` with `kind`
and `spec`, `update` with those fields plus `id` and `generation`, and
`delete` with `kind` and `id` for pods, sidecars or metadata. Pasiv validates each
CBOR specification. Create each VM without `spec.pod`. To move a stopped standalone VM
into another pod, update only `spec.pod`. The source pod is retired.
Every `exec` request must specify `main`. Metadata updates must preserve
the extension and optional name in `spec`.

Pasiv handles one operation per connection. The weir sends the original
request unchanged and relays subsequent messages in both directions.
Pasiv checks request semantics and handles stream frames. Review the
accepted operations and connection model when refreshing the snapshot.

## Start a VM

```sh
pasiv run tools --initrd --blank -d
pasiv exec tools sh -c 'uname -a'
pasiv exec -t tools sh
pasiv metrics tools
pasiv serial tools
pasiv stop tools
pasiv cp tools base
pasiv freeze base
pasiv run demo --from base --initrd -- sh -c 'echo hello'
pasiv rm demo
```

Use a pod name or pod ID for all targets. For `exec`, `attach`, `serial`,
`metrics`, `network` and `export`, a bare pod selects its main VM. Use
`POD/NAME` to select a member explicitly. `inspect POD` shows the pod,
its source and member names under `vms[].name`. `inspect POD/NAME` shows
one VM. `kill POD` powers off the pod, while `kill POD/NAME` restarts just
that member. Other lifecycle commands operate on the whole pod.

```sh
pasiv run test -f bar -d
pasiv run test --sidecar cache --from cache-image -d
pasiv exec test/cache sh -c 'uname -a'
pasiv serial test/main
```

`--sidecar NAME --from SOURCE` copies a single-VM pod and moves the copy
into the destination. The source stays intact. The sidecar needs a bootable
disk and uses its persistent boot mode and image command. It boots immediately
in a running pod or on the next start of a stopped pod. Use `pasiv rm test/cache`
to remove an unlinked sidecar. Member names are copied with a pod. The first
member is `main`. Unnamed sidecars appear as `sidecar-1`, `sidecar-2` and so on.

`run` creates a pod from `--from` or the frozen pod named `default`.
The CLI stores the source name or ID as supplied. Repeating the same
`--from` starts a stopped pod from its own disk. If it is already running,
the command prints its ID without restarting or reconfiguring it. A different
source is an error. Use `--no-create` to require an existing pod or
`--initrd --blank` for a new empty disk.
Persistent boot modes are `--linux` (container), `--systemd`, `--uefi`
and `--windows`. The two firmware modes require Cloud Hypervisor.
Use `--backend cloud-hypervisor` to select it for Linux. On x86-64 hosts
with nested virtualization support, use `--nested` or `--nested=false`
to configure the selected VM.

`--initrd` boots the tools environment once. Repeat it on every boot of
an unprepared blank disk. A custom command after `--` runs once as the
main workload, suppressing the image command for that boot. To separate
these steps, use `pasiv start NAME --exec` for the installed filesystem or
`pasiv start NAME --initrd` for tools, then `pasiv exec --main NAME COMMAND`.
Plain `exec` runs an additional process. In `inspect`, `mode` is the persistent
setting and `boot` is the active boot mode.

Foreground runs return the process status. Main workload exit stops the pod,
including after `run -d`. Sidecars restart when their workload exits.
Use `-t` for a terminal, Ctrl-P Ctrl-Q to detach and `pasiv attach NAME` to
connect again while the VM is running. Each attachment replays and clears
the last 64 KiB of output produced while detached. Output produced before
a custom command detaches may already have been consumed. Use `serial` to
check recent logs. With `-d`, `run` prints the pod ID. Firmware and systemd
boots run detached. `stop` waits indefinitely for graceful shutdown.
To force poweroff while it waits, run `kill` with the pod name or pod ID
from another terminal.

If the connection drops during an interactive `attach` or foreground
`run`, Pasiv reconnects to the same VM automatically. Retries back off
to once every five seconds. While reconnecting, Pasiv ignores keystrokes
except Ctrl-P Ctrl-Q to detach. Wait for the reconnection message before
typing. Check whether a command you entered just before the disconnect
ran before entering it again. Pasiv never repeats an `exec` command.

## Copy and restore

`cp [--to-namespace NAME] SOURCE DEST` (alias `copy`) creates a stopped pod
from a running, stopped or frozen pod. It copies the current disk and any existing
checkpoint independently. It never takes a new checkpoint. Use `start NAME`
to cold boot the copy from its current disk, or `restore NAME` to roll it
back to the checkpoint and run it. Both commands require a stopped pod
and run detached. Use `attach NAME` to connect to the workload.

By default the copy stays in the source namespace. Use `--to-namespace`
to select another namespace under the same account. The destination name
must be available there, so you can keep the same name across namespaces.

```sh
pasiv --namespace dev cp --to-namespace staging tools tools
pasiv --namespace staging start tools --initrd
```

```sh
pasiv start tools --initrd
pasiv checkpoint tools
pasiv cp tools experiment
pasiv restore experiment
pasiv kill experiment
pasiv restore experiment
pasiv discard experiment
```

Set `run --checkpoint full|disk|none` per VM. The default `full` saves
RAM, execution state, disk and any TPM state. `disk` saves disk and any TPM
state and cold boots on restore. `none` keeps the current disk on restore
and cold boots. Check `vms[].status.checkpoint` for each saved type.
The pod-level `checkpoint` flag is true if any member has a saved checkpoint.
The source keeps running. A successful checkpoint replaces
the previous one. A failed replacement leaves it intact. To free runtime
resources after saving, run `kill NAME`. A later restore returns to the
checkpoint, losing changes made between the checkpoint and the kill.

`restore` requires a checkpoint and replaces the current disk with a writable
clone of the saved disk. The checkpoint survives repeated restores, cold
boots, stops and kills. Use `ls` or the `checkpoint` field in `inspect` to
check for one. `discard` deletes it on a running or stopped VM and leaves
the current disk, running workload and other copies alone. Discard before
changing VM settings, including changes made by `run`. To customize a copy
of a checkpointed VM, use `copy`, then `discard` on the copy, then `run`.

Use `pasiv hash TARGET` to read a stopped pod’s content hash. To replace
its contents from another stopped pod while retaining its name and ID, use
`pasiv replace TARGET --from SOURCE --if-hash HASH`. The server rejects a
changed target. The CLI updates the source and member names after replacement.

## Listing, freezing and transferring pods

```sh
pasiv import base docker://docker.io/library/busybox:latest
pasiv run builder -f base -t -- /bin/sh
pasiv ls
pasiv ls --json
pasiv import system ./root.raw --raw
pasiv export system ./copy.raw
```

`pasiv ls` lists all pods in the namespace, frozen pods first. Both the table
and JSON output use the same order. Pods share a single set of names. The CLI stores name bindings
as `name/<name>` under the `pasiv/cli/v1` metadata extension.

`freeze NAME` freezes a stopped pod in place, keeping its name, ID, disk
and any existing checkpoint. To keep the source writable, run
`pasiv cp SOURCE DEST` and then `pasiv freeze DEST`. Checkpoints can contain
sensitive data from memory and disk. To omit the checkpoint, run
`pasiv discard DEST` before freezing the copy.

`import` creates a frozen pod using a tools VM. Supply an OCI archive or a
`docker://` reference and optionally `--fs xfs` (default ext4). Use
`--client-pull` for local Skopeo. With `--raw`, supply a file or HTTPS URL.
Use `--digest sha256:…` to verify the result. Import replaces an existing
frozen pod by name.

`pasiv export TARGET PATH` streams a stopped or frozen pod through the
authenticated Inlet connection. A pod name or ID selects its first VM.
Use `POD/NAME` to select a sidecar. The supervisor captures the files before
streaming, so the pod can restart once the transfer begins.

Choose a new destination. The CLI preserves sparse holes and publishes the
result only after a successful transfer. A disk-only export produces a raw
file, trimmed to the original length for an unmodified raw import. With TPM
state or a checkpoint, the result is a private directory containing `disk`,
`settings.json` and any `tpm-state`. An active checkpoint adds
`checkpoint/disk`, optional `checkpoint/tpm-state` and the backend files in
`checkpoint/state/`. Protect these files as they may contain secrets.

## Resources and networking

VMs use host CPU, memory and disk capacity. Each VM has one disk.

Networking defaults to isolated. Use `run --online` or `network NAME online` to enable an uplink. Use `offline` to disable it.
Changing a VM's uplink requires a stopped VM without a checkpoint.

## Run the examples

[The CLI walkthrough](../tests/cli.sh) starts with a blank VM and a shell
command. It builds up to images, terminals, sidecars and checkpoints, then
covers failed commands, existing files and concurrent starts. Each example
checks its results. The script creates temporary pods and removes them on exit.

Sign in on a dedicated test deployment with Pasiv, Inlet, jq and BusyBox.
Run from the `pasiv-cli` directory. Set `PASIV_SNAPSHOTS=1` on hosts that
support snapshots to include the checkpoint example.

```sh
PATH="$(./build)/bin:$PATH" bash tests/cli.sh
```

For local testing, run `cargo test --locked`. The [Rust examples](../tests/client.rs)
show the requests and replies behind each command using a local test server.

# pasiv-nix

An experimental shared Nix store for Pasiv on Linux. Stock Nix commands
evaluate expressions locally and connect to a native store adapter over
the Nix daemon socket. The Go coordinator validates
inputs, schedules misses and publishes results. A dedicated Weirwall policy
manages Pasiv resources. Only disposable builder VMs execute derivations. A build assignment covers one derivation including all its outputs.

## Build and guest support

Run `nix build ./pasiv-cli#pasiv-nix` from the repository root for the combined
test package. The flake also exposes the components separately.

| Output | Entrypoint | Responsibility |
| --- | --- | --- |
| `#bootstrap` | `/preboot` in a standalone EROFS image | Mount the shared runtime before enrollment |
| `#coordinator` | `pasiv-nix-coordinator serve` | Authenticate clients, schedule builds, publish results and manage the arena |
| `#client` | `pasiv-nix-client daemon` | Serve local Nix sessions, mount StoreFS, upload inputs and report pins |
| `#builder` | `pasiv-nix-builder ENCODED_JOB` | Execute one assignment in a disposable VM |
| `#nix-weir` | `share/pasiv-nix/pasiv_nix.wasm` | Create the builder and clone results via Weirwall |

The client and coordinator packages include the native adapter under
`libexec`. The weir is built from
`pasiv-cli/nix/weir` against the existing `weirwall/weir` SDK in this checkout.
Include `pasiv-cli` and `weirwall/weir` in a sparse checkout. To build just the policy,
run `nix build ./pasiv-cli#nix-weir` from the repository root. Install
the complete package closure on clients and cache-enabled coordinators so
the service can find its adapter and matching Nix libraries. Use the
original Nix 2.35 CLI with derivation JSON v4 and 4 KiB guest pages.
The standard Pasiv guest provides the required kernel support, including
virtio-pmem, nd_pmem, loop, EROFS with DAX and StoreFS.

The client and worker run as root in the VM's shared mount namespace.
Give this service exclusive control over store writes and disable unrelated
build daemons.
Use fresh state when upgrading from a directory-backed store. There is no
automatic migration. The client or worker creates a private sparse 256 GiB
`State/store.img` on first use and formats it as ext4. Existing images are
never reformatted. Monitor free space on the state volume as local writes
allocate blocks. Never mount this image a second time. Upgrade the
coordinator, guest and clients together.

Older releases kept a separate EROFS image per generation. The installer
stops their coordinator and adds the current metadata to the arena without
moving file data. This cannot be rolled back. The coordinator refuses older
clients, except that running ones still copy the new boot image to their disk
within a minute. Restart them after that. Recreate clients that were stopped
during the upgrade or still held private paths.

## Managed enrollment and tools boot

The CLI creates the store VM and disposable workers in
`<target namespace>::nix`. The store VM builds the locked release in
its own tools initrd, then boots a minimal NixOS system. This first build
needs outbound access. Run `pasiv nix --store-size 64GiB` to initialize
the store before launching a client.

The CLI checks the internal namespace's `nix/release` metadata on managed
launches. Run `pasiv nix upgrade` to perform the same check explicitly.
The store serializes upgrades, reuses published inputs, publishes the
new closure, switches the running system and checks both listeners.
A changed coordinator drains active work and restarts. A failed switch
attempts to restore the previous release. The CLI writes the namespace
version and source digest after readiness. Retry an interrupted upgrade
with the same CLI.

The CLI creates each client directly in the target namespace. Before
attaching PMEM, the store binds the VM incarnation and records a GC root
for its first boot. The standalone EROFS helper mounts the shared runtime
and unmounts its own image before enrollment. In the background the client
copies and verifies the image on its disk, atomically selects it, then
acknowledges the change. The coordinator keeps running and selected
runtimes rooted across updates. A stopped client can boot independently
and refresh its disk when it reconnects.

Run `pasiv nix --prewarm` to enroll a single-use standby in advance.
The internal namespace stores the reservation in `nix/standby`. A launch
claims the VM by deleting that reservation and refills the slot in the
background. Set `PASIV_NIX_PREWARM=0` to bypass automatic claim and refill.
Package and development shells start on that boot. NixOS reboots into
systemd after preparing the selected system.

On a terminal the guest runs Nix with a private PTY for native progress
counters. For each requested derivation the coordinator checks the shared
store and trusted caches before starting workers. The build total counts
each remaining derivation once. Download totals cover the missing paths
in each cache's signed closure. Another client can finish some of this work
while the request is running. The command's stdout stays separate for scripts and system paths.
Set `PASIV_NIX_TIMINGS=1` to print elapsed time at each setup step.
Each build then also reports where its builder spent installing the store
view: reading the root directory, mounting the volume, publishing routes and
installing the Nix database. `guest_start` excludes that installation.
Builders replace their state files atomically but never sync them, because
their disk is discarded with the VM.
A builder mounts and routes only its derivation, the direct input
derivations and the closure of the inputs. `select` is the coordinator's time
to list these paths. The Nix database still registers the whole store, but
unlisted paths do not exist in the builder. Without a current database
snapshot, the builder installs the whole view.

For tools boots, the CLI mounts the disk at `/mnt` and runs
`/mnt/bin/pasiv-nix-boot` to prepare the VM. On a normal boot, the client
init detects `/etc/pasiv-nix-client` and runs `/bin/pasiv-nix-boot restore`
before starting the workload. The shutdown command reports final GC roots
before the network goes down.

For an explicitly supplied external coordinator, the client builds
`#standalone` in its tools initrd and keeps the full bootstrap closure
on its own disk at `/etc/pasiv-nix-bootstrap.erofs`.

### Shared flake fetcher cache

New managed coordinators enable `"FetcherCache":true`. At startup and
45 minutes after each attempt, the coordinator prefetches the public registry's
`nixpkgs` in a fresh private cache and store, ignoring the coordinator's
NixOS registry override. It publishes the verified source
in the shared store and keeps the registry cache as the seed for an EROFS
image. A failed refresh leaves the previous image available.

The bundled guest Nix reports resolved inputs on cache hits and downloads.
It sends a nonblocking local datagram. The guest daemon batches hints and
forwards them over its authenticated coordinator connection. Missing relays,
full queues and network errors can lose hints without failing evaluation.
Host evaluation and separately installed Nix binaries do not send hints.

Reports cover GitHub, GitLab, SourceHut, Git, Mercurial, tarballs and
remote files across hosts. They include the resolved revision and NAR hash
when available. URL user information, query strings, fragments, local paths
and authentication headers are excluded. Repository names and URL paths
are visible to the coordinator, including names of private dependencies.
Fetches run without client credentials. Sources that require authentication,
a signed query or a transport unavailable in the VM may fail to populate the cache.
The coordinator admits up to eight distinct misses per peer and 32 globally
per minute, with one fetch VM at a time.

A disposable builder prefetches each requested tree without evaluating it.
The coordinator accepts a bounded canonical NAR (up to 512 MiB), recomputes
SHA-256, checks the worker digest and any supplied hash, and derives the store
path. It trusts the independent fetcher's upstream resolution. It rebuilds
the fetcher cache for HTTP(S) tarballs and default forge hosts using the
pinned Nix libraries and verified store contents. Custom forges, full Git
or Mercurial checkouts and plain files only populate the shared store.
The coordinator never assigns a custom host's revision to Nix's global
forge cache or fabricates version control history from a NAR.
The latest registry source stays pinned separately. Up to 32 additional
sources are retained in most-recently-used order, subject to a combined
1 GiB learned NAR budget and the image limit. The current snapshot's sources
are GC roots. Evicted paths follow normal store GC rules.

The coordinator publishes the full EROFS cache image (up to 256 MiB)
as a regular Nix store file and roots the current path alongside its sources.
After installing the store view, clients loop-mount that file read-only.
StoreFS keeps the open backing file pinned across cache rotations and GC.
If no image is available, Nix fetches as usual. New snapshots become
available on the next cache mount.

The guest uses a private writable overlay for fetcher updates, with its upper
and work directories on the guest disk under `/var/lib/pasiv-nix/fetcher-cache`.
The writable layer is recreated on each boot so it cannot retain entries from
an older published image. Package evaluation runs in the client on every
launch. The guest uses a single
`nix build --out-link` invocation to resolve flake attributes, realize the
requested outputs and register GC roots. The native Nix evaluation cache
remains private to that client.
Explicit local evaluation skips the guest fetcher cache.

The coordinator uses a private SQLite database at `State/catalog.sqlite`.
It commits the publication head and new path records together after flushing
the arena. Allocation reservations, pin reports, client roots and access
times have independent transaction lifetimes. The database uses a
write-ahead log with full synchronization. Parsed build plans live in
memory and are reconstructed from validated derivations on demand.

The first upgrade from the CBOR catalog drains the previous coordinator
and imports its state. This conversion is one-way. Retry an interrupted
conversion with the same CLI. Keep the validation store under `State/nix`
and upgrade clients, builders and coordinator together.

Publications that arrive while another is committing are combined into one
generation. A request that fails validation is rejected alone.

The coordinator registers new paths in a private working copy of the Nix
database. A matching checkpointed copy can be reused across publications.
The copy is not synced and is rehashed only if it changed since last use.
Each generation advertises a full immutable SQLite snapshot when available.
Fresh clients and builders verify the generation, bootstrap and checksum
and install the schema and database before Nix opens the store. A valid
snapshot covers every path in the view. Missing or incompatible snapshots
fall back to registration. Returning clients keep their private databases.

### Dynamic enrollment

For dynamic enrollment start with an empty arena, a dedicated WireGuard
interface with a persistent private key and the coordinator address
configured on it. Use a dedicated IPv4 /24. For example:

```json
{"Role":"coordinator","State":"/var/lib/pasiv-nix","VolumeBytes":1099511627776,
 "WireGuard":"wg0","Address":"10.77.0.1:9600","WireGuardPort":51820,
 "EnrollmentAddress":"0.0.0.0:9601","Workers":8,"GCHigh":85,"GCLow":70,
 "ResultBytes":274877906944,"WeirwallURL":"https://weirwall.example",
 "WeirTokenFile":"/var/lib/pasiv-nix/weir-token",
 "TrustedCaches":["https://cache.nixos.org"]}
```

`WeirTokenFile` contains a delegated bearer for the scoped weir. It goes
directly to `/stream` and excludes `Weir` and `CredentialFile`. Use the
weir configuration below with `"initrd_builder":true` for tools boot.
Managed workers boot a fresh VM in initrd mode and read their runtime
and build inputs from the store.
Set `client_namespace` if client VMs
belong to a different namespace. The upstream must authorize both
namespaces. Keep the namespace assignments fixed throughout the arena's
lifetime.

During managed startup the CLI binds the expected VM ID to the coordinator
VLAN through authenticated exec while the new VM boots. The coordinator
checks the source address against this binding and the grant operation
validates that the VM exists. The guest generates its own WireGuard key.
Unbound TCP enrollment has no proof of VM ownership or authentication of
the initial exchange.
Restrict reachability to a trusted network. Each request supplies a
WireGuard public key and an existing VM ID in the configured client
namespace. Duplicate keys and VM IDs are refused. Enrollment can proceed
during syncs and builds. It shares the GC lease with those requests and
serializes the membership update with catalog publication and pin reclamation.
The coordinator persists the assignment, grants read-only access to
`store` and installs an exact WireGuard host route. UDP 51820 is the default tunnel port. The service
restores peers and grants at startup. An interrupted enrollment can leave
a reserved membership. Inspect and delete that entry before retrying.

In the client guest, `pasiv-nix-client enroll HOST:9601 VM_ID` needs no
existing configuration. It creates a private key in
`/var/lib/pasiv-nix/wg.key`, writes `client.json` there and
`/etc/pasiv-nix.json`, configures the tunnel and prints only the
coordinator VM ID. Attach its `store` volume read-only and link the
device at `/dev/pasiv-nix-store`. Persist the state directory and recreate
the device link on boot. Run `pasiv-nix-client connect` to restore the
tunnel before starting the daemon. It uses the numeric endpoint learned
at enrollment. The daemon requires connectivity for its boot handshake.

Run these commands locally on the coordinator through `pasiv exec`:

```sh
pasiv-nix-coordinator list
pasiv-nix-coordinator add VM_ID WIREGUARD_PUBLIC_KEY
pasiv-nix-coordinator delete VM_ID
```

The add command prints the tunnel assignment as JSON. Detach the store with
`pasiv unpmem VM_ID SLOT` before deleting the membership, even for stopped
clients. Discard old client state before reenrolling.
Removal revokes the grant and peer. The periodic sweep prunes only after
the scoped weir confirms the exact VM is absent. Lookup, transport and
authorization failures leave membership intact.

## Manual provisioning with static clients

For installations without the tools initrd, install the builder at
`/usr/local/bin/pasiv-nix-builder` in the builder template. Put `nix`,
`nix-instantiate`, `nix-store` and `mkfs.ext4` in the guest
PATH. Use an ext4 root with an ordinary directory at `/nix/store`.

Prepare the bootstrap image separately for each client
and builder template. Run these commands as root in the guest image after
installing Nix and its dependencies, while the original store is idle and
before mounting StoreFS. Use `mkfs.erofs` from erofs-utils with its default
uncompressed layout. Preserve permissions, owners, hardlinks and xattrs.

```sh
mkfs.erofs -b4096 /etc/pasiv-nix-bootstrap.erofs.new /nix/store
chmod 0444 /etc/pasiv-nix-bootstrap.erofs.new
mv /etc/pasiv-nix-bootstrap.erofs.new /etc/pasiv-nix-bootstrap.erofs
```

Include the image in the boot disk. Keep the original Nix tools available
until the client or worker attaches StoreFS. The image must contain those
tools and their full closure because StoreFS hides the original directory.
Rebuild the image when updating the template's Nix closure. Never modify
an image in place while it is in use.

Each role reads `/etc/pasiv-nix.json` or the file named by
`PASIV_NIX_CONFIG`. State directories must be private and persistent.
The examples use a 1 TiB sparse arena and a 256 GiB scratch volume. Choose
distinct capacities, multiples of 2 MiB. The guest finds devices by size
because Linux PMEM numbering can change. Explicit `Volume` and `Result`
device paths can replace the corresponding byte counts in guests.

1. Prepare a stopped, clean builder template with its own boot disk and
   no shared volumes, credentials, previous build state or checkpoints.
   Configure its Nix sandbox and build users. Allow outbound networking
   only if needed by fetchers.
2. On the coordinator VM define a named volume `store` with
   `size_bytes = 1099511627776`, attach it as PMEM, and grant each client
   VM ID `ro` access. Start with a blank volume. Each client imports
   `{"vm":"COORDINATOR_ID","volume":"store"}` in one PMEM slot.
3. Provision a dedicated WireGuard interface on each client and the
   coordinator. Keep private keys in the host's WireGuard configuration.
   Install `wg` from wireguard-tools on both sides. The services need
   privileges to inspect peers and bind sockets to the interface.
   Use one unique tunnel address per VM. In this example the coordinator
   owns `10.77.0.1` and the client owns `10.77.0.2`. Set the client's
   AllowedIPs for the coordinator peer to `10.77.0.1/32` and the coordinator's
   AllowedIPs for the client peer to `10.77.0.2/32`. Configure the client's
   peer endpoint with the coordinator's external UDP address. Install the
   tunnel routes and bring up both interfaces before starting the services.
   IPv6 peers require exact `/128` routes.
4. Deploy the `pasiv_nix` weir using [Weirwall](../../weirwall/GUIDE.md). Keep
   the Pasiv socket private to Weirwall. Bind the weir to the namespace,
   coordinator VM ID, builder template ID and result size chosen above.
   Assign the coordinator a static credential scoped to this weir alone.
   Put its raw value in a root-only file on the coordinator. Never place
   this file in the store, builder template or client image.

Example named weirs in Weirwall's private configuration

```json
{
  "backend": {"wasm":"builtin:unixsocket","configuration":"/run/pasiv.sock"},
  "build": {
    "wasm":"result/share/pasiv-nix/pasiv_nix.wasm",
    "memory_size":4194304,
    "configuration":{"namespace":"cache","owner":"COORDINATOR_ID",
                     "template":"BUILDER_TEMPLATE_ID","result_bytes":274877906944},
    "upstreams":{"pasiv":"backend"}
  }
}
```

Coordinator configuration

```json
{"Role":"coordinator","State":"/var/lib/pasiv-nix","VolumeBytes":1099511627776,
 "WireGuard":"wg0","Address":"10.77.0.1:9600",
 "AppendOnlyClients":["CLIENT_WIREGUARD_PUBLIC_KEY"],
 "ResultBytes":274877906944,"WeirwallURL":"https://weirwall.example",
 "Weir":"build","CredentialFile":"/etc/pasiv-nix/build-credential",
 "TrustedCaches":["https://cache.nixos.org"]}
```

The coordinator exchanges the credential at `/session/token` and opens
one authenticated HTTP/1.1 upgrade stream per build. Allow access to
Weirwall through a private tunnel or HTTPS and enable HTTP upgrades at
any reverse proxy. The coordinator needs HTTPS access and CA certificates
to use binary caches. Leave `TrustedCaches` empty to build from source.
Cache keys come from the coordinator's Nix `trusted-public-keys` setting.

Run `pasiv-nix-coordinator serve` under a supervisor. Replace key
placeholders with base64 public keys from `wg show wg0 public-key` on
the corresponding VM. Both ends bind TCP sockets to the configured
device with `SO_BINDTODEVICE`. Before dialing, the client checks the
destination against `CoordinatorKey`. On accept the server maps the
source address through `wg show wg0 allowed-ips` and checks its allowlist.
Missing, overlapping or subnet matches fail closed. Use stable peer
assignments, disable forwarding and address translation on this interface,
and stop services before changing routes or peers. WireGuard provides
authentication and encryption for this link. Keep the Weirwall credential
and its separate build transport on the coordinator.

Each connection streams one request, including any binary uploads and
progress or error frames. Concurrent sessions share file locks and durable
state. Keep the state directory and
the volume together. Never reset the allocation journal on a populated
volume. Do not restore an older coordinator checkpoint against a live arena.

Builder template configuration:

```json
{"Role":"builder","State":"/var/lib/pasiv-nix","VolumeBytes":1099511627776,
 "ResultBytes":274877906944}
```

Client configuration:

```json
{"Role":"client","State":"/var/lib/pasiv-nix","VolumeBytes":1099511627776,
 "WireGuard":"wg0","Address":"10.77.0.1:9600",
 "CoordinatorKey":"COORDINATOR_WIREGUARD_PUBLIC_KEY"}
```

### Client daemon

Stop the distribution's Nix daemon and its socket activation unit on this
guest. Run `pasiv-nix-client daemon` under a supervisor with root privileges in
the shared guest mount namespace. It mounts the initial store, serves
`/nix/var/nix/daemon-socket/socket` and starts independent upload and
publication loops. The socket accepts local users as untrusted Nix clients.
Restrict the parent directory if access should be limited to a group.

Use the stock commands in the client shell. Explicit daemon selection
also routes root callers through the adapter.

```sh
export NIX_REMOTE=daemon
nix-instantiate default.nix -A example
nix-build default.nix -A example -o result
nix build .#example --no-link
```

For a separate socket, set `"Socket":"/run/pasiv-nix/socket"` in the
client config and export `NIX_REMOTE=unix:///run/pasiv-nix/socket`.
Do not select `--store local` in the client shell. It bypasses the daemon.
The private database lives under `State/nix-state`. Keep the shell's
normal Nix state directory so it finds the standard socket.

The daemon starts one adapter process per connection. Nix handles the
handshake, worker protocol, local path queries, additions and result links.
Additions enqueue immutable paths for background upload. The uploader waits
15 seconds after startup so a short shell can exit without a speculative
upload. A build miss synchronizes its required inputs immediately. The daemon checks
for publications every second. `pasiv-nix-client sync` explicitly flushes the queue
and updates the mount. For ordinary input-addressed builds that allow substitution,
the adapter asks the coordinator for just the missing requested outputs.
A signed cache hit can complete while the input closure is still uploading.
This request cannot set a deriver or supply object data. Fixed outputs and
cache misses go through the full input synchronization and scheduling path.
The adapter waits for the publication to become visible before returning.
A coordinator failure surfaces as a Nix error, including for `preferLocalBuild`. Import from derivation follows the same build path.

For a trusted local evaluation pipeline, import the exported derivation
closure with `NIX_STATE_DIR=/var/lib/pasiv-nix/nix-state nix-store --store local --import`
and invoke `pasiv-nix-client realise /nix/store/....drv`. The coordinator
reconstructs omitted content-address metadata by validating the uploaded
bytes and references. Use the daemon for `nix print-dev-env` so its
environment derivation goes through the coordinator.

## Publication and trust

`Workers` defaults to eight across all connections for builder VMs and
output verification; `Fetchers` defaults to four for cache probes and
NAR transfers. Independent inputs of one derivation can run concurrently,
and local builds start as soon as their own inputs are published, while other
cache transfers are still running. Closures that the most urgent builds wait
for are downloaded first. Ready derivations are scheduled by critical path
(longest remaining local-build chain to the root, breaking ties by
transitive dependents and fixed-output derivations). Shared dependencies
run once per graph, and output locks coalesce work across requests.
Dependency waits do not hold worker slots, and a build frees its slot once
its outputs are verified, before publication. The slot goes to the most urgent
build that is ready then, even if the commit would unblock a more urgent one.
Publication commits are serialized.

Once cache checks identify builds, the managed coordinator boots up to
`Workers` fresh standby VMs across all graphs. They prepare their disks
and runtime while cache imports and dependencies finish. The next runnable
derivation receives the first ready VM only after acquiring its output locks
and execution slot. The coordinator sends the current store view at that
point. Each VM serves one assignment. The seed is checkpointed with one CPU
online. A task still running after two seconds gets the others, and builds
are told the full core count from the start. Clients get every CPU on restore.
Unused standbys are destroyed when their graph finishes or fails. Cache-only
requests start no standby VMs.

The store VM keeps two sparse result volumes per worker and one private
sparse zero source. The default configuration allows eight executing jobs
and up to eight standbys. When refilling the queue, the coordinator leaves
room for two client and management streams under Weirwall's 16-stream
limit. With eight occupied execution slots it refills to six standbys.

The coordinator checks its JSON configuration every two seconds for changes
to `Workers` (1–1024, zero or omitted selects eight). On a managed store
edit `/var/lib/pasiv-nix/coordinator.json` atomically. Active graphs and
workers finish before the coordinator adds or removes volumes and updates
both limits. Retained slots keep their volume IDs across resizing and
restarts. Other settings still need a restart.

Each verified derivation publishes its outputs together before releasing
the output locks. Other requests can reuse them while the original graph
continues. Successful dependencies remain available if a parent fails.
Managed builders serialize changes to the store VM's volume grants while
their build commands run independently.

* Evaluation writes local inputs directly into the writable store root. Uploads send missing objects in
  dependency order. The coordinator recomputes source identities and asks
  one libnix process per upload to validate and canonicalize derivations
  before scheduling. There is
  no client operation for submitting build results.
* Before scheduling dependencies, the coordinator checks the configured
  caches for all missing outputs, respecting `allowSubstitutes`. A 404
  tries the next cache. If none has the outputs, scheduling continues.
  The download includes only dependency outputs selected by the parents
  and their signed reference closures. A local build still produces every
  output of its derivation.
  A transport, signature or integrity failure aborts the request. The
  native adapter checks the signatures of the entire runtime closure
  using the coordinator's Nix keys. Existing catalog entries must match
  the signed NAR hashes and sizes. Nix streams the remaining decompressed
  NARs over available worker slots (up to 16 sockets per batch) to the coordinator, which parses
  canonical trees, hashes the stream and writes aligned file extents into
  PMEM in one pass. These writes use direct I/O, so publishing other paths
  does not wait for the page cache of transfers in progress.
  The client receives download, import and verification progress. The
  coordinator publishes verified paths about every half second while the rest
  are downloading, each no earlier than its references. A free socket takes
  the next path, so a large transfer does not hold up the paths after it. Published paths are
  released to other requests immediately and remain available if a later
  transfer fails. Failed imports leave unpublished reservations in the arena.
* The coordinator leases a result slot through the end of the output clone.
  It finds the slot's PMEM device by the PCI address Pasiv reports, because
  kernel device names follow probe order.
  The build weir replaces the entire slot with a clone of the private zero
  source before granting access, including bytes beyond any prior output.
  It provisions a fresh worker, grants read-only store access and exclusive
  write access to the slot, then boots the worker.
  The worker builds locally with substitution disabled and checks the returned
  paths against its assignment before packing them. The weir destroys the VM and revokes its grants
  before issuing one aligned Pasiv `clone_range` into reserved space.
* The coordinator never mounts a returned filesystem. It decodes a bounded
  CBOR tree with implicit output names, validates names, extents and padding,
  streams canonical NAR bytes through SHA-256 and the reference scanner,
  and checks fixed hashes and output restrictions. Direct reads bypass
  stale guest cache pages after a host clone. Failed allocations stay
  unpublished. An input-addressed build can still produce bad bytes for
  its assigned outputs. This system does not prove reproducibility.
* The whole volume is one EROFS filesystem. Block numbers are raw arena
  blocks, and an inode number is its byte position divided by 32. Each store
  path owns an immutable, page-aligned extent with its inodes, directories,
  Nix registration and list of data ranges. The EROFS root directory maps
  names to inode numbers. A publication writes the metadata of the new paths,
  the 4 KiB directory blocks whose names changed and a new root inode with
  its block map. After syncing them, the coordinator updates one of two
  alternating checksummed manifest slots and the root inode number in the
  superblock. The first two blocks are the only ones changed in place.
* `mount -t erofs -o ro,dax=always` on the volume shows the published paths.
  The kernel reads the root once, so remount to see later publications.
  Unmount before the next collection, since these mounts pin nothing.
  `.arena` is one file covering the volume. The coordinator maps
  clone results through it. `.release-*` directories hold the runtime
  closures that the boot helper binds or routes at `/nix/store`.
* A view is the address of a root directory. A client compares the block map
  of its installed root with the new one and reads only blocks that differ,
  however many generations it missed. Fresh boots read all of it.
* Each client opens `State/store.img` through an autoclearing loop device,
  creates a detached `storefs` mount with `nosuid,nodev`, restores the guest
  store's owner, group and mode, and installs bootstrap names before attaching
  it at `/nix/store`. Managed VMs use the pinned shared runtime for these names.
  Standalone VMs use a local EROFS image on a read-only loop device.
  Local files use writable ext4 inodes. Bootstrap and published objects
  use immutable EROFS inodes in the same filesystem. Lookups
  between objects stay on one mount, including with `RESOLVE_NO_XDEV`.
  Sandboxes can still bind selected inputs individually.
  The client passes a detached mount of the volume and inode numbers to the
  root ioctl. One atomic update publishes the complete set of files,
  directories and literal symlinks.
  Evaluators that cloned the mount namespace share the same publications.
  The daemon then loads registrations in one database transaction.
* Each 272-byte entry in the StoreFS root `STORE_UPDATE` batch carries
  a descriptor, flags, name and a 64-bit inode number. With flag 2 the entry
  publishes that inode of the descriptor's DAX filesystem. Otherwise it
  publishes the child with the same name, as for bootstrap entries and local
  images. All mounts of the volume share one superblock. StoreFS drops its
  cached metadata before reading new inodes, because another VM may have
  recycled their blocks. At boot the client refuses to replace a StoreFS
  that it did not mount.
* On a same-boot restart the client replays the journaled view first.
  It verifies existing EROFS routes with the kernel and reuses their
  original inodes. An interrupted update can therefore finish registration
  without replacing any inode. For each retiring EROFS name, GC asks
  StoreFS to move any local shadow into the private `.storefs-trash` directory,
  removes that tree recursively, then drops the route. StoreFS automatically
  reveals the original bootstrap object if the name had one. Retries remove
  leftover trash first and skip the move if the shared route is already gone.
  Existing file descriptors and mappings stay readable. Open immutable
  directory descriptors retain their original snapshot across retirement
  and republication. StoreFS supplies one device number and distinct logical
  inode numbers while preserving hardlink identity. Recursively deleted ext4 directories lose their children and
  report deleted paths through `/proc`.

## Garbage collection

Dynamic enrollment enables managed GC. For fixed membership, set
`"Clients":["ALICE_PUBLIC_KEY","BOB_PUBLIC_KEY"]` instead of
`AppendOnlyClients` before first publication. Include every persistent
reader. Never mix membership modes or share a private key.

Every 30 seconds the coordinator checks allocated space minus reusable
extents. At `GCHigh` percent (default 85), it keeps client roots and their
reference closures, then the most recently used remaining closures that
fit the `GCLow` target (default 70). Publication, sync, realization and
root reports update recency. Metadata, pending pins, large closures and
live roots can prevent reaching the target. `pasiv-nix-coordinator gc [keep-path ...]` starts a manual collection,
keeping the given paths in addition to the reported roots.

`pasiv-nix-coordinator store-size` prints the capacity used for both GC
thresholds in decimal bytes. It defaults to the physical arena size.
`pasiv-nix-coordinator store-size BYTES` accepts a positive decimal byte
count up to that size, saves it atomically in `State` and prints the new
value. The next maintenance cycle picks it up without a restart. This
setting neither resizes the volume nor limits allocations.

Clients report Nix's live paths and kernel pins every 30 seconds. After
quiescing Nix users, run `pasiv-nix-client shutdown` while the daemon and
tunnel are still up. It finishes pending publications, freezes rotation,
persists the names needed for reboot and waits for acknowledgement of its
final roots and private file ranges. Proceed directly to poweroff. A
dynamic client with an acknowledged shutdown can release other obsolete
ranges only when Pasiv confirms it is stopped without a checkpoint.
A fresh boot invalidates that shutdown before accessing PMEM. Recovery
uses the local name list instead of a recycled root directory.
Suspended VMs, crashes, missing reports and failed state lookups cannot
substitute for a clean shutdown. Static clients still need to report
each new round.

GC takes the exclusive coordinator lease. It waits for active requests and
blocks new ones during publication. A disconnected weir leaves a durable
lease in `State/builders` that blocks GC until the operator verifies that the
worker is destroyed and no clone remains in flight before clearing the lease.
A slot that fails before its worker is requested releases the lease itself.
An unresolved `slot-*` lease also prevents reuse of that slot and blocks
pool resizing and startup reconciliation. The coordinator retries automatically
once the lease is cleared.

A path stays in the root directory until no client needs it. Root reports can
be out of date, so a collection asks first:

1. The coordinator announces a proposal with the paths it wants to evict. They
   stay in the root directory. Clients see the new generation within a second.
2. Each client runs Nix's collector over the proposed paths. The adapter
   unregisters dead ones and keeps runtime, profile, result and temporary
   roots and dependencies of local inputs. The client answers with the paths
   it still needs.
3. Once all clients have answered, the coordinator removes the paths that
   nobody needs and starts a new round. Closures of kept paths, new root
   reports, and paths published or requested since the proposal stay.
   For a cleanly stopped dynamic client its last root report counts.

`pasiv-nix-coordinator gc` takes one of these steps. The running coordinator
finishes the collection after the last answer. If clients are missing, another
call lists them. A crashed or suspended client delays evictions, just as it
delays reuse of blocks. If a proposal evicts nothing, automatic collections
pause for ten minutes.

Between the answer and the decision, the files of an unregistered path are
still visible. When a Nix session needs such a path, the client asks the
coordinator to keep it and registers it and its references again. It registers
paths that another client kept once it installs the decision. A client that
reboots takes back its answer before it registers the whole directory.

A running client leaves all surviving routes on their original devices.
If it still uses a disappeared path, it records the inode number and physical
ranges and restores the same route after a reboot.
Run `nix store gc` on a client to rescan and
drop dead private paths between global collections. It cannot evict global
paths and reports zero physical bytes freed.

Each GC starts a new round identified by its generation. Normal publications
do not restart the round. After switching, clients send the installed
generation and coalesced physical ranges. Clients read manifests, root
directories and path metadata with direct I/O because another VM can reuse a
block without invalidating the local page cache. The previous root and the
metadata of removed paths stay allocated until every client has switched. The
client also protects the metadata and file blocks of private paths and of paths
that rejoined the catalog while keeping an older inode.

The client verifies the recorded mount ID and asks the privileged
`STORE_PINS` ioctl on the StoreFS root for a complete snapshot of pinned
raw-volume byte extents. It doubles the buffer and retries on `ENOSPC`. StoreFS derives reachable metadata and file blocks from EROFS for retired routes
with surviving references. An unread file or an open directory with
unvisited descendants still protects its data while unrelated retired
paths can release theirs. The snapshot also covers DAX
pages held by `vmsplice` after the last file and mapping close.
The scan holds `client.lock` and skips interrupted updates until replay
finishes. Coordinator requests run outside the scan lock.
The coordinator intersects the combined report with the still-retired
ranges before enforcing that a client can only release pins within a round.
It persists accepted reports alongside the allocator. A restarted client
can repeat a snapshot without reacquiring recycled ranges.
When all members have acknowledged the round,
the coordinator recycles unpinned retired space, including old root
directories and unused reservations. Reuse does not shrink the host backing file.
A missing or suspended member delays reclamation indefinitely.

Do not restore old checkpoints, fork clients or roll back state independently
of the volume. A stale snapshot can reference recycled blocks. This protocol
assumes truthful pin reports, durable state and exclusive coordinator write
access. It does not fence malicious client kernels or provide host crash
reconciliation. The coordinator retains hashes for evicted paths to reject
different contents while an old copy might still be visible.

## Current limits

The adapter uses the pinned Nix C++ API and must be rebuilt with its
matching libraries. Normal builds are supported. Repair, rebuild checking,
store optimisation and targeted GC are refused. Inline derivations
follow Nix's untrusted-client rules. The adapter streams status and
build logs through the current Nix connection and retains a bounded tail
on failure. Historical `nix log` retrieval is unavailable. A dry run lists
requested missing derivations. The coordinator resolves substitutions
and dependencies during the build.
Supported inputs are SHA-256 text, flat files (including channel archives) and recursive
sources. Supported builds are ordinary input-addressed derivations and
single-output SHA-256 or SHA-512 fixed-output derivations (flat or NAR). Dynamic and floating
content-addressed derivations are unsupported.

The arena must be below 16 TiB. All attached guests can inspect raw
bytes, including uncommitted ranges. Use one confidentiality domain. Quota enforcement and automated recovery are unavailable.
Each published Nix database
snapshot requires a full copy. There are no production performance
or aggregate resident-memory measurements yet.

## Tests

`nix build` runs the Go tests with real Nix and erofs-utils. They include
malformed results, interrupted publication, NAR comparison, image extraction,
duplicate requests and a simulated Weirwall upgrade stream. Socket tests exercise
stock Nix commands, result links, selected outputs, import from derivation,
cache hits and failure without local fallback.

Run `./tests/nix-roots.sh` to check that stage 2 and the reporter share
GC roots, and `./tests/nix-links.sh` to check the boot script's VLAN and WireGuard
setup. Both launch Nim examples in Linux user namespaces and require BusyBox.
The first requires Nix, and the second requires iproute2, wireguard-tools and ping.

To test real WireGuard traffic, peer authorization and concurrent requests
on a Linux host with user namespaces, iproute2 and wireguard-tools, run

```sh
go test -c -o /tmp/pasiv-nix.test
unshare -Urnm sh -c '. ./test-wireguard.sh; trap "kill $PN_CLIENT_PID" EXIT; /tmp/pasiv-nix.test -test.run WireGuard'
```

On an x86-64 Debian KVM host with Go, Nix, a static C toolchain, e2fsprogs, erofs-utils, Python 3,
GNU find, iproute2, wireguard-tools, util-linux, cpio, zstd and Cloud Hypervisor, run `./guest-test.sh /path/to/pasiv-guest /nix/store/...-nix-2.35.6`.
An optional third argument specifies the Cloud Hypervisor executable.
For older test initrds, set `PN_LOOP` to a matching `loop.ko.xz`.
The script uses 64 MiB sparse StoreFS images on 128 MiB scratch disks.
It boots two disposable VMs with a temporary shared PMEM file.
The writer exercises publication and the worker in one test VM. It also
runs the packaged daemon and coordinator with a simulated build weir and
checks that stock commands see and reuse a published result. It keeps
the same inode across ten missed publications and a collection, reclaims
released paths, and answers late for a second client. A pipe then
holds a single DAX page across another collection until drained. It also
reboots a client between its answer and the decision. The reader
uses discard-writes mapping, checks DAX and verifies incremental publication with a pending
local derivation and an open descriptor. After a simulated reboot
it restores a private path by inode number. It checks the mount namespace,
negative lookup invalidation, failed batch atomicity, interrupted publication,
bootstrap restoration and recursive deletion with open files, mappings and
nested directory descriptors. This test bypasses the Pasiv service.

A separate guest checks root metadata, data and xattrs across remounts, GNU find traversal,
directory offsets and inode numbers, hardlinks, shared statfs, immutability, writable file operations,
cached and scoped lookup, `RESOLVE_NO_XDEV`, cwd and `/proc` paths,
recursive sandbox binds and updates in a cloned mount namespace. It also checks that an unread
file and a directory with unvisited descendants keep their data and EROFS
metadata pinned while a retired sibling releases its blocks. Closing each
descriptor releases both. It mounts release directories with the boot helper
and replaces an inode behind the page cache, like another VM recycling its
blocks. To run just these checks, set `PN_GUEST_ONLY=vfs`. Set it to `shared`
for the two VMs above.

### Cached pathname benchmark

Run `PN_GUEST_ONLY=bench ./guest-test.sh /path/to/pasiv-guest /nix/store/...-nix-2.35.6`
with the same optional VMM argument. This boots a two-vCPU guest with a blank
arena. The test publishes to the volume and retains its detached root
descriptor for direct EROFS measurements. Both sides use relative paths
from directory descriptors. The short hit is a file under a routed name.
The symlink case follows a relative link to that file. The writable case
compares a local file with a matching file under `/state/native-ext4`. The deep hit adds 16 directory
components. Misses cover a missing child
and a missing store name. Two workers share the short hit in the parallel
case.

After 1,000 warm-up calls per filesystem and case, the test checks
`openat2(RESOLVE_CACHED)` and times 11 pairs of 100,000 raw `statx` calls
with `STATX_BASIC_STATS`, alternating which filesystem runs first. It prints
each wall-clock sample in ns/op, both medians, and the median of the paired
routed/direct ratios. The parallel numbers measure elapsed time divided
by total calls across both workers. The test checks returned type, size
and errors and races lookups against 500 publication/removal cycles.
The VFS and benchmark guests require cached symlink resolution by default.
Timing has no pass threshold. Keep the host idle when comparing revisions.

### Differential compatibility and discovery

`nix flake check` builds the package and runs the host suite. The CLI test
uses the pinned Nix twice, with a fresh store and database at the same
logical paths. It compares local Nix with the Pasiv daemon for source imports,
derivation JSON, output paths, NARs, sizes, references and closures. Generated
trees exercise both packed builder results and the cache NAR reader. Each
passes through EROFS and independent extraction before comparison with
`nix-store --dump`. Cases cover block boundaries, deep and wide directories,
non-UTF-8 names, links, executable bits and binary contents.

After the two shared-device guests exit, the script boots a third guest
with blank PMEM. It runs the same workloads on a throwaway stock store and
through the packaged daemon and coordinator. Generated graphs vary dependency
sharing, selected outputs, request order and build flags. The suite checks
dispatch counts, repeated builds, concurrent wait messages, import from
derivation, self-references, flat and recursive fixed outputs, a local flake,
channel updates from a local archive, and failure diagnostics. No external
registry, channels or caches are required. The test weir runs each packaged
worker in a new mount namespace with a fresh database and copies the result
into PMEM. This does not test production VM isolation, VLANs, the Wasm weir,
or clone-range performance.

The default generated corpus uses seeds 1 through 6. With Go, Nix and
erofs-utils on PATH, run a larger sample or replay a failing seed from
this directory. Use the same Nix release as the package.

```sh
PN_SEED=100 PN_CASES=100 go test -count=1 -run '^TestGeneratedTrees$'
PN_GUEST_ONLY=compat PN_SEED=103 PN_CASES=1 ./guest-test.sh "$guest" "$nix"
go test -run '^$' -fuzz '^FuzzPinReports$' -fuzztime=1m
```

The GC fuzzer compares the durable free and retired extents with a per-page
model after each report from three clients. Go saves minimized failures in
`testdata/fuzz`. Increase `PN_TIMEOUT` (seconds per VM) for larger guest runs.
Replay the original seed range if a failure depends on earlier publications.

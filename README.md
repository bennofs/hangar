# pasiv

A single-host Rust sandbox service for Linux. The CLI calls the same HTTP
API that other clients can use. See [the acceptance contract](ACCEPTANCE.md).

This is a development implementation. Use a disposable, dedicated host.
The daemon has root privileges. It creates mounts, transient systemd units,
network namespaces, routes and nftables rules. The source has been reviewed
for untrusted-code boundaries, but the complete host, kernel, runtimes and
image tools have not been independently assessed as a production sandbox.

## Security model for untrusted code

Treat the guest workload, OCI image contents, imported archives, guest disk,
guest network traffic and guest agent replies as hostile. Trust the host
administrator, daemon configuration, binaries, host kernel, systemd, gVisor,
the VMMs and image tools. Anyone with a scope key can run code and read or
modify objects in that scope. Every OAuth member of a shared scope has the
same access. Public image names can be replaced by any OAuth user; pin a
reviewed image by digest or in a private scope when its contents matter.

For arbitrary code from unknown repositories, prefer `--backend firecracker`
or `--backend cloud-hypervisor` on a disposable, dedicated host. The VMM runs
as a dedicated numeric user in a restricted systemd unit and receives its
disk, kernel, initrd, I/O directory and required executable files. VM disks
are marked raw before guest access; snapshots and copies retain that status.
The daemon refuses to mount raw disks on the host. VM memory snapshots are
copied into read-only backing files; restores pin those files in their own
runtime directory and cannot write the source snapshot. A VM still exposes the
host's KVM, TAP and VMM implementation to untrusted guest input. Keep the
host kernel and runtimes patched. gVisor is the default and uses a different
boundary: the root daemon mounts its writable ext4 disk, then gives non-root
runsc an ID-mapped view. The mapping preserves the disk's on-disk UIDs and
GIDs for VM launches and for snapshots. DirectFS gives the gVisor sentry
higher privileges so it can access container filesystems directly. Do not
treat either backend as protection from a compromised host administrator or
a vulnerability in its runtime.

This is not yet a hardened multi-tenant execution service. The gVisor runtime
runs as UID/GID 199998 with OCI user namespace mappings and uses the same
mapping for starts, checkpoints and restores. Its transient unit exposes only
its own runtime directory and uses a network namespace set up by the root
daemon. All gVisor instances currently share this host UID and subordinate
range; separate host identities per tenant remain necessary before treating
them as independent boundaries after a runtime escape. The `newuidmap` and
`newgidmap` helpers need `CAP_SETUID` and
`CAP_SETGID` and, on NixOS, `CAP_SETPCAP` in the unit's capability bound and
require privilege gain at startup. The daemon still performs privileged disk
and network setup. VM processes run without root; the daemon checks their
effective UID, capabilities,
`NoNewPrivs`, seccomp mode, mount namespace and jail root after boot. Cloud
Hypervisor also enables Landlock. These checks fail a launch if the process
does not have the expected boundary. They do not prove the VMM or kernel has
no exploitable bugs. VM processes remain in the host network
namespace, and Firecracker is not launched through its jailer. Test escape
containment across starts, snapshots, restores and recovery on every
supported host before relying on pasiv for hostile multi-tenant workloads.

The HTTP listener runs as numeric UID/GID 199999. The root daemon holds the
private store and accepts requests only from that UID over a private Unix
socket; it still checks tokens and scopes before executing operations. The
NixOS module runs the listener in a restricted transient systemd unit bound
to `pasiv.service`. A manually started daemon uses an unprivileged child
process with `NoNewPrivs` and a parent-death signal. The daemon requires a
local `pasiv-frontend` system account with UID and GID 199999; the NixOS
module creates it. On a manual install, create this account before starting
the daemon. gVisor also needs a dedicated UID/GID 199998, subordinate ID
range 1000000–1065534, working `newuidmap` and `newgidmap` helpers, and
kernel and filesystem support for ID-mapped mounts. Reserve the VM IDs
starting at 200000. This mapping covers guest UIDs/GIDs 0–65535; images that
need higher IDs require a larger mapping. Do not allocate any of these IDs to
other services.

```sh
sudo groupadd --gid 199999 pasiv-frontend
sudo useradd --system --uid 199999 --gid 199999 --no-create-home \
  --shell /usr/sbin/nologin pasiv-frontend
sudo groupadd --gid 199998 pasiv-gvisor
sudo useradd --system --uid 199998 --gid 199998 --no-create-home \
  --shell /usr/sbin/nologin pasiv-gvisor
sudo usermod --add-subuids 1000000-1065534 \
  --add-subgids 1000000-1065534 pasiv-gvisor
```

Image imports run in transient systemd workers. Registry downloads are
restricted to configured hostnames and resolved addresses outside common
private and link-local ranges. Archive unpacking runs without network access.
The unpacker has write access to the new image filesystem, so image tools
and the host filesystem parser remain
part of the trusted computing base. Import only into a dedicated store and
keep skopeo, umoci and the host kernel patched. Do not place other host data
in the store or make its paths writable by unprivileged host users.

Online guests can reach public network destinations. Host firewall rules
block guest traffic to the host, other `pvs*` endpoints, common private and
link-local ranges, including IPv4 metadata addresses, and IPv6 unique-local
and link-local ranges. These rules do not replace an upstream egress policy:
public proxies, NAT64 gateways or services exposed through public addresses
can still provide access to internal resources. Use `--offline` or restrict
the entire scope with `pasiv scope offline` when code needs no network. If
online access is required, apply an upstream policy for the destinations you
intend to allow.

Keep the API on loopback. For remote use, terminate TLS at a trusted proxy
with authentication, request timeouts and upload limits. Protect the local
session, OAuth introspection credentials and proxy configuration as host
secrets. A scope key is a full access credential for its scope. The service
does not provide an availability guarantee: guest resource exhaustion,
disk pressure and runtime failures can disrupt the host or other guests.

## Nix and NixOS

Add this repository as a flake input named `pasiv`. On x86-64 or ARM64
Linux, include these entries in your NixOS system's `modules` list:

```nix
pasiv.nixosModules.default
{ services.pasiv.enable = true; }
```

After switching to the new configuration, try:

```sh
sudo pasiv whoami
sudo pasiv launch --memory 512M
```

The module installs the CLI and starts `pasiv.service` on loopback. On
startup it generates a private login for the local administrator in
`/run/pasiv/session`. The root CLI automatically uses it unless you specify
a URL, token or session. The token rotates on restart. The local user's
data persists and the active scope resets to personal.

On an empty image catalog the service imports a BusyBox OCI archive built
by Nix as `public/default`, so the first shell works without a registry.
Set `services.pasiv.initialImage` to another OCI archive or `null` to skip
this. For a fuller userland, run `sudo pasiv image import debian:13 --name default`.

### Host setup

- The module supplies gVisor, Firecracker, Cloud Hypervisor, the static guest
  agent, BusyBox and the image tools. Both VMMs come from pinned Nixpkgs.
  Their isolated roots receive read-only mounts of the executable, loader
  and required libraries. VM backends require host KVM support.
- The module enables IPv4 and IPv6 forwarding and allows traffic from
  `pvs*` through the NixOS nftables forwarding filter when active.
  Set `services.pasiv.enableForwarding = false` to manage routing yourself.
  Reserve the interface prefix, subnets and VM IDs described below.
- The default store is `/var/lib/pasiv`. On an empty directory without
  reflinks the module creates a sparse Btrfs image at
  `/var/lib/pasiv-storage/store.btrfs` and mounts it on the store. Its
  initial capacity is 75% of available space. This does not reserve space.
  Monitor the backing filesystem as well as `pasiv usage`. The module
  reuses the image on reboot and never formats an existing store. Set
  `services.pasiv.autoStorage = false` to disable this fallback. A custom
  `settings.root` must support reflinks directly.

### External OAuth and overrides

Set an introspection endpoint to disable the local login and use
`pasiv login` with your identity provider. Omit the environment file if the
endpoint needs no authorization header.

```nix
services.pasiv = {
  enable = true;
  settings.oauth_url = "https://identity.example.org/introspect";
  settings.audience = "pasiv";
  environmentFile = "/run/secrets/pasiv.env"; # PASIV_INTROSPECTION_AUTH=...
};
```

Other daemon settings follow [pasiv.example.toml](pasiv.example.toml).
Keep secrets out of `settings`, which is written to the Nix store.
Custom VMM paths should point to static binaries. Firecracker and Cloud
Hypervisor share a stripped ELF kernel on x86-64 or an uncompressed
`Image` on ARM64. The matching initrd mounts `/dev/vda` and starts
`/.pasiv/agent`. Override `settings.kernel` and `settings.initrd` together
and keep the same pair for memory snapshot restores.

### Flake outputs

`nix build` produces `result/bin/pasiv` and `result/bin/pasivd`.
The flake also exposes `pasiv-guest`, `pasiv-kernel`, `pasiv-initrd`,
`pasiv-image`, `gvisor`, `firecracker` and `cloud-hypervisor`. On x86-64,
`nix flake check` also exercises local login and first startup in a NixOS
VM and boots a test disk under QEMU using both VirtIO PCI and MMIO.

## Build and run

The tested host was Debian 13 on x86-64, with systemd, cgroup v2, KVM, a
Btrfs store and an uncompressed ELF Linux cloud kernel. Install Rust,
gcc, libc6-dev, busybox-static, cpio, xz-utils, kmod, curl, iproute2,
nftables, e2fsprogs, util-linux, skopeo and umoci. Provide runsc with
its matching sidecars, static Firecracker and static Cloud Hypervisor.
The tested versions were runsc release-20261207.4, Firecracker 1.18.0
and Cloud Hypervisor 55.0.

```sh
guest_target="$(uname -m)-unknown-linux-musl"
rustup target add "$guest_target"
cargo build --locked --release --bin pasiv --bin pasivd
cargo build --locked --release --no-default-features --target "$guest_target" --bin pasiv-guest
sudo install -d /opt/pasiv
sudo install target/release/pasiv target/release/pasivd /usr/local/bin/
sudo install target/"$guest_target"/release/pasiv-guest /opt/pasiv/
scripts/initramfs.sh > /tmp/pasiv-initrd
sudo install -m 644 /tmp/pasiv-initrd /opt/pasiv/initrd
```

The initramfs script packages the running kernel's VirtIO modules. Pass a
kernel release as its first argument if the guest kernel differs. Install
the matching uncompressed kernel at `/opt/pasiv/kernel`. The two VM
backends use VirtIO block, network, balloon and vsock devices. Rebuild
the initramfs when upgrading. Enable `CONFIG_PAGE_REPORTING=y` and
`CONFIG_VIRTIO_BALLOON=y` or `m` in the guest kernel. The guest agent and
static BusyBox are injected at image import under `/.pasiv`.

Copy [pasiv.example.toml](pasiv.example.toml) to `/etc/pasiv.toml` and adjust
the paths, OAuth endpoint, audience, disk budget and networks. Protect the
configuration and binaries from writes by unprivileged users. Use a dedicated
root-owned mode 0700 store on a filesystem with reflinks. Ordinary ext4 works
inside the disk files. It cannot serve as the host store. The daemon checks
reflinks at startup. Reserve enough **physical** space for writes, snapshots
and imports. Monitor `pasiv usage` or use `pasiv usage --sync` to flush
delayed allocation before sampling.

Reserve the `pvs` interface prefix, the configured subnets and numeric VM
UIDs and GIDs starting at 200000. Each guest uses a /30 and a /126 for
its point-to-point links. Enable forwarding for both IP families on the
router and allow forwarding to the uplink in the host firewall. The daemon
leaves global forwarding settings alone. Its own nftables rules deny peer
forwarding, filter guest source addresses and masquerade outbound traffic.

```sh
sudo /usr/local/bin/pasivd /etc/pasiv.toml
```

Run one daemon per host. The server binds to loopback. For remote clients
put it behind a TLS reverse proxy with request timeouts and upload limits.
Set `PASIV_URL` to the HTTPS origin. The daemon sends bearer tokens to the
configured OAuth introspection endpoint. Provide the endpoint's authorization
header through the daemon environment variable `PASIV_INTROSPECTION_AUTH`
when required. The response must have an active token, a subject and the
configured audience. The client accepts an existing OAuth access token
through a hidden prompt or `PASIV_TOKEN`. Login stores a mode 0600 session in
`~/.config/pasiv/session`. Set `PASIV_SESSION` for another profile.

## Use

```sh
pasiv login
pasiv image import debian:13 --name default
pasiv launch
pasiv start isolated --offline
pasiv start app --memory 2G --cpus 2
pasiv exec app
pasiv snapshot app live --mode memory-disk
pasiv restore live --name copy
pasiv snapshot app cold --mode disk
pasiv restore cold --name fresh --memory 4G --cpus 4
pasiv delete app copy fresh live cold
```

The launch shell stops its sandbox on exit or Ctrl-]. The name and disk
survive. An exec shell leaves it running. Use `pasiv exec app -- /bin/id`
for an explicit executable. Use a system image containing systemd as
`/sbin/init` for `--mode system`. The stock Debian container image lacks
systemd. Use `--backend firecracker` or `--backend cloud-hypervisor` for
a VM. To borrow a stopped VM's root disk, pass `--disk owner:root` to a
second VM. The owner cannot run until the borrower stops. Mount the disk
inside the guest. Snapshots of borrowers with a secondary disk are rejected.

Pass `--offline` to `launch`, `start`, or `restore` to keep the instance's
network interface disconnected. Offline instances have the same virtual NIC
topology as other instances, but receive no addresses or routes and the host
drops all traffic on their endpoint. Snapshots inherit this setting. The
setting cannot be removed from an existing instance. When a running instance
is restricted by its scope, traffic is blocked immediately; its existing
addresses disappear on its next start.

`pasiv scope offline [name]` permanently restricts the active or named scope
to offline instances. It requires an OAuth member, immediately blocks traffic
for running instances, and marks every instance and snapshot offline. Scope
API keys cannot change this policy.

### Resource limits

`launch`, `start` and `restore` accept `--memory` (whole MiB, or M/G suffix)
and `--cpus` (whole CPUs). The API uses numeric `memory_mib` and `cpus`.
New instances default to 8192 MiB and one CPU. The example allows up to
32 GiB and eight CPUs. Omitting `max_memory_mib` or `max_cpus` caps that
resource at its configured default. Minimums are 128 MiB and one CPU.

Stop an instance before resizing it. For example, run `pasiv stop app`
then `pasiv start app --memory 4G`. Unspecified values carry over from
the instance or snapshot. Memory snapshots require the original sizes.
During the first upgrade, keep the old `memory_mib` value until the daemon
has recorded it for existing objects, then change the default as needed.

VMs get the requested vCPU count and guest RAM. Both VMMs enable free-page
reporting and start with an empty balloon. Guests can still use their full RAM
at once. Budget for peak usage and VMM overhead. gVisor uses a CPU quota
and a memory cgroup limit including runtime overhead. Its virtual
`/proc` may report host capacity.

Firecracker and Cloud Hypervisor restores from the same memory snapshot
share clean RAM pages on demand. Writes are private to each VM. The original
VM keeps its own RAM. Deleting the snapshot leaves running clones intact.
Their backing files remain on disk until the last clone stops. gVisor
continues to load an independent checkpoint per sandbox.

For restored VMs, `pasiv inspect` reports `snapshot_memory` when available.
`backing_bytes` is the logical RAM file size. `mapped_kib`, `pss_kib`,
`shared_clean_kib` and `private_dirty_kib` cover only the VM's private
mappings of that file. PSS apportions shared pages across mappings.
A zero mapped size can indicate Cloud Hypervisor fell back to copying RAM.
On upgrade, the daemon converts existing VM memory snapshots to read-only
backing files. Older daemons cannot restore the converted format.

Root filesystems use ext4 online discard. Both VM backends pass discard
to sparse raw files. Deleting a file releases unshared blocks asynchronously.
Snapshots and reflink copies can keep shared blocks allocated.

### Memory pressure

The daemon checks host `MemAvailable` and memory PSI every second between
passes. It inflates VM balloons and lowers gVisor's cgroup `memory.high`
under pressure. The VM balloon can deflate on guest OOM. The configured
RAM and hard limits stay unchanged. `pasiv inspect` shows the requested
`memory_target_mib` separately. It can be null during recovery or while a
backend is unreachable. The target does not measure physical usage.

- The critical threshold is the larger of `memory_reserve_mib` (2048 by
  default) and 5% of host RAM. Reduce the reserve on small hosts. Starts
  and restores must leave this much available after allowing for the
  smaller of `min_memory_mib` (512 by default) and each pending guest's RAM.
  This is also the floor for each guest's target.
- Reclaim starts within 5 percentage points of the critical threshold or
  when 10-second PSI `some` reaches 5% or `full` reaches 1%. At the critical
  threshold or 5% PSI `full`, reclaim accelerates and new starts and
  restores are rejected with HTTP 503.
  Without PSI the daemon uses available memory alone.
- Recovery starts once PSI subsides and available RAM exceeds the critical
  threshold by 15 percentage points. Busy instances wait for a later pass.

The controller samples each VM agent's `/proc/pressure/memory` and each
gVisor unit's `memory.pressure` every two seconds between passes. Inspect
`memory_psi.some` and `memory_psi.full` for ten-second stall percentages.
The field is null for missing or invalid readings and after six seconds
without a fresh sample. Those guests follow the normal host policy.

A normal step is 1/16 of configured RAM, at least 16 MiB. Guests with
`some` at least 5% or `full` at least 1% give up a quarter step during
reclaim and recover first, up to two steps at a time. Critical host
pressure takes four steps from everyone, regardless of guest reports.

Between reclaim and recovery, the controller can shift up to 128 MiB of
target RAM every five seconds from a guest below 1% `some` and 0.2% `full`
to a high-pressure guest. It checks available host space for the entire
grant and respects both instances' limits. A target change does not
guarantee that a workload benefits.

VM readings require PSI in the guest kernel and the updated
`pasiv-guest` embedded at image import. Existing disks and cached images
keep their original agent. Importing the same OCI digest reuses its disk.

Ballooning is cooperative. A burst of allocations or an unresponsive guest
can exhaust memory before reclaim completes. Keep headroom for the host.

### Images

Registry imports default to public. The daemon resolves approved registry,
authentication and content hosts and pins the download worker to those
addresses. Configure all required CDN hosts in `registry_hosts`. Extraction
runs offline. One import runs at a time. Use `--private` to import in the
active scope. Archive imports use the active scope. Export returns the
immutable OCI archive, excluding the injected agent. An instance disk
cannot be exported.

```sh
pasiv image export public/default > base.tar
pasiv image import - --name mybase < base.tar
pasiv image default mybase
pasiv scope create team
pasiv image share mybase team
pasiv scope key team
pasiv scope use team
pasiv image default mybase
pasiv scope use
```

Another client runs `pasiv scope join` and enters the key at the prompt.
OAuth members can issue further keys. Key-only clients cannot. A new team
pins the creator's current public default by digest. Private images require
explicit sharing. A public name can be changed by any OAuth user, so pin a
default before relying on its contents.

## API

Send JSON to `POST /v1` with `Authorization: Bearer …`. An OAuth user can
select a joined scope with `X-Pasiv-Scope`. A key selects its own scope.
The [request enum](src/lib.rs) defines operations. For example, a start
request can be as short as `{"op":"start","name":"app"}`. Use
`{"op":"snapshot","name":"app","snapshot":"base","mode":"disk"}` and
`{"op":"restore","snapshot":"base","name":"copy"}` to branch.
Send or receive archive bytes with `POST` or `GET` at `/v1/archive` using
`X-Pasiv-Name`. Exec uses an authenticated session with length-prefixed
frames over a guest Unix socket or vsock port 5050.

## Verification

`cargo test` exercises the unprivileged checks. Run `scripts/test-nat.sh`
with sudo available for the isolated dual-stack router test. This uses
temporary mount and network namespaces and a local echo server.

Run the remaining tests against an **empty disposable scope**. They create
and delete fixed names. Provide a Debian 13 default image, a Debian systemd
image named `system` and a Python image named `nettest`. The resource test
requires PSI on host and guest and the current agent. The examples below
assume an existing OCI archive with systemd installed. To build this
optional test fixture with Podman, run the following commands.

```sh
podman build -t pasiv-system -f scripts/system.Containerfile scripts
podman save --format oci-archive -o system.tar pasiv-system
```

With the fixture ready, run the tests.

```sh
pasiv image import debian:13 --name default
pasiv image import system.tar --name system
pasiv image import python:3.13-slim --name nettest
cargo test --test acceptance -- --ignored --skip benchmark --test-threads=1
PASIV_RUNS=10 cargo test --test acceptance benchmark -- --ignored --test-threads=1 --nocapture
```

Use `PASIV_SEED` to replay the randomized choices. Scheduling still varies.
See [local measurements](BENCHMARKS.md) for a sample. Benchmarks include
CLI startup, OAuth and API latency. The guest readiness
check is the agent's response after spawning the command or reaching
systemd's `basic.target`. Applications may need their own readiness checks.

## Operational limits

Independent launches, snapshots, restores and deletes can run concurrently.
Conflicting operations on the same scoped name or borrowed disk wait for
each other. Restores can share a snapshot. Catalog publication still
serializes writes and syncs the entire catalog to disk.

`import_mib` caps the temporary filesystem for each image import. Allow
space for downloaded layers and unpacked files to coexist. The example
sets 2048 MiB (2 GiB) per import.

Restore uses the original backend and compatible runtime
versions. Close interactive sessions before live snapshots. Restoring open
network connections is unsupported. Recovery reconciles runtime records and
staged disks on daemon startup. There is no continuous runtime supervisor,
distributed state or automatic image garbage collection. Keep the store,
kernel and runtime configuration stable across restarts.

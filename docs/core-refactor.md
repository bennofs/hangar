# A smaller Pasiv core

Proposal for discussion. The unit of ownership, recovery and copying is a pod.
The unit of authority is an operation on a specific object or a projection of
its data. Knowing that a pod exists must never imply access to its guests.

## Boundaries

| Component | Owns | Can leave out |
| --- | --- | --- |
| Host broker | One private Unix socket, catalog, reconciliation, storage, VMM and link lifecycle, resource ceilings and isolation | Users, keys, scopes, HTTP, DNS, policy engines and packet inspection |
| Gateway | HTTP and streaming adapters, identity verification, delegation, response filtering and audit | A required identity provider or a built-in tenancy model |
| Services | Relai, DNS, overlay routing, credential providers and their own configuration | Broker plugins and service-specific catalog tables |
| CLI | Login, key delegation, name resolution, manifest rendering, interactive sessions | A second implementation of reconciliation or authorization |

A local owner can use the socket without a gateway. Possession gives complete
control. Restrict it with OS permissions and never mount it into workloads.
Sandbox the broker with only the host resources required for its duties.
Retain per-VMM and TPM isolation. Run the gateway under a distinct restricted
identity, each policy in a bounded Wasmtime store, and services in VMs.
The broker and the gateway process holding its socket remain trusted.
An HTTP parser can be isolated from that process via a typed internal interface.
A compromised gateway with the socket can still control the host's Pasiv objects.
If that risk is unacceptable, narrow the socket authority before building plugins.

Today [dispatch](../server/src/service.rs) mixes scope checks, policy changes
and VM actions, and the [schema](../server/src/schema.sql) embeds scope membership,
keys and network policy. First separate the operation contract from these
concerns. Keep the existing serialized catalog commits, pending creation,
runtime adoption and disk ownership checks wherever possible.

## Small declarative model

Borrow Kubernetes' [object envelope](https://kubernetes.io/docs/concepts/overview/working-with-objects/kubernetes-objects/),
[versioned reads and watches](https://kubernetes.io/docs/reference/using-api/api-concepts/)
and [sidecar lifecycle](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/).
Keep two top-level kinds, Pod and Image. A VM is an addressable member owned
by one pod. An image is immutable pod content plus mutable metadata. A
single-VM image is the simplest pod image and can supply a new sidecar.

Example of a resolved pod after creation, with defaults omitted.

```yaml
apiVersion: pasiv/v1
kind: Pod
metadata:
  uid: 10000000-0000-4000-8000-000000000001
  name: builder
  resourceVersion: "42"
  generation: 3
  labels:
    purpose: build
  annotations:
    dns.example/alias: build
spec:
  desiredState: Running
  restartPolicy: Never
  main: 20000000-0000-4000-8000-000000000001
  members:
    - metadata: {uid: 20000000-0000-4000-8000-000000000001, name: app}
      image: 30000000-0000-4000-8000-000000000001
      preserveMemory: true
    - metadata: {uid: 20000000-0000-4000-8000-000000000002, name: router}
      image: 30000000-0000-4000-8000-000000000002
      preserveMemory: false
  uplink: 20000000-0000-4000-8000-000000000002
  links:
    - metadata: {uid: 40000000-0000-4000-8000-000000000001}
      ends: [20000000-0000-4000-8000-000000000001, 20000000-0000-4000-8000-000000000002]
status:
  observedGeneration: 3
  phase: Running
  conditions:
    - {type: Ready, status: true}
```

- Assign immutable, never reused UUIDs to objects, members and links. Allocate
  IDs for new entries together, allowing local aliases only in the authoring
  layer. The CLI can generate proposed creation UUIDs and persist the mapping
  for repeat applies. The broker rejects collisions and retired IDs. Names
  are display metadata. Resolve once within the caller's visible set and
  reject ambiguity. Never retry by name after conflict.
- Use bounded string labels for selection and bounded, namespaced annotations
  for opaque service data on every object. Reserve protected prefixes at the
  gateway. Reject unauthorized writes through every path, including create,
  copy and whole-spec replacement. Keep secrets and grants outside the catalog.
  A scope can be a protected tenant ID with membership in the gateway.
- Keep one revision per aggregate. Compare it on mutation. Increment generation
  on spec changes only. Status belongs to the broker and includes per-member
  runtime IDs, assigned addresses, exit reasons and observed generation.
  A runtime UUID changes on each boot so a delayed exec cannot hit a restart.
  Check all authorization-relevant source and target revisions atomically
  when admitting an operation. Pin targets for streams and long-running work.
- Start with create, get, list, conditional replace, delete and watch. List
  returns a consistent snapshot and cursor. Watch from that cursor or require
  a relist after expiry or broker restart. Send removals when visibility is
  lost. A slow reader must never stall reconciliation. Start with one writer
  per spec and conditional metadata patches. No field managers, CRDs, generic
  admission webhooks, scheduler or distributed consensus.
- Both CLI and manifests write the same spec. Store intent before acting.
  Reconcile after changes, process exits and broker recovery. Report pending
  or failed conditions without losing intent. Exec, attach, tunnel, capture
  and export are explicit operations, never replayed just because a spec was
  reread. Give capture a destination UUID for safe retries.

## Lifecycle and networking

`pasiv run` creates or starts a pod. `run --join POD` adds a sidecar with its
own disk. Keep the main member fixed. Start sidecars before main, retry failed
sidecars with bounded backoff and report degraded status. A running VMM does
not prove guest readiness. Do not promise application-level readiness.
On main exit, cancel sidecar retries and stop all sidecars before starting
another incarnation. Persist the exit against the run ID. A normal one-shot
run stays completed until explicitly started again. With `Always`, restart
the entire pod with backoff. An explicit stop first commits Stopped and wins
over pending restarts. On recovery settle outstanding systemd jobs before
releasing any disk, address or slot. Extend the [lifecycle model](lifecycle-model.md)
to check these races including broker crashes during teardown.

Use one uplink owner per connected pod. Allow no uplink for isolated workloads
so removing Relai never silently gives them internet access. Provide only
private two-ended Ethernet links within the pod. No shared switch, implicit
host IP, cross-pod wiring or automatic fallback uplink. Preserve host firewall
and anti-spoofing constraints on the uplink. Give NICs stable positions across
restarts. The router guest owns internal addressing, DHCP and routing.

Start with stopped-only topology edits. For a live join that needs a new NIC,
return a restart-required plan and require explicit consent to restart.
Prototype both VMMs before promising hotplug. A sidecar failure must leave
its peers disconnected from its uplink. An enforced router also needs gateway
protection against replacement, exec, disk access, policy edits, added links,
capture and export. Controlling the main VM must not grant control of the router.

Today's [tunnel](../server/src/network.rs) relies on a host route to a guest
or Relai's injection device. A private L2 endpoint need not even have an IP.
Keep direct TCP tunnels to uplink guests. For interior guests use a managed
guest agent or an explicit router forward. Test agentless UEFI behind a router
before retiring injection. Defer UDP until a datagram-preserving path exists.
Do not add a hidden management NIC to every VM.

## Images and forks

Capture the member set, disks, boot configuration and topology as one unit.
Each member has a Boolean `spec.members[].preserveMemory`. Propose defaulting
to false so saving RAM is explicit. In the example, a live snapshot resumes
the app and cold-boots the router from its copied disk. Both disks and the
link are always part of the image.

Edit this field while running without restarting the VM. Capture and live
fork use the committed spec at the requested revision. Reject a stale revision
before pausing any VM. Changing the setting affects subsequent captures only.
Remove `--disks-only` and `--fresh`. For a disk-only snapshot set every member
to false. To cold-boot from an existing immutable memory image, set the
corresponding destination member to false before its first start. Discard its
saved state in the copy only. Setting true cannot recreate missing memory.

Start with stopped disk copies. Stopped members have no live memory to save.
For a running member with true, require support for saving RAM and VMM state
or fail the whole capture. A disk-only UEFI member can therefore coexist
with a resumable managed guest. Record which members actually have saved state
in the image manifest. Validate resume compatibility before starting any VM.

For live copies serialize against reconciliation, freeze topology, pause all
running members, stage all disks and selected runtime states, resume sources
on every failure path and publish one complete image or none. Test recovery
from a broker crash at each boundary. Pausing gives crash consistency.
Resumed guests must tolerate cold-booted peers and lost network sessions.
Respect current UEFI and TPM limitations.

Allocate fresh object, member, link and runtime IDs on fork. Rewrite typed
internal references. Preserve NIC layout and validate restore constraints.
Treat source images as initialization inputs once disks are materialized.
Reauthorize all copied content and rebuild protected metadata for the destination.
Opaque annotations cannot safely be rewritten, so copy only explicitly portable
keys. Never inherit provider grants by copying an image.

Disk and RAM can contain credentials, CA keys and overlay identities. Clearing
metadata cannot sanitize them. Keep durable provider secrets outside the pod.
Require a fresh binding for each fork. For sensitive routers require
`preserveMemory: false` and keep secrets off persistent disks. Reject a copy
if the destination cannot be trusted with the disk contents.
Never silently omit a sidecar. A principal
allowed to export the whole pod must be trusted with every member's contents.

## Socket and delegated access

Preserve [one operation per connection](../server/src/service.rs). Use bounded
length-prefixed frames with a typed JSON request and result, optional binary
data, channel identifiers, half-close, cancellation and terminal status.
No request multiplexing. Define limits, backpressure, disconnect behavior and
error codes once. Prove with get, watch, interactive exec and a TCP half-close.
Expose HTTP JSON and streamed responses publicly, with a WebSocket adapter
for duplex clients. Terminate protocols in the gateway.

Start with a fixed policy implementation to prove the contract. Then let a
Wasmtime component see a canonical typed operation, verified identity, trusted
object facts and proposed changes. Return deny or a constrained grant with
allowed fields, targets, stream kind and expiry. No raw socket, ambient WASI,
arbitrary subrequests or data-plane callbacks. Limit fuel, memory, output and
wall time. Fail closed on errors and unknown operations. Custom identity
verification, if needed, is a separate trusted root step. A delegated module
must never be able to assert a new root identity.

The CLI requests a child key with an optional policy module. The gateway
stores a hashed opaque key, parent reference, module digest, expiry and
revocation state. Evaluate every ancestor on the same operation and intersect
constraints in trusted code. Denial wins. Bound chain depth and forbid cycles.
A child cannot remove or replace a parent. Recheck before dispatch, on watch
events and on relevant policy changes. Close affected streams on revocation
or expiry. Filter lists, errors and watch transitions as carefully as reads.
Do not let a child observe fields hidden by its parent. Do not allow arbitrary
rewrites that change the meaning of an already authorized operation.

## Three acceptance scenarios

1. **Credential provider.** A parent grants a service only a watch of opted-in
   pod IDs, router runtime IDs and provider bindings, plus use of one dedicated
   claim endpoint. The service cannot inspect specs, exec, tunnel to arbitrary
   ports or export disks. Prefer an outbound authenticated connection from
   the router to the provider when inbound reachability is difficult. Bind it
   to the current runtime through a one-use bootstrap delivered only to that
   router. Prototype this provisioning path before committing to an API.
   Relai handles the [hook](../relai/OPERATIONS.md#hook-connections) inside
   its VM. The provider restricts upstream destinations and injects credentials
   only on authorized requests. Test guest CA trust and client compatibility.
   Missing provider means denied traffic. Today hooks can bypass outer policy,
   so enforce mandatory restrictions before handing off a flow.
2. **DNS.** Grant list/watch of just approved names and reachable addresses.
   Publish only unambiguous records in the chosen zone. Withdraw on stop,
   rename, loss of visibility or stale watch. A private address behind Relai
   requires a route or published endpoint. Never infer reachability from a name.
3. **Overlay.** First prove a router VM can present an assigned overlay address
   to a guest via DHCP or static configuration, including return routing,
   MTU and peer identity. Verify what the guest and a remote peer each see.
   If NetBird requires the endpoint inside the guest for the desired semantics,
   keep that integration in the guest. No overlay-specific broker API.

## Delivery order and removal gates

1. **Prove discovery first.** Extract typed operations and a read-only
   projection from the existing broker. Demonstrate DNS and provider discovery
   with a fixed restricted gateway. Test denied reads, stale names, revoke
   during watch and reconnect without missed deletions.
2. **Move authority out.** Introduce UUIDs, revisions, the private socket and
   HTTP adapter. Exercise delegation first with fixed policies, then Wasmtime.
   Remove broker OIDC, keys, scopes, public-image rules and HTTP only after
   all remote paths enforce equivalent chosen restrictions.
3. **Reconcile single-member pods.** Replace imperative starts with durable
   intent. Test one-shot completion, restart, kill, adoption and crash recovery.
   Use a new catalog for development. Keep old stores untouched and reject
   incompatible schemas. No compatibility server or automatic destructive reset.
4. **Add sidecars and links.** Test isolation, router loss, join, main exit,
   stopped pod copies and both backends. Delete cross-pod disk lending unless
   a concrete use case justifies its ownership and recovery complexity.
5. **Move Relai.** Boot a pinned router image, prove provider binding, tunnel
   reachability and independent updates. Move policy, CA handling, logs and
   packet capture to the service. Remove host Relai and scope policy once the
   default cannot bypass required filtering.
6. **Finish live forks.** Exercise mixed resume and cold boot, all-disk copies,
   stale spec edits, partial failures and secret handling. Keep unsupported
   combinations explicit. Run the
   overlay experiment independently of the core release.

The first decision is whether the gateway may hold full broker authority.
The second is whether a pod owner may always read every disk. If protected
sidecars are required, separate permission to operate the main VM from
permission to copy the pod before implementing images.

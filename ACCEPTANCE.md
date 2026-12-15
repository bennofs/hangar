# pasiv acceptance criteria

## Intended behavior

1. **Lifecycle.** Create, inspect and delete sandboxes in the active scope.
   Firecracker and Cloud Hypervisor boot systemd or run a container command.
   gVisor runs containers. Ready means the workload responds.
   `pasiv launch` starts the active scope’s default image on gVisor, prints
   the sandbox name and opens a shell. On every backend and in every supported mode, closing
   or detaching from the launch shell stops the entire sandbox, even
   when systemd is still running. Its name and disk survive until deletion.
   `pasiv start` uses the same defaults without attaching. Deletion frees
   owned resources and leaves borrowed disks intact.
   New instances default to 8 GiB and one CPU. Launch, start and disk
   restore accept RAM and CPU overrides within host policy. Restarts retain
   them. Reject live resizing and changes on memory restore. Both VMs
   negotiate free-page reporting.
2. **Storage.** Large sparse ext4 disks use reflinks to share unchanged
   blocks and isolate writes. Operators see actual host usage. On each
   backend, write and sync 64 MiB of random data to the root filesystem.
   Delete it without taking a snapshot. Host usage must rise and then fall
   by at least 48 MiB each while the sandbox stays running.
3. **Disk attachment.** Attach a stopped VM's disk to another VM as a
   secondary disk. Writes survive detachment and return to the owner.
   Only one VM may use it at a time. gVisor mounts trusted images only.
   Promote disks to raw before VM use and record exposure on attachment.
   Promotion is irreversible. Raw disks and their
   descendants retain exposure history and are never mounted on the host.
4. **Networking.** Each sandbox gets one host endpoint (VM TAP or gVisor
   veth). Online sandboxes get one unique IPv4 and IPv6 address from the
   configured pools; the host routes and NATs outbound traffic, and peers
   cannot communicate. An offline sandbox retains its normal NIC topology
   but gets no addresses or routes, and host policy drops all endpoint
   traffic. Snapshots retain the offline setting.
5. **Snapshots.** Restore repeatedly, with the source running (a fork) or
   deleted. Each restore has independent writes and a fresh network identity.
   **Memory + disk** resumes execution. **Disk only** boots or starts the
   workload afresh from the captured disk.
6. **Channels and exec.** Host and guest exchange data in both directions
   over vsock for VMs or Unix sockets for gVisor. A small guest daemon
   gives `pasiv exec` an interactive shell with terminal resizing, Ctrl-C
   and exit status, without SSH or an open network port.
7. **OCI import.** For registry imports the client sends a reference,
   optional local name and target scope. The daemon resolves a tag or digest, fetches
   the target platform's image and verifies its digests. Importing the same
   image from a registry, archive or stdin (`-`) yields the same immutable
   ext4 base. Moving a registry tag leaves existing imports unchanged.
   Honor layer overwrites, whiteouts, opaque directories and image defaults
   for entrypoint, arguments, environment, user and working directory.
8. **OCI round-trip.** Export a trusted image and reimport it. File contents,
   ownership, permissions, hardlinks, symlinks and workload defaults survive.
   Reject raw exports before any mount attempt.
9. **Scopes.** OAuth login starts in the user's private scope. Images and
   instances belong to the active scope by default. Registry imports default
   to `public`. Everyone can use public images. Launching one keeps the
   instance, disks and snapshots in the launching scope.
   - Each user and shared scope can set its own default with `pasiv image
     default <image>`. Users fall back to `public/default`. A new scope
     inherits the creator's current default by digest if public. If private,
     use the public fallback unless explicitly shared. Later changes to the
     creator's default do not affect the team. All members and scope keys
     use the same team default.
   - Any authenticated user can replace a public image by name, including
     `default`. Only launches resolving that name see the atomic change. Existing
     instances and snapshots retain their original contents.
   - Users can create shared scopes. `pasiv scope join` prompts for a key
     without echoing it and selects that key's scope. A scope key sees only
     its own scope's resources and public images, even for a user in several
     scopes. An invalid key leaves the current scope unchanged.
   - Any member signed in via OAuth can issue keys for that scope,
     including a member who joined with a key. `pasiv scope key` issues a
     key for the active shared scope. A scope key alone cannot issue keys.
   - An OAuth member can permanently restrict a personal or shared scope to
     offline instances. Running instances lose network access without a
     restart, and all instances and snapshots become offline. Scope keys
     cannot change this policy.

## Robustness

Invalid TOML or missing reflink support prevents startup.

10. **Access.** With two users and two shared scopes, verify that lists and
    direct lookups by name, ID or digest enforce the same boundaries. Reject
    cross-scope disk attachment, restore, exec and channel access. Verify that
    a second member can issue a working key with OAuth and cannot do so
    with only a scope key. Denials have no side effects.
11. **Disk safety.** Reject promotion of mounted images and concurrent disk
   use. A crash during attachment cannot undo raw status or erase exposure.
12. **Capacity.** Race two launches for the last address pair. Exactly one
    succeeds. The other leaks nothing and can retry once capacity returns.
13. **Import isolation.** Run downloads and extraction in sandboxed workers
    with bounded concurrency, CPU, memory, I/O, storage and runtime. Only
    downloads may reach approved registry endpoints. Workers cannot access
    daemon secrets, control sockets, other images or running sandboxes.
    During stalled, corrupt or oversized imports and worker crashes, existing
    workloads stay responsive and unrelated launches succeed. Failed imports
    release staging space and leave published images and names unchanged.
14. **Concurrency.** Run each race on every backend with a bounded timeout.
    - With spare capacity, run multiple launches from one image and multiple
      restores from one snapshot in parallel. All succeed with distinct IDs,
      addresses and independent writes.
    - Hold a snapshot open. An unrelated launch must finish before the
      snapshot is released. Its result survives a failed snapshot.
    - Take overlapping snapshots in both modes while the guest atomically
      replaces a numbered, checksummed file. Both snapshots must restore to
      one complete version valid during that snapshot's request.
    - Race two launches for one name, then race snapshot against source
      deletion. Only one launch wins. A successful snapshot remains restorable
      after deletion. A rejected operation leaves no partial state.
15. **Partial failure.** Interrupt launch, restore and snapshot creation
    after disk allocation, during writes and just before publication. Also
    test launch failure after the runtime starts. Reported failures roll back.
    After a daemon crash, each interrupted operation
    either completes fully or rolls back. Leave no partial objects, runaway
    workloads, mounts, interfaces or leases from failed attempts.
    Verify checksums of existing images, snapshots and unrelated disks.
    Restarting an existing sandbox must preserve previously synced data.
    Retry rolled-back operations with the same names and no manual cleanup.
16. **Memory pressure.** Fill guest file caches. Under host pressure,
    reclaim memory while workloads stay responsive and data survives.
    Snapshot and restore under pressure. An unresponsive VM must not
    block other guests from reclaiming or bypass critical launch admission.
    Under moderate pressure, reclaim less from a stalled guest than an
    equally sized idle one. With steady host headroom, shift target RAM
    toward the stalled guest. Ignore stale readings and enforce guest floors
    and caps. Relieve pressure and verify targets return to configured limits.

## Additional checks

- **Randomized.** Mix concurrent lifecycle and disk operations. Record the
  seed, request start and finish times, and outcomes. Check for a valid
  serial order respecting completed requests and disk ownership.
- **Benchmarks.** Report p50 and p95 for time to ready, snapshot creation
  and restore to ready by backend and mode, plus physical bytes per copy.
  Compare launch p95 at idle, during launch bursts and under import load.

## CLI example

After `pasiv login`, import Debian 13 as the public default image. The daemon
downloads the image even when the client has no registry access.

```sh
pasiv image import debian:13 --name default
```

`--image` overrides the default for one launch. Here the generated name is `oak`.

```sh
pasiv launch                  # run touch ~/hello, then exit
pasiv inspect oak             # stopped
pasiv start oak               # restart without attaching
pasiv exec oak                # run ls ~/hello to verify it survived, then exit
pasiv delete oak
pasiv start app               # Debian on gVisor, no shell
```

Exchange local OCI archives without registry access or tag resolution.

```sh
pasiv image import - --name alpine < alpine.tar
pasiv image export alpine > copy.tar
pasiv image import copy.tar --name copy
```

Choose a VM backend for a full system or a custom container command.

```sh
pasiv start job --backend firecracker --mode container --image alpine -- sleep 3600
pasiv image import system.tar --name system  # includes systemd as /sbin/init
pasiv start web --backend firecracker --mode system --image system
pasiv snapshot web live --mode memory-disk
pasiv restore live --name twin             # web keeps running
pasiv snapshot web base --mode disk
pasiv restore base --name fresh            # new boot
pasiv stop web
pasiv start helper --backend cloud-hypervisor --mode system --image system --disk web:root
pasiv exec helper                          # inspect the borrowed disk, then exit
pasiv delete helper                        # releases web's disk
pasiv start web                            # restart the existing VM
pasiv delete job app twin fresh web live base
```

Create a scope, then join and issue another key as a second user.

```sh
pasiv image default public/default
pasiv scope create team
pasiv scope key team

# On the other client
pasiv login
pasiv scope join               # enter the team key at the hidden prompt
pasiv scope key                # issue another key for the active team
pasiv start worker             # uses the inherited team default
```

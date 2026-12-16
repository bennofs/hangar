# Bounded lifecycle check

Run from the repository root with Python 3.10+ and the standard library. These checks use no broker, systemd, KVM, privileges or VM store.

```sh
python3 -B tests/lifecycle_model.py
python3 -B tests/test_lifecycle_model.py -v
```

The [model](../tests/lifecycle_model.py) checks a proposed lifecycle contract. It does not execute Rust or establish that a specific systemd version or the broker implements that contract. In particular, **cleanup assumes it can wait for already submitted jobs**, even when a unit lookup still shows nothing. A passing run depends on this ordering. When reviewing [unit release](../server/src/runtime.rs), check how an outstanding caller or request is ruled out before releasing the disk and slot. Polling an absent unit alone does not establish this property in the model.

## State and bounds

- One scope has two saved, stopped VMs (`peer` and `donor`) and room for one new VM (`new`). Both receivers can compete for the donor's disk. Each name stands for a fixed VM ID, primary disk and slot. A history bit records successful publication independently of the catalog. There is no deletion of published VMs or ID reuse.
- [Service operations](../server/src/service.rs) are serialized except for outstanding guest shutdown, guest exits and systemd work. Attach and detach are atomic catalog transactions. Both orders of competing requests are explored. A loan persists when the receiver stops and prevents the donor from starting. The live secondary disk is recorded separately from the reservation.
- Creation stages a disk, commits a pending row, configures networking, submits a start and finally publishes the running VM. Starting a saved disk leaves its row stopped until publication. Failures can interrupt startup, including after submission. A single unit represents VMM and helpers, a flag represents network resources and a dead unit still reserves its name. Each VM has space for one outstanding systemd job. Submission and completion are separate events.
- Graceful shutdown models a delivered request. Exit can race kill, adoption or broker death. Force stop submits a stop job, releases networking and commits stopped state. An unexpected guest exit can occur while the broker is down. All committed live guests are eligible for adoption. A crash before stop submission can lose an uncommitted kill.
- Broker crashes discard only the current operation and scan position. Recovery starts over, adopts surviving running VMs, cleans other runtimes, discards pending rows and collects unreferenced disks. Recovery processes VMs in a fixed order with per-VM commits, an abstraction of the broker's catalog transaction and subsequent collection. Crashes can interrupt recovery itself. The model omits permanent cleanup failures, quarantine, host reboot, storage corruption, resource exhaustion, snapshots, foreground sessions and backend-specific behavior.

Breadth-first search deduplicates full states until the queue is empty. The bounds limit resources, with no depth limit or cap on repeated crashes. Every reachable state must preserve published VM and disk identity, clear stopped VMM UIDs, respect exclusive reservations and prevent concurrent writers.

For convergence, remove new client requests and further faults from the graph. Assume the broker restarts, submitted jobs finish, requested guest shutdown succeeds and enabled work continues. The checker rejects any remaining cycle or stuck operation, so every maximal schedule must settle. At rest each running VM needs its runtime, network and UID. Other VMs must have no runtime resources, pending rows or abandoned disks. Each eligible stopped VM must complete a fresh fault-free start through the model's normal transitions with its original identity and disk.

## Diagnosing failures

A violation exits with status 1 and prints the initial state, a shortest sequence to the offending state and the changed fields after each action. A cycle includes one additional traversal. To reproduce a deliberately broken ordering, run either command below. Both should fail.

```sh
python3 -B tests/lifecycle_model.py --fault late-start
python3 -B tests/lifecycle_model.py --fault late-stop
```

With `late-start`, recovery ignores an outstanding start for an unpublished VM. It can collect the disk before systemd creates the unit. With `late-stop`, recovery adopts a VM while its stop job is outstanding and misses the subsequent unit removal. These are counterexamples to weakened model rules, not observations from a host. Use `--help` for all controls. The [tests](../tests/test_lifecycle_model.py) verify each expected failure and replay every trace against the selected transition rules.

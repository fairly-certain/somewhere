# Choosing what a branch inherits

Use a workspace copy if the test only needs files. Use `sw machine fork`
when each test needs a machine with its own writable copy of persisted
state. If the test needs a particular process to continue from memory,
stop here. The shipped fork command gives each copy a fresh start.

## Fork a stopped machine

Choose a source on a provider that supports checkpoints and forks. For
example, with a stopped source called `base` and two unused names, run

```sh
sw machine fork base --copy trial-a --copy trial-b
```

[The machine family](../../families/machines/src/fork.rs) creates a
checkpoint or reads the seal named by `--checkpoint`. It creates copies in
sequence and stages their identities. A managed guest without the required
brokered channel is refused before any copies are made. Identity setup
does not remove arbitrary credentials stored in files. Use a source
prepared for copying.

The `machine.fork.v1` result includes `fork.disk_only: true`, the source,
checkpoint, capture, copies and `kept`. Check the operation outcome and
each requested name and identity. A failed operation can leave successful
copies. Inspect the result before retrying or cleaning up. A caller-supplied
checkpoint stays with its owner. A provider may need to retain a new
checkpoint while its copies depend on it. Check `kept` before retiring it.

## Proposed contract for comparing providers

This is a way to specify a test across implementations. It adds no CLI
options or fields to the existing verb. A request names the state, locality
and every required extra volume. For example, a test of a local root disk
with no other mounts can ask for

```json
{"version": 1, "state": "disk", "locality": "local", "volumes": []}
```

| State | Inherited by each child | What to check |
| --- | --- | --- |
| `workspace` | Files in one sealed directory | A fresh process reads the fixture. A write in one directory leaves the source and sibling unchanged. |
| `disk` | A stopped root filesystem and the declared volumes | A fresh guest or container reads committed data. Check every declared mount and the new machine identities. |
| `live` (experimental) | Memory, device state and writable disks at one pause boundary | A worker retains a pending operation across restore. Releasing it in one child leaves it pending in the source and sibling. |

Match the requested state and locality exactly before allocation. A local
request must stay on the host. A cloud request needs a selected remote
instance and a cost allowance. Refuse missing coverage, unknown versions
and unsupported combinations. A warm pool with a new worker cannot satisfy
a pending operation. Copying a directory under the same account provides
no tenant isolation.

For each candidate, describe the backend, included filesystems, source
behaviour and available copy methods. Keep that plan separate from the
observed result. Record the actual method, child count, source and sibling
checks, process continuity when requested, and cleanup. Treat missing
observations as incomplete. On a lost reply, reconcile the original
operation before creating another child. Retire only resources owned by
the test, in dependency order.

A live experiment also needs a fresh control connection, a distinct
identity per child, refreshed secrets and random state, and checks for
elapsed deadlines. Keep traffic and work blocked until those checks pass.
Prove recovery after interruption and measure the complete workload,
including preparation and retirement, before considering live support.

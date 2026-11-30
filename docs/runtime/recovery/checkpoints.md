# Somewhere root disk checkpoints

The runtime source can now capture immutable ZFS snapshots of stopped root
disks. Each checkpoint retains its own ID, source definition and root identity.
Local native checks passed stopped-root capture and immutable retries after later guest writes. Native interrupted capture and restoration still need qualification.
These checkpoints contain disk data only. They do not save RAM or create a
portable backup, a reusable application base or a converted machine.

## Capture and inspect

Use an installed service advertising `root-checkpoints` and registry schema 15 or later.
Updating the CLI does not update the pinned management service.
Prepare the [owned root](../storage/disks.md) first.
Then stop its current generation through the appropriate runtime operation.

```sh
sw-machined host runtime stop "$machine_id"
sw-machined host runtime checkpoint-root "$machine_id" --request-id "$checkpoint_request_id"
sw-machined host runtime root-checkpoints --output json
```

Diagnostic canary generations use `canary-stop` instead of `stop`.
The checkpoint request ID must contain 32 lowercase hexadecimal characters.
Retain that ID while retrying the same capture.
Use a new ID for a later checkpoint of changed disk contents.
The Unix peer supplies the actor identity. The request accepts no disk path,
snapshot name, executable, geometry or alternate source definition.

Capture requires a ready root and no active boot reservation.
A preparing, planned, running, stopping or uncertain generation blocks capture.
An unreachable guest does not satisfy the stopped condition.
The lifecycle owner must positively reconcile its writer reservation first.
A checkpoint can also capture a prepared root that never booted.

Stopping alone does not certify application consistency.
A forced stop or unexpected exit can leave crash recovery work inside ext4 or
PostgreSQL. Check application shutdown and database state before publishing a
future reusable base or recovery backup. This command does not perform those checks.

## Intent and recovery

The registry records `planned` intent before native snapshot effects.
That record binds the source machine, root ID, root GUID, capacity and artifact
pins. It prevents another capture request or a new boot from changing the source
while the operation remains incomplete. Both normal and canary starts honour it.

Physical work uses the existing storage owner. It holds no global lifecycle
lock while waiting for ZFS, so another machine can stop independently.
The shared lineage owner checks the retained image artifact, template binding,
physical sealed template and root before pending capture reaches the driver.
It repeats those checks when retrying a lost capture acknowledgement.
Source failure retains the pending intent and its writer exclusion.
The driver also checks the root and owned pool before creating a snapshot.
Snapshot paths derive only from retained resource IDs.
Local snapshot properties bind the pool, checkpoint, machine, source root GUID
and image digest. Readback checks those properties, snapshot type and capacity.
Pool synchronisation precedes publication of `ready` and the snapshot GUID.

A lost native reply or failed publication retains `planned` intent.
Service restart marks that operation interrupted without creating a snapshot.
Retry the original request after fixing the reported prerequisite.
The driver can recover an existing snapshot only when its complete identity
matches. It never overwrites an existing snapshot.

A ready retry only inspects that immutable checkpoint.
It can return the original checkpoint after the source machine starts again.
It does not capture the newer disk contents.
A missing or changed published snapshot fails inspection and is never recreated.
Foreign keys retain the source root and machine records.
Checkpoint retirement, base cloning, portable export and paired RAM state remain
separate work.

Passive machine observations include a `root_checkpoint` summary while capture
is pending. The machine can remain `stopped` while that disk operation blocks
start. The summary reports its ID, stage, timestamps and last error.
Inventory reads neither probe a stopped guest nor advance capture.

## Compatibility and evidence

Protocol 1 adds typed checkpoint capture and inventory endpoints.
Older services return a capability error before the CLI sends a capture.
Schema 15 adds checkpoint records without rewriting schema 14 boot records.
Upgrade creates a standalone private backup first.
Older runtimes refuse schema 15. Preserve the complete current state before
following [registry rollback](../artifacts.md#registry-upgrade-and-rollback).

Owner tests exercise real SQLite and the protected Unix API.
They cover intent failure, lost effects, failed publication, registry reopen,
retained writer exclusion, immutable retries and independent force-stop progress.
Native boundary tests check snapshot identity and read-only inspection through
recorded ZFS replies. CLI checks cover the typed local requests without provider
configuration. Negative controls remove the writer fence or retain the global
lock and fail at the intended assertions.

Those source tests do not establish native behaviour. The local disposable checks
now cover snapshot creation and guest write isolation. Application consistency,
portable restoration and suspension recovery remain unqualified.
Complete those checks on disposable guests before admitting real development
data under the replacement plan.

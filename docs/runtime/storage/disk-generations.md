# Complete stopped disk generations

The source `complete-disk-generations` capability checkpoints every member of a
[published storage layout](storage-layouts.md). It requires schema 46.
This is a disk-only operation. It does not capture RAM, boot additional disks or provide a portable backup.
The installed reboot experiment remains on its pinned schema-43 build.

## Commands

```sh
sw-machined host runtime checkpoint-storage MACHINE_ID --layout LAYOUT_ID --request-id REQUEST_ID
sw-machined host runtime disk-generations --output json
```

All IDs are the runtime's 32-character hexadecimal identities. Keep the request ID across retries.
The selected layout must contain the ready root and every staged data volume in explicit attachment order.
The request must name the current selected layout; it cannot supply paths, snapshot names or native arguments.
Only ordinary machines with positively inactive prior processes are admitted.
Open guest streams, pending preparation, saved-state ownership and other storage operations exclude capture.

The operation captures stopped disk contents. Application consistency depends on the source's shutdown.
It does not prepare filesystems, mount guest volumes or certify an application backup.

## Intent, progress and publication

One transaction records the generation and every snapshot identity before native effects.
Relational member references bind each position to the same machine and immutable layout.
Only one pending generation can own a machine.
That exclusion survives manager death and failed acknowledgement.

The storage owner holds layout exclusion throughout capture. It releases launch admission after reserving intent,
so unrelated stop requests remain available during native work.
Every retry rechecks source inactivity, root lineage and the complete current allocation set.
Native creation checks each source volume's ownership, GUID, capacity and writable state.
It creates one explicitly named snapshot with local source, layout, generation and member markers.
It neither changes the volume's read-only property nor uses recursive or forced snapshot operations.

Each snapshot acknowledgement commits independently, preserving the original member identity.
A lost native reply can leave a snapshot present without a recorded GUID.
Retry adopts only that intent's exact markers, then records its inspected GUID.
An acknowledged member is inspected rather than recreated.

After every member is checked, the owner rechecks all source identities and the complete native footprint.
It publishes `ready` only after that check and a final database acknowledgement.
An incomplete set remains `planned`, even when all native snapshots are present.
A changed disk or missing snapshot retains the set and execution exclusion for inspection or destruction.
There is no cold-boot fallback or implicit replacement of a missing ready snapshot.

A completed request keeps its original layout even after another layout becomes selected.
Replay inspects the retained snapshot set without creating snapshots or rewriting its receipt.
The history read is observational and does not inspect native storage.

## Liveness

```sh
sw-machined host runtime generation-liveness --output json
```

The `disk-generation-liveness` capability reads, for every generation, its stage, any retirement,
whether it is the published application base's source, and each recorded volume and snapshot GUID
that the owned pool no longer contains. One `zfs list` of the pool supplies the evidence. The read
takes no lock and changes nothing. `sw --backend firecracker doctor` and `sw machine base status`
report the published source and the configured imported generations from it.

## Checked destruction

Reserving destruction refuses, with code `machine-backs-generation`, while the machine holds a ready
generation that can still be cloned: an ordinary generation that has not been retired, or the
published base's source. Retire the generation first. Planned and suspension-owned generations
are not protected this way.

Destruction freezes complete and partial generations together with the machine's allocations.
Later retirement checks those records against the registry before removing resources.
The native inventory includes every declared snapshot and rejects unaccounted related objects.
An unacknowledged snapshot must pass exact ownership checks before its observed GUID enters the removal journal.

Each snapshot must have no dependent clones, holds or deferred destruction.
Cleanup removes checked snapshots before their parent data and root volumes.
It rechecks the remaining graph before every effect and confirms final absence.
Lost deletion replies recover through positive absence; no recursive or forced deletion is introduced.
Historical generation and layout records remain readable after physical removal.
Generation release can follow machine destruction. Source schema 69 also supports
[standalone retirement](../recovery/generation-retirement.md) of unused disk-only
generations. It keeps capture history and fences new consumers before exact
snapshot deletion. Base and suspension owners retain their separate protection.
Actual native retirement and broader owner-specific retention remain unqualified.
Older root-only receipts omit the new generation fields and keep their original representation.

## Evidence and remaining work

Source tests use the real Unix API and SQLite with doubled physical effects.
They exercise intent refusal, native reply loss, member acknowledgement failure, manager restart,
final publication failure, lost HTTP replies, changed source identities and checked destruction of partial sets.
They also check retained layout ordering, relational identity bindings, strict decoding and schema-45 backups.
A paused native double proves that another machine can stop during capture.

Native command-contract tests use a fake runner. They cover source GUIDs, generation and layout markers,
adoption without recreation, snapshot consumers and deletion of snapshots before their parent volumes.
These tests do not qualify actual host ZFS snapshot creation or guest data recovery.

On 30 October 2026, a private copy of the installed registry upgraded from schema 43 to 46.
All 54 earlier tables retained their rows and bytes, and the standalone schema-43 backup passed integrity checks.
The new readers accepted 42 machines, 192 launches, 15 destruction reservations and 13 storage cleanups.
A separately built schema-45 writer refused private schema-46 state without changing database bytes or opening a socket.
These checks updated no service and requested no native VM or snapshot operation.

Schema 47 consumes this owner for [complete disk/RAM pairing and resume](multi-disk-lifecycle.md),
with immutable suspension ownership, durable launch references and additional-device mapping.
Actual native qualification, complete cloning and portable recovery remain required.
The complete storage design retains those acceptance gates.

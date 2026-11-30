# Owned data-volume staging

Schema 44 adds `data-volume-staging` to the Linux host runtime.
It records and prepares independent, unformatted data volumes for stopped runtime machines.
This is the allocation prerequisite for complete storage. Native additional-volume qualification remains unfinished.
The installed host reboot experiment remains on its recorded schema-43 build.

Schema 45 adds [immutable layout publication](storage-layouts.md)
over these allocations. Schema 47 connects selected layouts to the
[complete disk/RAM lifecycle](multi-disk-lifecycle.md) in source.

## Administration commands

Use a disposable machine with a prepared root and no active boot.
Keep the same request ID when retrying an interrupted operation.

```sh
sw-machined host runtime prepare-data-volume "$machine_id" \
  --request-id "$volume_request_id" \
  --key database --bytes 33554432
sw-machined host runtime data-volumes --output json
```

The preparation command allocates storage. The list command reads retained records only.
Keys are unique within a machine and cannot be `root`.
Capacities must be positive multiples of 16 KiB, matching the allocator's block size.
The staging limit is fifteen data volumes per machine.
The command accepts no host path or native configuration.

`ready` records a checked allocation, without a filesystem or guest mount.
It does not prove current availability or application recovery.
Unselected or incomplete staged volumes prevent guest boot.
Schema 47 requires a published complete layout before attaching them.
The runtime also refuses root-only portable accounting for these machines.
Use explicit machine destruction to retire a disposable staging experiment.

## Ownership and recovery

The operation binds the machine, volume key, pool, capacity and administration peer.
It commits a resource ID before requesting native creation.
The native owner checks exact local ownership tags and the volume's properties.
It rejects read-only volumes, foreign machine identities and cloned origins.
Creation inherits the checked writable parent and omits the known unsafe read-only setter.

A lost native reply leaves a planned allocation without an invented GUID.
Retry checks the same registered resource before acknowledging its observed identity.
A lost publication reply also retains the original resource and request.
A changed request cannot resize that allocation or take an existing key.
Completed replay checks the native identity without repeating creation.
Failed inspection preserves the completed receipt and returns an error.

Preparation refuses active writers and held lifecycle exclusions.
The shared admission lock protects the committed intent, then releases before native allocation.
An unrelated guest can stop while native allocation waits.
Cold admission checks staged storage under the same lock before reserving a writer.
Passive reads neither create volumes nor repair failed preparation.

Creation checks physical pool space and host headroom before native effects.
The current reserve is 1 GiB in the pool and 64 GiB on the host.
Sparse allocation does not guarantee that every future guest write will fit.
Complete conversion still needs its aggregate peak-space calculation.

## Destruction and compatibility

Destruction freezes every data-volume record alongside the root and earlier boot identities.
That includes an allocation whose creation or publication reply was lost.
Later retirement checks compare the frozen set with the current SQL-owned records.
A changed set blocks cleanup.

Native review enumerates the whole owned storage graph before removal.
It refuses unknown snapshots, bookmarks, renamed resources and foreign objects.
An unpublished volume needs an exact observed GUID before removal can proceed.
Each removal names one checked object without recursive or forced deletion.
Replays accept positive absence and refuse replacement identities.
Historical allocation receipts survive destruction and cannot recreate retired storage.

Upgrade creates a standalone schema-43 backup before adding the new allocation table.
Earlier receipts retain their original bytes and omit the optional data-volume field.
Older writers must refuse schema 44.
Clients require the staging capability before sending preparation requests.

## Verification scope

Source tests exercise the real Unix API and SQLite owner with doubled native effects.
They cover committed intent, native reply loss, publication failure and manager restart.
They also check unpublished allocation cleanup, changed intent, foreign records and replacement volumes.
Concurrent checks cover an excluded local boot and an unrelated forced stop.
The populated upgrade test retains earlier destruction receipts and its original backup schema.

On 30 October 2026, a separate copied-registry check upgraded all 42 machine definitions and 192 earlier boot records.
All 54 earlier tables retained their rows, and the standalone backup retained schema 43.
The pinned schema-43 binary refused an empty schema-44 registry in a separate private directory.
That refusal preserved the database bytes and created no socket.
Neither check started another management service or updated the installed runtime.

Native command-contract tests use a fake command runner.
They check exact creation arguments, ownership properties and checked deletion of unacknowledged allocations.
They do not qualify actual ZFS allocation or additional disks inside a guest.
Those native checks, attachment publication and complete recovery remain required by the
storage layout design.

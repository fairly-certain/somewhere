# Complete storage layout publication

Schema 45 adds `storage-layout-publication` to the Linux host runtime.
It publishes an immutable, ordered selection of the root and every staged data volume.
The selected head changes in the same transaction as the layout and its member records.
Schema 46 adds complete stopped snapshots; schema 47 adds the
[complete disk/RAM lifecycle](multi-disk-lifecycle.md) in source.
See [generation cloning](../recovery/generation-clones.md) and [complete portable restoration](../recovery/complete-restores.md) for the later workflows and their native qualification limits.

## Administration commands

Prepare data volumes through [owned staging](data-volumes.md) first.
Use a disposable stopped machine while native additional-volume qualification remains unfinished.
List every owned data-volume ID once, in the intended attachment order.
The runtime places the existing root first.

```sh
sw-machined host runtime publish-storage-layout "$machine_id" \
  --request-id "$layout_request_id" \
  --data-volume "$database_volume_id,$containers_volume_id"
sw-machined host runtime storage-head "$machine_id" --output json
sw-machined host runtime storage-layouts --output json
```

An empty expected head requires that no layout is currently selected.
For a new selection, provide the recorded predecessor explicitly:

```sh
sw-machined host runtime publish-storage-layout "$machine_id" \
  --request-id "$next_layout_request_id" \
  --expected-layout "$previous_layout_id" \
  --data-volume "$database_volume_id,$containers_volume_id"
```

Retry the complete original request unchanged after a lost reply.
Changing its expected head or device order fails.
A historical retry returns its original layout without resetting a newer selection.
The head command reads the selected record, which can outlive physical resource retirement.
It does not claim that those devices remain available.

Publication inspects existing allocations and writes metadata.
It creates no volume, filesystem, jail, VM unit or guest mount.
Unselected or incomplete volumes exclude boot. Schema 47 can execute a complete selected layout.
Root-only portable accounting remains excluded for machines with data allocations.

## Ownership and transaction rules

The publisher requires positive inactivity and rejects opening guest streams.
Held lifecycle work and unfinished root-only exports also exclude storage changes.
The complete selection must contain every owned allocation in ready state.
Subsets, duplicates and foreign volume IDs fail before publication.
The caller supplies no host path or native device configuration.

Each layout records the root first, then the requested data order.
Members bind resource IDs, machine ownership, native GUIDs, pool identity and capacities.
Logical data keys remain distinct from native enumeration order.
Relational member records preserve the same order as the retained payload.
Readers refuse inconsistent payloads instead of dropping a device.

One SQLite transaction inserts the layout and every member before changing its head.
The final update compares the expected predecessor inside that transaction.
A failed comparison or acknowledgement rolls back the complete selection.
Request identity lets the original caller recover a committed result after losing its HTTP reply.
Later publication and destruction preserve earlier layout bytes.

Composite foreign keys bind roots, data volumes and selected heads to the same machine.
Upgrade retains a standalone earlier-schema backup before creating these references.
It creates no synthetic layout for an older machine.
Earlier root-only receipts keep their original representation.
Older writers must refuse schema 45.

## Complete native inspection

The native owner searches the whole pool for related block devices.
It requires the exact persistent set, including expected GUIDs and capacities.
Missing, duplicate, moved or foreign devices refuse the inspection.
A resource cannot disappear from accounting merely by losing its machine tag.
Unrelated machines retain their separate storage.

Portable export and root restoration use temporary checkpoint-reader volumes.
The registry supplies those reader identities from their retained operation journals.
When present, each reader needs its own exact ownership, origin and checkpoint checks.
The native owner does not classify it as a guest attachment.
An unregistered volume cannot gain that exception from a scratch-looking name or role.
Inspection never creates or repairs a reader.

## Read-only launch review

The `storage-layout-review` capability extends the existing launch-review command.
A machine with a published layout returns that immutable selection in `storage_layout`.
The review rechecks the complete current allocation set, root lineage and native device identities.
A later unpublished allocation, replaced device or incomplete native inventory refuses review.
The request writes no reservation, jail, device node or unit and never repairs a missing resource.

One renderer derives the ordered Firecracker drives and unit device permissions.
The root retains drive ID `root` and jailed path `/root.disk`.
Each data volume uses `data-<volume-id>` and `/data-<volume-id>.disk`.
These names derive from the immutable resource identity, rather than the volume key or position.
The published order determines guest drive order; republishing does not mutate an earlier review.
Every drive uses exclusive machine ownership, writable access and the existing Writeback cache policy.
The selected root must match the review's root allocation exactly.

Schema 47 consumes these mappings through durable launch references, native jail nodes and
complete disk/RAM recovery. Its source verification is described in the
[multi-disk lifecycle runbook](multi-disk-lifecycle.md).
Existing single-root plans omit the new field and retain their original drive and unit representation.
The client rejects a selected layout when its root or drive mapping differs, or its capability is absent.

## Verification and remaining work

Source tests use the real Unix API and SQLite with doubled physical effects.
They deliberately lose a successful HTTP reply before the client consumes its receipt.
Restart and replay recover that selection without inspecting devices again.
Tests also cover stale heads, a head change inside the transaction and retained history after destruction.
The schema-upgrade case preserves allocated volumes and rejects cross-machine member references.

Native command-contract tests check the complete pool search with a fake runner.
They cover moved resources, missing devices, unrelated machines and registered checkpoint readers.
These tests do not qualify actual ZFS inspection or guest use of additional disks.

On 30 October 2026, an offline copy of the live schema-43 registry upgraded to schema 45.
All 54 earlier tables retained their rows, including 42 machines and 192 boot records.
The standalone backup retained schema 43 and passed integrity and reference checks.
A separately built schema-44 writer refused an empty schema-45 database without changing its bytes or creating a socket.
Neither check updated the installed service or requested native VM work.

Source tests also exercise complete launch review through the Unix API. They check independent
expected drive mappings and device permissions, unchanged registry state, and refusal of changed
physical devices or responses. These remain source checks with doubled native effects.
An offline retained copy accepted all 42 machines and 192 launches with the new reader.
Every earlier launch kept its root, boot configuration and unit contents; all 58 tables stayed unchanged.

Schema 47 creates and verifies every jailed device from that mapping in source.
It freezes the selected identity and digest in a durable launch reference before execution.
The [stopped disk-generation owner](disk-generations.md) now journals and checkpoints that complete set in source.
RAM pairing and resume now preserve that same attachment set in source.
Complete cloning, portable restoration and actual guest qualification remain required.
The storage design retains those acceptance gates.

Schema 52 adds `complete-single-root-layouts`. A complete selection can contain only its root disk.
Omit `--data-volume` only when the machine has no registered data volumes.
The client checks this capability before requesting a single-root publication.
Earlier implicit root-only receipts retain their original layout-1 encoding.
Complete generation capture, cloning and portable recovery retain an explicit single-root selection.

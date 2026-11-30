# Complete portable restoration

Registry schema 50 extends the existing [portable restore owner](portable-restores.md)
to archive schema 2. It requires `portable-complete-restores`. Use the existing commands:

```sh
sw-machined host runtime review-portable-restore "$import_id" --output json
sw-machined host runtime restore-portable-backup "$import_id" \
  --name "$new_name" --request-id "$request_id" --output json
sw-machined host runtime portable-restores --output json
sw-machined host runtime stop-portable-restore "$restore_id" --output json
```

The CLI checks the capability and selects the source archive's layout explicitly.
Older requests omit that selection and cannot reserve a complete destination implicitly.
The service accepts no destination path, dataset, caller-selected volume ID or guest command.
Legacy schema-1 receipts, recipes and commands keep their original contract and encoded fields.
Schema-1 archives with additional volumes remain refused rather than restored incompletely.

## Destination ownership

One transaction defines the machine and records every new destination identity, source member,
logical key and guest attachment position. It also reserves the new layout identity.
Failure to retain any member rolls back the machine definition and its map.
The machine keeps the source CPU and RAM limits, with independent runtime and guest identities.
Source IDs and archive member sorting cannot substitute for the captured guest order.

The existing root and data allocation owners create the actual destinations.
Each allocation keeps its normal before-effect journal and ownership checks.
The restore owner acknowledges its GUID before advancing to later preparation.
Public root preparation cannot allocate a different root until restoration completes.
Public start, storage changes, commands, credentials and checkpoints remain fenced.

The disk owner copies and reads back every logical raw byte before its member acknowledgement commits.
An interrupted copy retries that member. A lost acknowledgement cannot advance to a later copy.
The restore owner retains acknowledged complete members across manager restart.
The original archive and extracted source bytes remain available for recovery.
The host neither mounts nor repairs a copied guest filesystem.

Only the fully copied set can publish the reserved storage layout.
Publication inspects the exact root and data allocations and the complete native storage graph.
A lost publication acknowledgement reuses that exact layout and cannot reset a different head.
Relational rows bind source members, destination IDs, allocation GUIDs and copy hashes.
Unknown retained fields, missing bindings and changed mappings refuse progress.

Host admission includes every extracted disk, destination allocation, artifact copy and reserve.
Pool review includes every destination disk and image-template headroom.
Space accounting credits checked physical file allocation and inspected owned destination allocation.
Sparse logical length cannot reduce reservations. Unknown files remain retained and refuse accounting.
The root must align to whole GiB. Data allocations must align to 16 KiB.
Schema 52 accepts one to sixteen devices, including the root.
A single-root schema-2 archive retains its explicit layout and snapshot mapping.
These limits do not certify native capacity or performance at the maximum configuration.

## Isolated boots and mounts

Both identity boots attach the complete selected layout with the normal drive mapper and device permissions.
Neither boot receives a NIC. The existing identity owner preserves its separate preparation and activation gates.
Filesystem identifiers and source mount declarations remain in the copied disks.

The second boot runs the embedded read-only storage recipe, bound to that boot and layout digest.
It checks the complete virtio disk set, attachment positions and capacities.
It checks the root mount and declared local block mounts, including declarations with `nofail`.
Partition and device-mapper ancestry must lead to the restored disk set.
Unresolved local UUID declarations, wrong mount sources and missing required mounts refuse readiness.
Declarations with `noauto` do not require an active mount. Swap activation and remote mounts have separate acceptance checks.
Unformatted disks without mount declarations retain their raw bytes and still require the expected device capacity.

The host retains the checked device/mount receipt against the actual second identity boot.
A positive graceful stop must follow before `ready` releases ordinary operations.
Ready replay repeats neither disk copying nor identity boots.
Subsequent operations check the retained ready owner and its relational receipts before admitting storage changes.
A ready restored destination can use normal complete storage operations and capture a fresh complete generation.
Application consistency and service recovery remain separate acceptance requirements.

## Evidence and remaining gates

Source tests use real Unix requests, SQLite, archive import/extraction and private source/destination files.
The complete flow starts after boot artifact catalog admission with synthetic artifact metadata.
It supplies no destination copy or identity receipts directly to the registry.
Test helpers simulate native allocations, VM execution and guest protocol responses.
Real boot-artifact admission retains its existing tests and trust rules.

The flow exercises lost allocation acknowledgements, manager restart and partial data copying.
It also checks lost copy acknowledgements, failed guest storage checks, final acknowledgement loss and a lost HTTP reply.
It compares every destination against independent source hashes and captures a new complete generation.
Separate checks cover atomic mapping, old requests, immutable destination IDs, strict retained reads and physical space credit.
Upgrade checks preserve legacy receipt bytes and retain a standalone backup.
The shipped Python recipe runs against eleven independent private filesystem and mount fixtures.
Native command-contract tests inspect data ownership before granting space credit.

Actual multi-disk ZFS/KVM export, both isolated boots, filesystem mounts, application recovery,
space pressure and coordinated reboot still require native qualification.
Failed restores retain their archive and protected destination for retry.
Schema 51 adds [explicit cancellation and cleanup](restore-cancellation.md) for unfinished restores.
It preserves the imported backup and original restore history. Native cancellation remains unqualified.
No source test authorises source retirement or fleet conversion.
The installed schema-43 service and its reboot fixtures remain pinned.

# Portable attachment layouts

Registry schema 48 adds `portable-storage-layouts`. Archive manifest schema 2 records a complete
ordered source attachment set separately from the archive's deterministic file order.
Packing, checking, extraction and retained import support this contract in source.
The installed service remains pinned to schema 43 for the pending reboot experiment.
Schema 49 adds [runtime complete-generation export](generation-exports.md) in source.
Actual native export qualification and restoration of every destination disk remain unfinished.

## Source identities and order

The manifest retains the original machine, resource limits, artifacts and raw-volume declarations.
Its `storage` object adds the immutable source layout and disk-generation IDs.
Each attachment names a declared volume, its logical data key, checkpoint ID and snapshot GUID.
The root has no data key and stays first. Every declared data volume appears exactly once.
An attachment accepts no arbitrary host path, native dataset name or independently supplied device config.

For example, the archive can store raw volumes in ID order while restoring containers before the database:

```json
{
  "layout_id": "66666666666666666666666666666666",
  "generation_id": "77777777777777777777777777777777",
  "attachments": [
    {
      "volume_id": "33333333333333333333333333333333",
      "checkpoint_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "snapshot_guid": "1001"
    },
    {
      "volume_id": "55555555555555555555555555555555",
      "key": "containers",
      "checkpoint_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "snapshot_guid": "1002"
    },
    {
      "volume_id": "44444444444444444444444444444444",
      "key": "database",
      "checkpoint_id": "cccccccccccccccccccccccccccccccc",
      "snapshot_guid": "1003"
    }
  ]
}
```

This is the `storage` value inside a complete manifest, rather than a standalone input file.
Missing or foreign members, duplicate keys and identities, misplaced roots and unknown fields refuse packing.
Snapshot IDs and GUIDs must be distinct from volume identities and from each other.
A schema-1 manifest cannot claim this newer layout evidence.
The archive checksum and receipt bind the complete ordered mapping, as well as every raw byte.
A valid mapping alone certifies neither source discovery nor usable guest mounts.

## Compatibility and import

The existing pack, verify and unpack commands consume schema 2 through the
[portable archive contract](../../../runtime/internal/runtimebackup/README.md).
The archive framing remains version 1. Older readers refuse the newer manifest before output publication.
Schema-1 archive fields, limits and encoded bytes remain unchanged, without inferred attachments.

Schema 2 accepts at most sixteen devices, including the root, with at most 64 TiB per device.
Its maximum aggregate raw size is therefore 1 PiB. Artifact bundles retain their 16 GiB limit.
These format limits do not prove host capacity or native VMM support for the maximum configuration.
Space admission must also account for raw staging, final archive bytes, readers and host reserves.

[Retained import](portable-imports.md) checks the archive locally, then requires the
new service capability before reserving a schema-2 transfer. The runtime retains the complete receipt
before file effects. Partial uploads, lost acknowledgements, restart and replay preserve that receipt.
Retained readers reject unknown attachment fields rather than silently discarding them.
The schema-48 upgrade retains a standalone earlier backup and fences older management writers.
Schema 50 extends the existing [restore owner](complete-restores.md) to schema 2.
An explicit source-layout selection and its new capability fence older requests before destination work.

## Verification and remaining integration

Filesystem tests cover both manifest versions through packing, verification, extraction and interrupted
receipt-bound transfer. They check different archive and guest orders, changed metadata, malformed layouts,
and preservation after refusal. Budget checks exercise all sixteen device capacities without allocating them.
Real Unix requests and SQLite cover schema-2 import, restart, lost acknowledgements, mixed-version refusal
before reservation and strict retained reads. Schema-47 import receipts remain unchanged after upgrade.

A private copy of the live schema-43 registry upgraded to schema 48 without changing any rows or
stored bytes in its 54 earlier tables. The readers accepted all 42 machines, 192 launches,
11 suspensions, 15 destruction reservations and 13 storage cleanups. Its standalone schema-43 backup
passed integrity and reference checks. A schema-47 service refused empty private schema-48 state
without changing database bytes or opening a socket. Neither check updated the installed service.
Eleven disabled production guards failed their intended assertions in separate Go overlays.

A separately built schema-47 CLI produced byte-identical schema-1 archives and receipts to the new CLI.
It refused schema 2 before creating output. These checks create no VM or native storage allocation.

The schema-49 export owner derives this manifest from a checked complete disk generation.
It journals and copies every snapshot through owned readers, preserves per-member progress and budgets
all staging bytes in source. Schema 50 independently journals and copies every destination, publishes
its complete layout and checks devices and declared local mounts in an isolated boot. Source tests use
doubled native effects and guest responses. Actual multi-disk export/restore, independent cloning,
application recovery, conversion and native additional-volume qualification retain the
complete storage design gates.

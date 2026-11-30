# Checked immutable builder capture

Capture preserves a prepared builder's stopped root as one immutable checkpoint.
It checks the original boot's exit receipt and ext4 shutdown metadata first.
It does not certify application contents or publish an application-base head.

Install a CLI and service advertising `builder-seal-capture`.
The service uses registry schema 20. Its upgrade retains existing receipt bytes
and writes a standalone backup before adding the capture journal.

```sh
sw-machined host runtime prepare-builder-seal "$reservation_id" --output json
sw-machined host runtime stop "$builder_id" --output json
sw-machined host runtime capture-builder-seal "$reservation_id" --output json
sw-machined host runtime builder-captures --output json
sw-machined host runtime root-checkpoints --output json
```

The builder must already have a held reservation and matching guest preparation.
Capture accepts only that reservation ID. Callers cannot choose a device,
filesystem, snapshot, repair command or claimed clean result.

## Checked shutdown boundary

The manager checks the retained definition, root, physical lineage and original
boot binding. The attempt must be terminal and non-forced. Native observation
must positively establish inactivity. The retained exit receipt must match that
attempt, host boot and invocation, with `success`, `exited` and status `0`.
Missing evidence and failed observations cause refusal.

An abrupt guest reset can produce exit zero with an unclean filesystem.
Capture therefore opens the checked whole-volume device exclusively for reading.
It checks capacity and device identity, then rechecks physical lineage.
The inspection reads the 1024-byte primary ext4 superblock at offset 1024.
It performs no mount, journal replay, repair, chmod or volume property change.

The parser requires a supported ext4 feature set and internal journal.
It checks clean state, absence of journal recovery and orphan indicators,
zero recorded filesystem errors, CRC32C metadata checksum and complete geometry.
The filesystem must cover the declared root capacity. The receipt retains its
UUID, capacity, block size and superblock digest.
The [kernel format documentation](https://docs.kernel.org/filesystems/ext4/super.html)
defines these fields. This bounded check is not a complete filesystem scan.

## Intent, publication and retry

Capture journals its intent and a planned root checkpoint in one transaction.
Only then does the native storage owner snapshot the root.
After checked snapshot acknowledgement, one transaction publishes both records.
Failed publication cannot expose a ready checkpoint with a pending capture.

A committed capture intent permanently fences the builder, including after a
lost native reply or management restart. Both boot paths and guest commands
remain excluded. Abandonment cannot release this fence. Retry the same capture
to finish it. Generic checkpoint commands cannot advance its pending checkpoint.
Refusal before committed capture intent leaves the existing abandonment rules.

Pending retry rechecks the original stopped source and identical shutdown
metadata. It inspects the same owned snapshot after an uncertain result.
Published retry only checks the retained immutable checkpoint. It never
recaptures the root or recreates a missing published snapshot.
Foreign keys retain preparation, reservation, root, boot and checkpoint sources.

## Native qualification

The installed `d726169` service passed native checks on the disposable builder.
Forced stop caused refusal before capture intent. A prepared guest reset then
exited zero while ext4 still needed recovery. Capture refused that root too.

A later boot retained the synthetic PostgreSQL row. Guest preparation and normal
shutdown then passed the production read-only filesystem check.
A deliberately failed publication left both journals pending. The owned snapshot
already existed. Retry after management restart retained its exact GUID and
published both records. Ready receipt replay stayed identical.
Both boot paths and abandonment remained excluded after capture.

All four disposable guests ended stopped, with zero memory reservations.
The captured builder retains its permanent sealing reservation. The Incus
configuration and lifecycle projection matched baseline. The pool reported `ONLINE`.
See the native record
for schema backup evidence, failure cases and remaining application checks.

## Remaining base requirements

Current machine definitions declare a single persistent root. Capture covers
that volume. Future extra-volume support must extend this boundary before
publication can certify a complete generation.

Controlled application preparation, immutable generation metadata, independent
verification clones and atomic base-head publication remain required.
Check populated databases and container storage through real workloads.
Neither an ordinary checkpoint nor this capture alone proves those requirements.
The base design retains
the remaining gates.

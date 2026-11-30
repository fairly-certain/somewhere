# Complete disk-generation exports

Schema 49 adds `portable-disk-generation-exports` to the Linux host runtime.
It extends the existing portable export owner to copy every disk of a complete stopped generation.
Source tests use real Unix requests, SQLite, private files and archive operations with doubled native effects.
Actual ZFS reader creation, native full-disk export, restored guests and application recovery remain unqualified.
The installed reboot experiment stays pinned to its recorded schema-43 service.

## Review and export

Stop the disposable source cleanly and capture a [complete disk generation](../storage/disk-generations.md).
Select that generation explicitly. The operation exports its captured disks, resource limits and artifact pins.
It does not include later writes or replace source snapshot history.

```sh
sw-machined host runtime review-storage-export "$disk_generation_id" --output json
sw-machined host runtime export-storage "$disk_generation_id"   --request-id "$export_request_id" --output json
sw-machined host runtime portable-exports --output json
sw-machined host runtime download-portable-export "$export_id"   "$private_directory/machine.sw" --output json
```

Use the same lowercase hexadecimal request ID when retrying an interrupted export.
The Unix peer supplies the actor. A changed source or source class cannot reuse that actor/request pair.
The client requires the new runtime capability before requesting the operation.
The service accepts no host path, native dataset, reader ID, manifest or per-volume command from the caller.
Read-only review checks every snapshot and current allocation without creating a reader or export intent.
Its budget includes every raw volume, the complete archive, artifact staging and required headroom.

The [legacy root-checkpoint API](portable-exports.md) keeps its existing commands and schema-1 receipts.
Complete export references a disk generation directly. It creates no synthetic root checkpoints or extra snapshots.

## Cold consistency

A suspension-owned generation remains paired with RAM. Its disk snapshots cannot be exported through this
cold disk-only operation. Pausing and syncing snapshot files does not prove that dirty guest pages reached disks.
Keep the paired generation intact. An explicit resume, clean stop and new standalone generation can supply
a later cold source. This exporter does not resume a machine automatically or discard its RAM.

The root reader must pass the existing clean ext4 shutdown-metadata check before copying begins.
That check certifies neither a full filesystem scan nor application consistency. An unclean root retains
its reader intent, observed GUID and source snapshots for inspection. It does not acquire invented clean proof.
Data volumes remain opaque raw block contents. The exporter does not mount, repair or format them, and does
not apply a root-only filesystem label to their contents. Filesystem and application recovery need separate checks.

## One durable owner

Root and complete-generation exports share staging, artifact copying, space admission, archive publication,
download and cleanup. A complete intent records its original generation, ordered layout and every reader ID
in one transaction before effects. Relational member rows bind each position to its original source snapshot.
The retained reader verifies source, member identities, GUIDs, copy hashes and cleanup progress before acting.
Unknown payload fields and conflicting relational state refuse progress.

Each reader uses a separate writable clone of its immutable source snapshot and a checked read-only descriptor.
The native adapter derives the exact snapshot from that member. It checks pool, machine, source and clone GUIDs,
capacity, origin and ownership tags. It retains the existing safe ZFS property ordering and never sets the
known unsafe combined read-only/volume-mode properties. Registered readers are accounted for separately from
guest attachments during whole-pool inspection, including creations whose replies were lost.

The controller acknowledges each reader before advancing to later preparation. It acknowledges each complete
raw copy before copying the next member. Retries verify acknowledged files and recover partial copies.
Every copied member must match the final archive receipt. A final full-source inspection precedes packaging.
[Archive schema 2](portable-layouts.md) preserves captured attachment order, logical keys and
snapshot identities separately from deterministic archive member sorting.

Space accounting includes all declared files. It credits only checked physical allocation in the owned stage.
Sparse logical length cannot reduce reservations. Unknown files and aliases refuse accounting without deletion.
The operation holds the storage owner while copying, without holding launch admission across the byte copy.
Source destruction remains excluded while an export is incomplete; recovery data and partial readers stay retained.
Cancellation or individual export-retention operations remain separate unfinished work.

## Publication and cleanup

The complete checked archive is retained before reader cleanup. Each complete-generation reader removal is
acknowledged separately. A lost removal reply retries absence checks and never recreates that reader.
Cleanup removes only declared checked source copies; it retains unknown objects for inspection.
The final ready acknowledgement requires every complete-generation member to be copied and cleaned.
Once all reader removals are acknowledged, retry can finish file cleanup and ready publication
without probing the source pool, including after a failed final acknowledgement.

Ready replay and download verify the independent archive without probing source disks or original artifact files.
A retained archive can also be downloaded during native cleanup. Preserve its journal and keep its full SHA-256
independently. Raw disks can contain private configuration and credentials. Existing private-directory and
file-ownership rules still apply.

## Verification and remaining work

The source Unix/filesystem scenario exercises intent refusal, lost native reader replies, failed reader
acknowledgement, manager restart, partial data copying, per-member copy publication, a changed source after
copying, failed final publication and a lost HTTP reply. It downloads and extracts the complete archive,
compares every member against independent source hashes and proves ready replay while the source is unavailable.
The fixture deliberately gives guest attachments a different order from archived data members.

Separate tests cover dirty roots, suspension-owned disks, missing snapshots, capacity refusal, unknown request
fields, mixed versions, immutable source selection, relational member changes and physical space credit.
Native command-contract tests inspect root and data readers against their own snapshots with a fake runner.
Schema-48 legacy export receipts and their standalone backup remain unchanged after upgrade.
A private copy of the installed schema-43 registry upgraded to schema 49 while preserving all rows
and stored bytes in its 54 earlier tables. New readers accepted 42 machines, 192 launches,
11 suspensions, 15 destruction reservations and 13 storage cleanups. Strict portable readers also
accepted all four earlier exports and four imports without changing their receipts.
The standalone schema-43 backup passed integrity and reference checks. A schema-48 service refused
empty private schema-49 state without changing database bytes or creating a socket.
Neither check updated the installed service or requested native storage operations.
These checks do not qualify actual native multi-disk export or recovery.

Schema 50 extends the existing [restore owner](complete-restores.md) with independent
destinations, complete mapping and a boot-bound device/mount check. Source checks use doubled native effects.
Actual multi-disk native and application recovery remain unqualified. Complete cloning, reusable application bases, normal workflows,
conversion, reboot acceptance and provider retirement keep their original gates.

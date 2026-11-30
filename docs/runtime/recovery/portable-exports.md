# Portable checkpoint exports

The runtime exports one immutable root checkpoint and its original boot bundles
into an independent checked archive. This requires registry schema 29 and the
`portable-checkpoint-exports` capability. Updating the ordinary CLI does not
update the installed management service.

This operation preserves runtime-managed block storage at the selected checkpoint.
It does not certify a restored VM or its applications. Separate
[import](portable-imports.md) and [restore](portable-restores.md)
owners now support the checked single-root path. Complete data-volume management
and full recovery remain incomplete.
The normal machine provider and all Incus sources remain unchanged.

## Review and export

Stop the source cleanly, then capture a root checkpoint through the existing
[checkpoint workflow](checkpoints.md). Keep that checkpoint and its
source machine. Exporting an older checkpoint preserves its original resource
limits and artifact pins. It does not capture later changes in the live root.

```sh
sw-machined host runtime persistent-storage "$machine_id" --output json
sw-machined host runtime review-checkpoint-export "$checkpoint_id" --output json
sw-machined host runtime export-checkpoint "$checkpoint_id" \
  --request-id "$export_request_id" --output json
sw-machined host runtime portable-exports --output json
```

Use one stable 32-character lowercase hexadecimal request ID for each export.
The socket peer supplies the actor UID. Replaying that actor and request returns
the same export. Another checkpoint cannot replace its selected source.

This legacy checkpoint path requires a single persistent root drive.
[Complete-generation export](generation-exports.md) handles published multi-disk layouts in schema 49.
Accounting checks the stored specification, retained boot drive layouts and
native machine-tagged volumes below the owned machine dataset. Unknown fields,
extra drives, nested volumes or changed identities cause refusal. The inventory
covers runtime-managed block devices. It does not discover external filesystems
mounted inside a guest. Source snapshot history needs separate disposition and
exports. This single-checkpoint archive does not replace that history.

The review reports conservative staging, archive and pool space requirements.
Apply retains 64 GiB of host headroom and checks the source pool separately.
Pending exports reserve their remaining peak requirement. Checked physical
allocation already present in a matching export counts towards its reservation.
Retries do not charge the same partial files twice. Unrelated stops remain
available during copying. New storage mutations wait for the storage owner.

## Download and check

Choose a new archive path inside a private directory owned by your local account.
The parent directory must have mode 0700. Download requires the same local actor
that requested the export. The management service accepts no destination path.
The CLI receives checked bytes and publishes its own local file.

```sh
sw-machined host runtime download-portable-export "$export_id" \
  "$private_directory/machine.sw" --output json
sw-machined host runtime verify-portable-backup "$private_directory/machine.sw" \
  --sha256 "$retained_archive_sha256" --output json
```

Keep the full archive SHA-256 independently. A matching interrupted download
compares its existing prefix before appending. A changed prefix, receipt, length
or full checksum causes refusal. An existing complete file must match the same
receipt. The CLI never overwrites conflicting bytes.

Once the journal retains a checked archive, download does not read the source
pool or original artifact files. It also permits download while native cleanup
remains pending. The checked archive therefore remains accessible when the
source pool is unavailable. Retain its journal and independent local copy.

The [archive tooling](../../../runtime/internal/runtimebackup/README.md) can extract its
files into a new private directory. Extraction does not register or boot a VM.
The separate restore owner applies the existing artifact catalog and compatibility
checks before creating a destination or executing a VMM.

The archive contains private data from the raw disk, including credentials and
ignored local files. The format does not encrypt those bytes. Keep the archive,
its extracted files and migration evidence private.

## Journal and recovery

The journal retains the original checkpoint, complete block layout, artifact
references, manifest and peak requirement before creating staging or a reader.
Foreign keys keep the source and all three artifact records referenced.

| Phase | Retained boundary and next effect |
| --- | --- |
| `preparing` | Original selection and private staging. Check and copy original boot bundles, then prepare a scratch reader. |
| `copying` | Scratch GUID, clean filesystem identity and bundle hashes. Copy every raw root byte and check the flushed destination. |
| `packing` | Complete raw copy hash. Package immutable staging and check the full archive receipt. |
| `cleanup` | Checked archive receipt. Remove only the matching scratch reader and checked private source copies. |
| `ready` | Independent checked archive. Replay checks it without requiring the original pool. |

Startup marks incomplete intent for inspection. It does not start a long export
or discard partial data. Retry the original checkpoint and request after checking
the retained error and capacity. The operation resumes its recorded phase.
A lost acknowledgement after archive publication rechecks the same archive and
source copies before publishing its receipt.

The shared checkpoint reader creates a writable scratch clone, then opens a
checked read-only descriptor. It never requests a read-only zvol during creation.
The native owner checks the destination parent for `readonly=off` before
lookup or creation. This preserves the existing ZFS workaround. Cleanup checks ownership, origin,
snapshot and GUID before issuing one non-recursive, non-forced deletion.
It preserves the original root and checkpoint. Unknown children or conflicting
private staging keep cleanup pending for inspection.

Source tests exercise real SQLite, Unix requests, private files, raw copy/readback,
archive framing and download. Their ZFS, capacity and physical boot-bundle sources
are doubles. A separate kernel-bundle test exercises native checked byte reads.
These tests do not qualify the installed ZFS export, service death during native
copy, a real restored boot or application recovery. Those gates remain required.

Native qualification on 29 October 2026
passed the installed service update, interrupted native export, checked cleanup,
independent download and complete member/bundle checks. It did not restore a VM.


The [portable import owner](portable-imports.md) can retain the
independent archive on a compatible runtime. This preserves checked bytes for
a future restore. It does not create a destination VM or certify recovery.

## Complete generations

Schema 49 adds [complete disk-generation export](generation-exports.md).
Both source classes share this owner, archive publisher and downloader. Complete exports reserve every
reader before effects and acknowledge per-member copies and cleanup. They emit schema-2 attachment metadata.
Legacy single-root records retain their original representation. Actual native complete-generation export
and all-disk restoration still require qualification and implementation respectively.

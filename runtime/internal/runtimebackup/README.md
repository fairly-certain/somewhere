# Portable archive format

This package preserves declared raw disks and original boot artifact bundles in
one checked archive. It implements local packing, checking and extraction.
It does not discover a machine's storage, stop writers or register a restored VM.
The runtime must own those operations before Forge can offer complete recovery.

Use the local commands without a configured machine provider:

```text
sw-machined host runtime pack-portable-backup SOURCE ARCHIVE --output json
sw-machined host runtime verify-portable-backup ARCHIVE --sha256 SHA256 --output json
sw-machined host runtime unpack-portable-backup ARCHIVE DESTINATION --sha256 SHA256 --output json
```

All paths must be absolute and clean. Source and output parent directories must
belong to the invoking user and have mode 0700. Files must have one link and no
group or other permissions. File opens reject symlinks, including internal path
components. Packing and extraction publish through Linux `renameat2` without
replacing an existing destination. Archive checking also works on Mac.

## Source contract

A private, immutable staging directory contains exactly:

```text
backup.json
artifacts/image.tar
artifacts/kernel.tar
artifacts/vmm.tar
volumes/ROOT_ID.raw
volumes/DATA_ID.raw   # repeat for every declared data volume
```

The Go `Manifest` type defines `backup.json`. Schema 1 retains the original contract. It records the original
machine identity, CPU/RAM limits, architecture, guest protocol, user and kernel
release. Each artifact declares its kind, manifest digest and complete bundle
size. Each volume declares its ID, root/data role, source GUID and raw byte size.
The root comes first. Data volumes follow in ID order. IDs and GUIDs are unique.
Undeclared files, unknown JSON fields and unsupported manifest values cause refusal.

Artifacts remain opaque archive members at this boundary. The runtime importer
must check their manifests, bytes, compatibility and approved executable catalog.
An archive checksum does not authorise a host executable.

Schema 1 supports up to 128 volumes and 64 TiB of aggregate disk bytes.
[Schema 2](../../../docs/runtime/recovery/portable-layouts.md) adds `storage` with source layout and
generation IDs and every attachment's ordered volume ID, logical key and snapshot identities.
It requires an exact complete attachment set, with the root first. File order remains deterministic.
Schema 2 supports at most sixteen volumes and 64 TiB per volume, for at most 1 PiB of raw data.
Schema 1 forbids the newer storage field and retains its original encoded bytes and bounds.
Each artifact bundle has a 16 GiB limit. These format bounds do not prove that a
host has enough space to export or restore the machine.

## Representation and interruption

The stream begins with `FORGEBKP` and version byte 1. A four-byte big-endian
length precedes the canonical JSON manifest. Members follow in derived order:
image, kernel, VMM, root, then data volumes. The archive never supplies paths.

Each member uses chunks of up to 4 MiB. A frame contains its kind, member index,
logical offset, logical length, stored length and SHA-256 of the logical bytes.
Raw, gzip and zero frames preserve every byte. Zero frames permit sparse output.
Readers bound allocations and reject reordered frames or extra compressed data.
A final seal retains the manifest, stream and complete logical member digests.
Readers require an exact end of file. The receipt identifies the entire archive
with its byte count and SHA-256. Keep that digest independently from the archive.

Packing retains `ARCHIVE.partial` when interrupted. Retry replays every source
byte and checks the existing encoded prefix before appending. A partial frame
can resume. Corruption or changed source bytes cause refusal without overwriting
the conflicting prefix. Packing checks all source hashes again before publication.
Retry after successful publication checks the archive and current source bytes.

Extraction writes `DESTINATION.partial`, bound to the retained archive digest
and manifest. The complete staging identity publishes before any disk writes.
A metadata interruption can leave an empty, separate init directory. A matching retry replays the checked stream and checks every output
file before publication. Unknown files, symlinks and foreign staging cause refusal.
Existing final destinations are never overwritten. The persistent lock files
serialise cooperating operations. They contain no VM data.

The format does not encrypt data. Private configuration and credentials inside
raw disks remain private data in the archive and extracted files.

## Recovery gates still required

Host integration must discover every persistent volume, quiesce the machine and
retain a durable export/restore journal. It must reserve storage and import boot
artifacts through their existing trust checks. Restore must create independent
owned volumes and fresh runtime identities without overwriting the source.
The runtime must pass actual cold boot and application checks before accepting recovery.
Paired RAM snapshots, base publication and Incus conversion remain separate work.

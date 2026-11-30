# Retained portable archive imports

The runtime can retain a checked portable archive before restoration.
This requires registry schema 30 and the `portable-backup-imports` capability.
An import marked `ready` proves retained archive bytes. It does not create a VM
or approve its embedded host executable.

```text
sw-machined host runtime import-portable-backup /private/machine.sw \
  --sha256 INDEPENDENT_ARCHIVE_SHA256 --request-id REQUEST_ID --output json
sw-machined host runtime portable-imports --output json
```

Use a clean absolute path in a private directory owned by the invoking user.
Retain the full SHA-256 separately from the archive. The request ID contains
32 lowercase hexadecimal characters. Retry with the same request and archive.
A changed receipt cannot reuse an earlier request.

The unprivileged client checks the archive before contacting the runtime.
It sends metadata and bytes through the local Unix socket. It never supplies
a privileged destination path. The runtime commits the requesting actor and
complete receipt before creating upload files.

Interrupted uploads retain their bytes and immutable intent. A retry compares
the entire existing prefix before appending. It checks the complete format,
member hashes and archive digest before publishing the archive and recording
`ready`. A lost final acknowledgement can resume without replacing published bytes.
Completed replay checks the retained archive again.

Imports and [exports](portable-exports.md) share host-space
reservations and a 64 GiB host reserve. Checked physical allocation receives
credit during retry. Logical file size alone cannot reduce the reservation.
The list command observes only the requesting user's imports. It starts no work.

The schema upgrade retains a standalone registry backup. Earlier writers must
refuse schema 30. Install the compatible management service before using imports.

## Separate restoration owner

Import does not extract or mount the guest filesystem. It does not register
boot artifacts, allocate destination volumes or change a source VM.
The archive can contain private credentials. It remains private retained data.

The [restore owner](portable-restores.md) checks embedded bundles
through the existing artifact catalog and compatibility rules. It creates an
independent root and prepares copied machine identities through isolated boots.
The native qualification
records fixture recovery and a restored application clone. Its limits remain explicit.
Each restored machine still needs normal boot and application checks.

Paired RAM snapshots, complete volume management and lossless Incus conversion
remain separate parts of the replacement plan.


## Qualification on 29 October 2026

The full source gate passed. Unix, SQLite and file tests cover partial transfer,
registry reopening, lost acknowledgement, actor scope and shared capacity.
A separate native service resumed an upload after actual process death.
The installed schema-30 service also passed upload, replay and an independent
checksum check. Its checked update preserved selected earlier proof records.
The qualification record
retains the scope and remaining restored-VM gates.


The [restore owner](portable-restores.md) consumes retained import
IDs through a separate destination journal. Its recovery and application gates
extend beyond archive retention.

## Complete attachment receipts

Schema 48 adds [portable attachment layouts](portable-layouts.md) and
`portable-storage-layouts`. A schema-2 archive retains its complete ordered source mapping.
The client requires this capability before reserving a transfer. Retained reads reject unknown
attachment fields. Legacy receipts remain schema 1 with their original bytes and meaning.
Import still creates no VM. Complete-generation export, all-disk restoration and native qualification
remain unfinished; the installed reboot experiment stays pinned to schema 43.

# Somewhere runtime artifact storage

The Linux management service stores checked bootstrap images, guest kernels and approved host executables
independently of the active CLI. Import requires an approved manifest digest.
It transfers files through the existing group-protected Unix socket and records
the result in the service's private registry.

These artifact checks establish provenance and integrity. See the [Firecracker guide](../machines/somewhere-firecracker-backend.md) for machine and recovery qualification.

## Build and import

Build with the [bootstrap image recipe](../../clients/cli/pkg/assets/runtime/image/README.md)
and [kernel recipe](../../clients/cli/pkg/assets/runtime/kernel/README.md). Prepare
Firecracker and jailer with the [approved VMM catalog](../../runtime/internal/runtimevmm/README.md). Keep their
private output directories and build evidence. Select the approved manifest
digests from a trusted build or release record.

```sh
sw-machined host runtime import-kernel /path/to/kernel --sha256 "$approved_kernel_sha"
sw-machined host runtime import-image /path/to/image --sha256 "$approved_image_sha"
sw-machined host runtime import-vmm /path/to/vmm --sha256 "$approved_vmm_manifest_sha"
sw-machined host runtime artifacts
sw-machined host runtime imports
```

All commands accept `--output json` or `--output yaml`. These import and list commands also
accept `--socket PATH` for an explicit local runtime socket. They require no VM
provider configuration. They never create, start or enter a guest.

`artifacts` reads stored verification receipts. `imports` reads import progress
and recovery history. The receipt reports `offline-verified` and
`boot_tested: false`. These records describe the last completed verification.

The installed service must advertise `artifact-store` in
`sw-machined host runtime status`. A client rejects older services before uploading.
Host executable import also requires `trusted-vmm` and approval from the
service's own catalog. An operator-selected digest cannot replace that catalog.
Review a management-service upgrade with `sw-machined host runtime install`, then
apply it with `--apply` from the selected Somewhere build. The installer pins that
executable separately from the CLI symlink. Activate new administration-group
membership through a fresh login session before using the system socket.

## Ownership and integrity

The default store is under `/var/lib/sw-machined/artifacts`. The service owns
all directories and files. Administration-group access grants the socket API,
while stored bytes remain private to the service.

The client sends a manifest followed by its declared files. The service checks
the manifest against the approved SHA-256 before creating a candidate. It
accepts only the supported file set and regular-file archive entries. Archive
ownership and modes do not select host permissions. Links and nested paths
cannot select host files.

The service writes into a private candidate directory and verifies the stored
bytes. It checks executable roles, architecture and required artifact metadata.
It then publishes the directory under its manifest digest. Final directories
use mode `0500`. Data files use `0400`. Catalog-approved Firecracker and jailer
use `0555`. The service synchronises files and directory
entries before committing a successful registry receipt.

Import preserves holes for zero data in the bootstrap filesystem. Preflight
requires space for the complete apparent archive size plus 1 GiB. Uploads have
a 15-minute deadline. Ordinary metadata reads retain their shorter timeout.
An error removes the unverified candidate and retains the failed operation.

A repeated import checks the retained object and returns its existing artifact
identity. Each attempt retains its own audit record and Unix peer identity.
The CLI's source directory can disappear after a successful import. Stored
artifacts contain their own required bytes, including the kernel source archive.

## Interrupted imports

One registry owner serialises imports. It records intent before creating files.
Restart recovery uses the recorded stage:

| Stage | Recovery |
| --- | --- |
| `receiving` | Remove the partial candidate and record `interrupted-upload`. Retry the original import. |
| `verified` | Recheck the complete candidate or already moved object, then finish publication and its receipt. |
| `complete` | Retain the immutable object and successful receipt. |
| `failed` | Retain the error code and remove any remaining private candidate. |

An incomplete upload never becomes a usable artifact. A failure after moving
the object retains verified intent so recovery can finish the database commit.
Shutdown interrupts blocked uploads and keeps registry ownership until their
cleanup finishes. The runtime logs no archive payload or guest command data.

## Registry upgrade and rollback

The registry schema is 72, and 72 is also the oldest schema the runtime opens.
Every real store was at schema 72 when the upgrade chain was removed on
18 November 2026. The runtime creates a new registry at schema 72 and refuses a
registry at any other version with an error that names its version; it no longer
upgrades an older registry or writes a `runtime.schema-<old>.before-<new>-*.db`
backup. Backups written by earlier upgrades stay in the state directory; only an
earlier binary can open one. Do not use a registry downgrade to discard
migration evidence.

So a new build replaces the running runtime only at the same schema. On this
host, `tools/scripts/runtime-d-install.sh` builds the checkout's commit and
refuses if any file under `cli` differs from it. It refuses unless the runtime
answers at the new build's schema with no work in flight that its list endpoints
show. With `--apply` it reads that work again after `sudo` asks for the password.
It saves the unit as `sw-machined.service.before-install-<commit>` and copies
the store online, through SQLite's backup, to
`runtime.db.before-install-<commit>`. It refuses if either file exists or the
state directory lacks the space. After the restart it checks the same schema and
registry identity and, for about 60 seconds, that every VM that ran still runs
under the same launch. A record the owner has judged stale passes only by its
full id with `--accept <id>`. The script prints each accepted record and refuses
every other record, and any record that appears between its two reads.

Once the unit is saved, the script prints, on success and on any failure, the
step it reached and two rollbacks with their real paths. The first reinstalls
the saved unit, which runs the old pinned binary, over the store as it is. The
second is a last resort: with the runtime stopped, it restores the store copy,
which loses every record written since the copy.

[Machine definitions](../../runtime/internal/machined/README.md#define-a-bootstrap-machine) pin retained artifacts
and preserve explicit resource limits. A definition reserves identity only.
It does not allocate storage or start a VM.

[Owned storage setup](storage/storage.md) has its own durable journal.
Preparing a pool does not create a writable VM disk or qualify a guest boot.

[Bootstrap root disks](storage/disks.md) retain their source artifact references
and journal image copying, immutable snapshots and independent root preparation.

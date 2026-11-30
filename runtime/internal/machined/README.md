# Linux host runtime

`sw-machined` is the Linux management service for Firecracker. It owns the
private SQLite registry and the administrative Unix socket. Use `sw` for
[normal Firecracker workflows](../../../docs/machines/somewhere-firecracker-backend.md)
and `sw-machined host runtime` for the [host runtime procedures](../../../docs/runtime/README.md).

## Platform boundary

Install and inspect the manager using the [Linux prerequisites and release guide](../../../docs/runtime/prerequisites.md).
The system service runs a pinned `sw-machined` build. Updating the `sw` CLI
leaves that service pinned. Read the installed service's capabilities with
`sw-machined host runtime status --output json`. The service authenticates Unix
socket peers and limits socket access to the `sw-admin` group. Start a fresh
login session if a configured group membership is absent from `id`.

The [service entry point](service_linux.go) checks that the manager shares PID 1's
mount namespace before opening the registry. The managed unit sets `PrivateTmp=no`
and `PrivateMounts=no` so independent VM units see the same ZFS mounts across
manager restarts. Additional systemd options can create a private mount namespace.
Keep the state directory and scratch artifacts private.

Keep protocol types, clients and portable metadata validation shared between
release platforms. Put runtime HTTP handlers, native effects and their fixtures
in Linux-specific files. Non-Linux mutation entry points refuse before touching
storage. The registry wraps its portable metadata with platform-specific state,
including the Linux artifact-import lock.

## Define a bootstrap machine

Import [checked image, kernel and Firecracker artifacts](../../../docs/runtime/artifacts.md)
first. Supply the approved manifest digests and limits for the new definition.
The request schema accepts digests for boot inputs and has no path or executable fields.

```sh
sw-machined host runtime define canary \
  --request-id "$creation_request_id" \
  --cpus 8 --memory-mib 12288 --disk-gib 50 \
  --image-sha256 "$approved_image_sha" \
  --kernel-sha256 "$approved_kernel_sha" \
  --vmm-sha256 "$approved_vmm_manifest_sha"
sw-machined host runtime machines
sw-machined host runtime machines "$machine_id" --output json
```

Keep one 32-character lowercase hexadecimal request ID per creation intent.
The socket peer supplies the owner. Repeating the same definition as the same
owner returns the original machine and identity. Changing the specification
under that request ID refuses. A new request cannot claim an existing name.

The registry pins input artifacts and reserves a machine ID and a unique vsock
CID in one transaction. The CID determines a locally administered unicast MAC
address. A durable counter prevents CID reuse, and foreign keys protect pinned
artifacts. The manager checks the native architecture and compatibility of the
kernel, Firecracker release and guest control protocol.

Bootstrap definitions accept 1–32 CPUs, 128–1048576 MiB RAM and 8–65536 GiB disk.
Storage and launch preparation check actual capacity. `defined` means the
manager has recorded the intent. Use the [root disk procedure](../../../docs/runtime/storage/disks.md)
and [launch review](../../../docs/runtime/execution/launch.md) before starting a
[bootstrap canary](../../../docs/runtime/canary.md). Reads leave guests asleep.
For Incus exports, see the [independent backup-copy stage](../../../docs/machines/somewhere-conversion-backup-copies.md)
and the [Firecracker conversion and recovery guide](../../../docs/machines/somewhere-firecracker-backend.md).

## Protocol and recovery

The [local protocol](protocol.go) is version 1. The `machine-definitions`
capability provides typed create-intent, list and machine-ID reads. The manager
rejects unknown fields, trailing JSON and oversized requests. Concurrent retry
checks exercise a real Unix socket and SQLite without booting VMs.

The [registry initialiser](registry.go) creates schema 72 from
[`registry_schema.sql`](registry_schema.sql) in an empty database. Schema 72 is
the compatibility floor. The manager refuses any other non-empty schema version.
The removed upgrade chain remains in Git history. A `registry_id` in status
binds reads to the same registry. See [launch history](../../../docs/runtime/execution/launch-history.md)
for cursor and evidence retention, and [artifact storage](../../../docs/runtime/artifacts.md)
for installed manager rollback and private backups.

| Task | Reference |
| --- | --- |
| Prepare owned storage and networking | [Storage](../../../docs/runtime/storage/storage.md) and [network](../../../docs/runtime/network/network.md) |
| Create, start or diagnose a guest | [Cold lifecycle](../../../docs/runtime/execution/cold-machines.md), [runtime doctor](../../../docs/runtime/doctor.md) and [observations](../../../docs/runtime/execution/observations.md) |
| Execute commands or deliver files | [Guest execution](../../../docs/runtime/execution/execution.md) and [file delivery](../../../docs/runtime/execution/files.md) |
| Build, verify or publish an application base | [Base publication](../../../docs/runtime/bases/application-publication.md) |
| Capture, export or restore disks | [Machine captures](../../../docs/runtime/recovery/machine-captures.md), [portable exports](../../../docs/runtime/recovery/portable-exports.md) and [portable restoration](../../../docs/runtime/recovery/portable-restores.md) |
| Retire unused disk generations | [Generation retirement](../../../docs/runtime/recovery/generation-retirement.md) |

Before operating a host, check the installed capabilities and the live
qualification for the operation. Source, Unix socket and SQLite tests prove
different properties from native KVM, ZFS, application and recovery checks.

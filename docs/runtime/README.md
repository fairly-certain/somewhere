# Linux runtime reference

For ordinary Firecracker machine and base operations, start with the [Firecracker guide](../machines/somewhere-firecracker-backend.md). Use `sw-machined host runtime` for the administrative operations and on-disk contracts below. The `sw` CLI handles workspace and machine workflows through `swd`. Check the installed runtime's capabilities and the qualification scope before changing a host.

The current source opens registry schema 72. Earlier schema numbers in these guides identify when capabilities or evidence first appeared. See [registry upgrade and rollback](artifacts.md#registry-upgrade-and-rollback) and [`REGISTRY_SCHEMA_VERSION`](../../runtime/crates/store/src/db.rs) for the current floor.

## Set up or diagnose a host

- [Prerequisites and release inspection](prerequisites.md), [host role](host-role.md), [runtime doctor](doctor.md)
- [Artifact storage](artifacts.md), [bootstrap canary](canary.md), [boot logs](execution/boot-logs.md)
- [Network topology](network/network.md), [firewall](network/firewall.md), [brokered connections](execution/broker-channels.md)

## Run and inspect machines

- [Cold machine lifecycle](execution/cold-machines.md), [host identities and launch review](execution/launch.md), [launch history](execution/launch-history.md)
- [Guest commands](execution/execution.md), [file delivery](execution/files.md), [instance configuration](execution/instance-configuration.md)
- [Observations](execution/observations.md), [VM exit receipts](execution/exit-status.md)

## Build and publish application bases

- [Controlled repository inputs](bases/base-inputs.md), [builder definitions](bases/builders.md), [fresh builder storage](bases/builder-storage.md)
- [Reusable builder images](bases/reusable-images.md), [public build work](bases/public-build-work.md), [public data preparation](bases/public-data-work.md), [container content policy](bases/reusable-container-policy.md)
- [Complete builder preparation, capture, verification and certification](bases/complete-campaigns.md), [publication and ticket clones](bases/application-publication.md)
- Root-only operations and retained records: [sealing reservations](bases/builder-seals.md), [guest preparation](bases/builder-preparation.md), [immutable capture](bases/builder-capture.md), [candidates and verification clones](bases/base-candidates.md)

## Manage disks and saved states

- [Owned storage](storage/storage.md), [bootstrap root disks](storage/disks.md), [data volumes](storage/data-volumes.md), [device identities](storage/storage-identities.md), [complete storage layouts](storage/storage-layouts.md)
- [Disk and RAM lifecycle](storage/multi-disk-lifecycle.md), [stopped disk generations](storage/disk-generations.md), [machine captures](recovery/machine-captures.md), [generation clones](recovery/generation-clones.md), [generation retirement](recovery/generation-retirement.md)
- [Root disk checkpoints](recovery/checkpoints.md)

## Export or recover machines

- [Root checkpoint exports](recovery/portable-exports.md), [complete generation exports](recovery/generation-exports.md), [archive attachment layouts](recovery/portable-layouts.md)
- [Retained archive imports](recovery/portable-imports.md), [root-only restore](recovery/portable-restores.md), [complete restore](recovery/complete-restores.md), [cancel an unfinished restore](recovery/restore-cancellation.md)

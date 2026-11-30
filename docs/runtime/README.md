# Linux runtime capability map

Start with the [public Firecracker backend](../machines/somewhere-firecracker-backend.md) for machine lifecycle.
Use [runtime doctor](doctor.md) for diagnosis and [host role](host-role.md) for initial installation.

The detailed records below describe successive capabilities. An older page's “pending” statement does not override a later implemented workflow.
Check the public entry point, required capabilities and live qualification before operating a host.

| Topic | Entry point |
| --- | --- |
| Base refresh inputs and publication | [Base inputs](bases/base-inputs.md), [publication](bases/application-publication.md) |
| Execution and application state | [Execution](execution/execution.md), [observation](execution/observations.md) |
| Storage and independent volumes | [Storage](storage/storage.md), [layouts](storage/storage-layouts.md), [data volumes](storage/data-volumes.md) |
| Export and recovery | [Portable exports](recovery/portable-exports.md), [restores](recovery/portable-restores.md) |
| Networking and access | [Network](network/network.md), [firewall](network/firewall.md) |

## Detailed capability records

Read only the record needed for the operation or investigation.

- [Application base publication](bases/application-publication.md)
- [Somewhere runtime artifact storage](artifacts.md)
- [Base candidates and verification clones](bases/base-candidates.md)
- [Controlled repository inputs for a Firecracker base](bases/base-inputs.md)
- [Somewhere private boot diagnostics](execution/boot-logs.md)
- [Checked immutable builder capture](bases/builder-capture.md)
- [Bound builder guest preparation](bases/builder-preparation.md)
- [Builder sealing reservations](bases/builder-seals.md)
- [Fresh builder storage](bases/builder-storage.md)
- [Somewhere base builder definitions](bases/builders.md)
- [Somewhere runtime bootstrap canaries](canary.md)
- [Somewhere root disk checkpoints](recovery/checkpoints.md)
- [Somewhere runtime cold machine lifecycle](execution/cold-machines.md)
- [Complete-volume campaign certificates](bases/complete-campaigns.md)
- [Complete base candidates and verification clones](bases/complete-candidates.md)
- [Complete builder capture](bases/complete-capture.md)
- [Complete builder preparation](bases/complete-preparation.md)
- [Complete portable restoration](recovery/complete-restores.md)
- [Complete-layout application verification](bases/complete-verification.md)
- [Owned data-volume staging](storage/data-volumes.md)
- [Complete stopped disk generations](storage/disk-generations.md)
- [Bootstrap root disks](storage/disks.md)
- [Firecracker host diagnostics](doctor.md)
- [Somewhere runtime guest execution](execution/execution.md)
- [Somewhere VM exit receipts](execution/exit-status.md)
- [Somewhere runtime file delivery](execution/files.md)
- [Somewhere runtime firewall](network/firewall.md)
- [Cloning a complete disk generation](recovery/generation-clones.md)
- [Complete disk-generation exports](recovery/generation-exports.md)
- [Retire unused disk generations](recovery/generation-retirement.md)
- [Explicit Linux host role](host-role.md)
- [Public instance configuration after cloning](execution/instance-configuration.md)
- [Bounded launch-history reads](execution/launch-history.md)
- [Somewhere runtime host identities and launch review](execution/launch.md)
- [Complete disk and RAM lifecycle](storage/multi-disk-lifecycle.md)
- [Somewhere runtime network topology](network/network.md)
- [Somewhere runtime observations](execution/observations.md)
- [Portable checkpoint exports](recovery/portable-exports.md)
- [Retained portable archive imports](recovery/portable-imports.md)
- [Portable attachment layouts](recovery/portable-layouts.md)
- [Portable VM restoration](recovery/portable-restores.md)
- [Linux runtime prerequisites and release inspection](prerequisites.md)
- [Public build inputs](bases/public-build-work.md)
- [Public builder data preparation](bases/public-data-work.md)
- [Cancelling an unfinished portable restore](recovery/restore-cancellation.md)
- [Reusable base container policy](bases/reusable-container-policy.md)
- [Reusable builder image admission](bases/reusable-images.md)
- [Guest disk identity checks](storage/storage-identities.md)
- [Complete storage layout publication](storage/storage-layouts.md)
- [Somewhere-owned Linux storage](storage/storage.md)

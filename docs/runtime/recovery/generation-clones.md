# Cloning a complete disk generation

Registry schema 52 adds `complete-generation-clones` to the Linux host runtime.
The clone owner gives a new machine writable root and data volumes from one retained disk generation.
It preserves attachment order and logical keys.
A complete generation can contain one root disk or a root disk with additional data volumes.
`complete-single-root-layouts` guards publication of the single-root shape on older services.
The installed reboot fixtures remain pinned to schema 43.
Actual ZFS/KVM cloning remains unqualified.

```sh
sw-machined host runtime clone-disk-generation "$generation_id" \
  --name "$new_name" --request-id "$request_id" \
  --cpus 2 --memory-mib 512 --output json
sw-machined host runtime generation-clones --output json
```

Use a stable request ID containing 32 lowercase hexadecimal characters.
Retry with the same generation, name and resource limits.
Changed requests cannot adopt an existing clone.
The selected CPU and RAM limits belong to the destination.
Conversion must supply each source machine's existing limits explicitly.
The source root capacity and every data-volume capacity remain unchanged.

## Sources and allocation

The source must be a ready standalone disk generation containing a complete storage layout.
A paired RAM generation cannot become a cold clone through this operation.
Cloning uses immutable snapshots, so later writes to the source do not select different contents.
It does not export or extract a portable archive.

One registry transaction defines the destination and reserves every destination volume ID and its ordered source mapping.
The mapping retains source machine, layout, generation, volume, snapshot and GUID identities.
No native allocation precedes that transaction.
The existing root and data allocation owners retain each effect and acknowledgement.
A lost creation reply retries the same destination.
It cannot select another snapshot or allocate a replacement ID.

The native driver checks each snapshot's local ownership markers, GUID and capacity before cloning.
It rejects deferred snapshot destruction.
Each writable destination carries its own machine, resource and clone-source markers.
Recovery checks those markers and its exact origin before acknowledging the native GUID.
The driver preserves the checked ZFS property sequence used by ordinary root preparation.

## Identity and normal use

The destination retains a protected clone purpose throughout its lifetime.
Public disk preparation, normal execution and storage changes require its completed clone receipt.
An incomplete clone cannot become executable by changing its purpose.

After allocation, the owner publishes the complete destination layout and checks clean root shutdown metadata.
The first isolated boot prepares fresh machine and SSH identities through the existing identity recipe.
A different cold boot activates those identities and checks device identities, capacities and declared local mounts.
Schema 53 adds [native-to-guest serial binding](../storage/storage-identities.md), including equal-sized disk order checks.
Neither preparation boot has a network interface.
The owner requires a positively observed graceful stop before publishing readiness.

A failed identity or mount check retains its stage and disks.
Retry preserves earlier acknowledgements.
A ready clone can use ordinary execution and storage workflows and create its own complete recovery generations.
Later additional volumes do not rewrite its original cloning provenance.
Completed replay returns the retained receipt without starting a guest or contacting native storage.

## Retention and destruction

Writable independence does not remove the ZFS snapshot dependency.
The source remains protected while any clone destination depends on it.
Source storage cleanup checks those references before removing any source object.
It can continue only after the dependent destinations complete their checked retirement.
Dependencies also cover partially allocated clones and lost native acknowledgements.

Use normal explicit machine destruction to retire an unfinished or completed destination.
It freezes every actual allocation and prevents further preparation.
Its existing process, file, network, storage and account owners check removal independently.
An isolated boot can be retired before identity activation when its complete boot binding matches the clone owner.
Destruction removes destination resources and retains the source snapshots.
A retired request cannot recreate its destination.
Historical clone records remain available after retirement.

## Evidence and remaining work

Source tests exercise real Unix requests and SQLite with doubled native effects and guest protocol responses.
They cover interrupted allocation, manager restart, failed mounts and lost publication replies.
Ready clones pass source checks for ordinary execution, paired disk/RAM restoration and complete disk checkpoints.
They also check source retention and retirement of both complete and partial destinations.
Native command-contract cases reject substituted snapshot identities and destination origins for root and data volumes.
Compatibility checks retain earlier receipt bytes and a standalone registry backup.

These checks do not prove physical copy-on-write independence, guest data durability or application correctness.
Native qualification must check actual device order and distinguish equal-capacity disks by content and filesystem identity.
Mounts that refer to changed device IDs need explicit destination repair and verification.
Prepared application bases still need complete builder sealing, credential removal and publication checks.
Normal Somewhere backend integration, conversion, reboot recovery and provider retirement retain their original acceptance gates.

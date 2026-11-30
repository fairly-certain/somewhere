# Prepare, capture and verify a complete Firecracker base

Use this workflow for a builder with a complete storage layout, including separate database or container disks. Start with [fresh builder storage](builder-storage.md) and check that the runtime advertises the capabilities for every step. For ordinary base refresh, use [the host workflow](../../machines/somewhere-firecracker-backend.md#fresh-public-construction), which coordinates these operations.

| Stage | Required capability |
| --- | --- |
| Prepare and hold the builder | `complete-builder-preparation` (schema 55) |
| Capture its disk set | `complete-builder-capture` (schema 56) |
| Register the candidate and create protected clones | `complete-base-candidates` (schema 57) |
| Verify the candidate with storage-bound inspection | `complete-base-verification` (schema 58) |
| Certify a full campaign | `complete-base-campaigns` (schema 59) |
| Certify a single write boot | `local-base-gate` (schema 71) |

## Prepare the builder

Start the ready builder through its ordinary application boot, then reserve its exact current layout:

```sh
sw-machined host runtime reserve-builder-seal MACHINE_ID \
  --request-id REQUEST_ID --storage-layout-id LAYOUT_ID
sw-machined host runtime prepare-builder-seal RESERVATION_ID
```

Use the existing application preparation command with its checked public sealing inputs when preparing application data. Generic preparation does not certify application data. The request cannot select mount paths, filesystem UUIDs or device serials. The runtime derives those from the retained builder plan and the bound running boot.

The held reservation freezes the builder, complete layout and filesystem plan in one transaction. It excludes guest streams and new boots. The legacy reservation API continues to refuse builders with data disks. A changed expected layout or a replay through the other reservation variant fails.

Before guest effects, preparation retains all current native device serials and the complete mount contract. The fixed recipe checks each whole ext4 device, capacity, serial, filesystem UUID and declared mount role. It rejects missing, foreign, nested, read-only or redirected persistent mounts. It repeats those checks after stopping database and container writers. Unmanaged known writers and writable descriptors on data filesystems also prevent acknowledgement. Declared credential checks run against this checked mounted graph; this is not an exhaustive scan for secrets embedded in arbitrary database or container contents.

Application preparation delivers the same full contract with its pinned verifier. That selected executable binds the contract digest into the parent recipe. Existing database and routing receipts remain child evidence; they do not become complete snapshot certificates. Native identities and boot provenance are checked again before the runtime publishes preparation.

Failed or lost replies retain planned intent and exclusion. Retry keeps the original contract. A completed receipt replays from metadata after a management restart or source upgrade, without running a newer recipe or requiring its stopped guest. Abandonment requires positive inactivity and unchanged ownership of every disk.

The result is a prepared, still-held builder. Use the complete capture below. The root-only capture API refuses these reservations. Keep the data disks mounted during preparation and use the retained complete layout.

## Capture the stopped layout

After preparation, stop the bound builder gracefully and wait for checked native inactivity. Capture its retained layout explicitly:

```sh
sw-machined host runtime capture-builder-seal RESERVATION_ID \
  --storage-layout-id LAYOUT_ID
```

The runtime chooses snapshot identities. The request cannot select devices, paths, filesystem UUIDs or snapshot IDs. The old root-only capture operation continues to refuse complete reservations. Older services refuse the new operation before intent through capability and strict request checks.

The source must still be the exact held reservation, prepared guest boot, machine and layout. Capture requires successful unforced exit and positive native inactivity. It checks native ownership of every volume and reads supported clean ext4 shutdown metadata through exclusive read-only descriptors. Every data filesystem must match its planned UUID and capacity. These checks do not mount, repair or format storage, and do not replace a filesystem scan or application consistency verification.

One transaction reserves the complete generation, all snapshot members and the capture certificate before snapshot effects. The existing snapshot owner records each physical GUID separately. Lost native replies and journal acknowledgements retain the same IDs and progress. The source remains fenced against commands, new boots and abandonment. Native observations and snapshot waits do not hold shared launch admission, so unrelated machines can stop.

The disk generation becomes ready before the capture acknowledgement. Capture then checks source contents against every snapshot and repeats the bound exit and clean-filesystem observations. Changed source contents or metadata prevent acknowledgement. A retry after lost publication reuses the ready generation; it does not replace snapshots. Passive capture and generation reads validate their retained ownership graph without native effects or repair.

The certificate contains the full prepared storage contract and ordered filesystem evidence. It has no root-checkpoint substitute. Seal ownership is immutable and separate from RAM suspension ownership. Standalone checkpoint replay, cloning, export and backup readers refuse it. Root-only base-candidate APIs also refuse it. Register the capture through the complete candidate route below.

## Register a candidate and create verification clones

Register the captured layout explicitly:

```sh
sw-machined host runtime prepare-base-generation CAPTURE_ID \
  --request-id REQUEST_ID --storage-layout-id SOURCE_LAYOUT_ID
sw-machined host runtime create-verification-clone CANDIDATE_ID \
  --request-id CLONE_REQUEST_ID --storage-layout-id SOURCE_LAYOUT_ID \
  --name verify-one --cpus 2 --memory-mib 2048 --disk-gib SOURCE_ROOT_GIB
```

The complete clone currently requires the captured root capacity exactly. CPU and RAM remain concrete requested limits. Repeat with a different request ID and name for the second clone. Root-only complete layouts and database/container layouts use the same owner.

The candidate retains the captured disk-generation ID, layout digest and snapshot-set digest. It has no substitute root checkpoint. Replay preserves that source, and metadata readers check its retained capture graph without native work. The legacy root request refuses a complete source; older services refuse complete requests before intent.

Typed candidate admission extends the existing complete-generation clone owner. Public standalone cloning cannot borrow that authority, including by replaying its exact request. One transaction defines the protected machine and reserves all destination IDs and source origins before allocation. Native ancestry records the candidate ID separately from the underlying snapshot-set ID. Both are checked during root allocation and recovery.

Every disk is cloned from its own checked snapshot. Before boot, all filesystem UUIDs and capacities must match the captured source. Two isolated boots then establish fresh machine and SSH identities, check native device serials and persistent mount accounting, and stop the clone. Lost allocation, identity or ready acknowledgements retain their original owner and resources. Completed replay performs no allocation or guest execution.

These clones remain protected after identity preparation. Ordinary boot, credential delivery and standalone use do not become authorised by a ready clone receipt. Legacy root-only verification requests refuse the complete variant. Prepare an explicit verification plan and use its storage-bound inspection below.

Explicit destruction cancels its own in-flight clone worker and waits for the final journal acknowledgement before reserving cleanup. Existing ownership-checked cleanup and snapshot dependency retention still apply. A retired request cannot recreate its old verification machine.

## Verify the candidate

For a full campaign, register the candidate, two independent ready verification clones and the explicitly expected source layout. Choose [the local gate](#the-local-gate) at this step if one boot of one clone is sufficient.

```sh
sw-machined host runtime prepare-base-verification CANDIDATE_ID \
  --request-id PLAN_REQUEST_ID --storage-layout-id SOURCE_LAYOUT_ID \
  --first-machine FIRST_MACHINE_ID --second-machine SECOND_MACHINE_ID
sw-machined host runtime start-verification-clone PLAN_ID FIRST_MACHINE_ID \
  --storage-layout-id SOURCE_LAYOUT_ID
sw-machined host runtime reserve-base-verification-boot PLAN_ID FIRST_MACHINE_ID \
  --request-id BOOT_REQUEST_ID --storage-layout-id SOURCE_LAYOUT_ID
sw-machined host runtime inspect-base-verification-boot BOOT_ID
```

Repeat for the second clone. The plan retains the actual complete candidate and both destination layout/filesystem sets. Candidate identity remains separate from the underlying disk generation. Root-only complete layouts follow the same path. Legacy root requests and older capabilities cannot acquire complete verification intent.

A deterministic plan/member request owns each isolated boot. Ordinary boot, credential delivery and standalone clone admission remain excluded. Guest activation must reach a checked running acknowledgement before start returns. Lost replies and manager restart reuse that exact attempt. `stop-verification-clone PLAN_ID MACHINE_ID --storage-layout-id SOURCE_LAYOUT_ID` stops the plan-owned attempt gracefully while retaining its verification fence.

Boot reservations retain current native serials, exact ordered volume identities, capacities, filesystem UUIDs and mount roles. Their storage fingerprint and source layout cannot be rebound. Passive readers check retained metadata without native effects. Before application inspection or probes, the runtime rechecks native ancestry and current device identities against the reservation.

The selected verifier includes an observational storage policy. Before application operations and after inspection/probe effects, it checks every declared virtio disk, serial, capacity and ext4 UUID. It requires the correct root, database and container mounts, rejects partitions, device holders, bind subdirectories and unaccounted persistent mounts, and checks persistent data fstab entries. The builder and verifier share the same storage-role profile. This grants no formatting or mount authority.

The existing SQL/Git/toolchain inspection and challenge receipts now bind the entire storage contract. An omitted disk, changed UUID/serial or different layout invalidates the receipt. The next persistence boot is inferred from the retained checked write and its positively inactive release; callers cannot choose a phase or provide a success claim. The existing cold probe then checks its predecessor on a different guest boot. Releasing a boot still grants no publication authority.

## Certify a full campaign

For a new complete plan, run the existing inspection/probe workflow on both verification clones. Stop and release each checked write boot, start its inferred persistence boot, reserve it with a new request ID, run the cold probe, then stop and release that boot. New complete probes use `complete-volumes-v1` and schema-2 receipts. Root-only complete layouts still check their one filesystem. Historical schema-1 SQL/Git receipts remain readable and cannot qualify a complete-volume campaign.

Once all four rounds have checked releases:

```sh
sw-machined host runtime certify-base-campaign PLAN_ID \
  --request-id CERTIFICATE_REQUEST_ID --storage-layout-id SOURCE_LAYOUT_ID
sw-machined host runtime base-campaigns
```

The request contains no success flag or supplied receipts. The runtime resolves the frozen complete source, both clone layouts, exact write/cold predecessors and releases. Each receipt must cover every native-bound volume. The two clones require independent volume identities and different guest boots; equal numeric PostgreSQL OIDs across copied clusters are allowed. Current source snapshots, storage selections and positive native inactivity are checked before initial acknowledgement. A changed selected layout refuses boot or certification.

The certificate and both member mappings commit atomically. They retain the source snapshot-set digest and hashes of the actual stored probe, boot, release, inspection and challenge records. Lost replies reuse the committed certificate. Completed replay and passive graph reads require no native effects. Source, request and member bindings are immutable; later component changes invalidate the retained graph.

After certification, release the plan's retention with `sw-machined host runtime abandon-base-verification PLAN_ID`. Then destroy its disposable verification machines through the normal checked runtime destruction API. An active plan deliberately retains its volumes. Abandoning the plan and destroying the clones preserve the certificate, original machine/layout records and all component receipts. Completed certification replay and passive reads still work after a registry reopen without the removed native devices. This cleanup does not release the sealed builder or publish an application base.

## The local gate

Registry schema 71 adds `local-base-gate`. A plan, its certificate and a publication made from it record a `gate`: `complete-campaign-v1` for the two-clone campaign above, or `local-gate-v1` for one clone booted once. A record without a gate predates schema 71 and is a complete campaign. Request the local gate with one clone and no second machine:

```sh
sw-machined host runtime prepare-base-verification CANDIDATE_ID --gate local-gate-v1 \
  --storage-layout-id SOURCE_LAYOUT_ID --first-machine CLONE_ID --request-id PLAN_REQUEST_ID
```

Run the write round only: start, reserve, inspect, probe, stop and release. The runtime refuses a second boot of the clone at step `phase`, and `certify-base-campaign` then records one member with a write probe and its release and no cold proof. Those members go to `base_local_gate_members`; triggers keep a certificate on its plan's gate and refuse a campaign member under a local certificate. The gate is immutable on every record. The local gate proves no cold persistence and no independence between clones. Use the complete campaign after a change to the layout, storage profile, kernel, clone recipe or identity recipe. A candidate sealed by a companion older than schema 71 refuses the one-clone challenge at the probe.

## Filesystem effects

The selected verifier commits a guest intent before touching the volume markers. It uses a unique `.sw-base-verification-PLAN_ID` directory at each declared filesystem root. The immutable payload binds the source challenge, write step, machine, layout and logical volume identity. Current native serials remain in the boot envelope and are excluded from the persistent payload because they may change on cold boot.

Corresponding clone filesystems use the same plan-specific directory name. A shared filesystem therefore encounters the peer's different marker and refuses ownership. The writer checks directory/file ownership, modes, device identity, links, exact bytes and publication scratch. It fsyncs each file and directory before returning the whole-layout receipt. No complete receipt is returned after a partial volume set.

Cold persistence never creates a missing marker or repairs ambiguous publication. A write retry can recover a complete, positively identified scratch/publication; partial or foreign bytes remain available for inspection. Marker mutations stay on disposable verification volumes until their existing ownership-checked destruction. The sealed source is untouched, and this protocol grants no arbitrary file deletion or SQL authority.

## Evidence and publication

Source tests cover Unix requests and SQLite journals, lost replies and restart recovery, isolated clone ownership, and guest mount and marker policies. Historical root receipts remain readable across the schema changes. The tests use declared guest and native effects to check the workflow and use private ext4 images or real filesystem writes for the relevant storage checks. They do not establish native KVM/ZFS qualification, live database or container independence, or fleet conversion.

A certified candidate is eligible for [application base publication](application-publication.md) only when it also carries the required image admission, public work and reusable-content evidence. The publication record retains the gate that was actually run.

# Complete builder capture

Registry schema 56 adds `complete-builder-capture`. It extends the existing capture owner with a complete disk-set variant after [complete builder preparation](complete-preparation.md).

After preparation, stop the bound builder gracefully and wait for checked native inactivity. Capture its retained layout explicitly:

```sh
sw host runtime capture-builder-seal RESERVATION_ID \
  --storage-layout-id LAYOUT_ID
```

The runtime chooses snapshot identities. The request cannot select devices, paths, filesystem UUIDs or snapshot IDs. The old root-only capture operation continues to refuse complete reservations. Older services refuse the new operation before intent through capability and strict request checks.

The source must still be the exact held reservation, prepared guest boot, machine and layout. Capture requires successful unforced exit and positive native inactivity. It checks native ownership of every volume and reads supported clean ext4 shutdown metadata through exclusive read-only descriptors. Every data filesystem must match its planned UUID and capacity. These checks do not mount, repair or format storage, and do not replace a filesystem scan or application consistency verification.

One transaction reserves the complete generation, all snapshot members and the capture certificate before snapshot effects. The existing snapshot owner records each physical GUID separately. Lost native replies and journal acknowledgements retain the same IDs and progress. The source remains fenced against commands, new boots and abandonment. Native observations and snapshot waits do not hold shared launch admission, so unrelated machines can stop.

The disk generation becomes ready before the capture acknowledgement. Capture then checks source contents against every snapshot and repeats the bound exit and clean-filesystem observations. Changed source contents or metadata prevent acknowledgement. A retry after lost publication reuses the ready generation; it does not replace snapshots. Passive capture and generation reads validate their retained ownership graph without native effects or repair.

The certificate contains the full prepared storage contract and ordered filesystem evidence. It has no root-checkpoint substitute. Seal ownership is immutable and separate from RAM suspension ownership. Standalone checkpoint replay, cloning, export and backup readers refuse it. Root-only base-candidate APIs also refuse it. Schema 57 adds [typed complete candidates and protected clones](complete-candidates.md). Their complete application verification and publication workflow remains unfinished.

Historical root captures, candidates and preparation bytes survive the schema upgrade, with a standalone schema-55 backup and foreign-key checks. Source verification uses real Unix/SQLite, transaction failures, lost replies and restart recovery with doubled VM, volume and snapshot effects. Native KVM/ZFS capture and real application qualification remain pending. The installed schema-43 service and reboot fixtures remain pinned; these source checks do not convert an existing VM.

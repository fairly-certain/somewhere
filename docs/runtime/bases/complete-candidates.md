# Complete base candidates and verification clones

Registry schema 57 adds `complete-base-candidates` after [complete capture](complete-capture.md). It retains the whole disk set as a candidate and creates independently owned protected verification clones. It does not publish an application base.

Register the captured layout explicitly:

```sh
sw host runtime prepare-base-generation CAPTURE_ID \
  --request-id REQUEST_ID --storage-layout-id SOURCE_LAYOUT_ID
sw host runtime create-verification-clone CANDIDATE_ID \
  --request-id CLONE_REQUEST_ID --storage-layout-id SOURCE_LAYOUT_ID \
  --name verify-one --cpus 2 --memory-mib 2048 --disk-gib SOURCE_ROOT_GIB
```

The complete clone currently requires the captured root capacity exactly. CPU and RAM remain concrete requested limits. Repeat with a different request ID and name for the second clone. Root-only complete layouts and database/container layouts use the same owner.

The candidate retains the captured disk-generation ID, layout digest and snapshot-set digest. It has no substitute root checkpoint. Replay preserves that source, and metadata readers check its retained capture graph without native work. The legacy root request refuses a complete source; older services refuse complete requests before intent.

Typed candidate admission extends the existing complete-generation clone owner. Public standalone cloning cannot borrow that authority, including by replaying its exact request. One transaction defines the protected machine and reserves all destination IDs and source origins before allocation. Native ancestry records the candidate ID separately from the underlying snapshot-set ID. Both are checked during root allocation and recovery.

Every disk is cloned from its own checked snapshot. Before boot, all filesystem UUIDs and capacities must match the captured source. Two isolated boots then establish fresh machine and SSH identities, check native device serials and persistent mount accounting, and stop the clone. Lost allocation, identity or ready acknowledgements retain their original owner and resources. Completed replay performs no allocation or guest execution.

These clones remain protected after identity preparation. Ordinary boot, credential delivery and standalone use do not become authorised by a ready clone receipt. Legacy root-only verification requests refuse the complete variant. Schema 58 adds [explicit complete verification plans and storage-bound inspection](complete-verification.md). Complete data independence/persistence campaigns, reusable-content and credential policy, and atomic expected-head publication remain required.

Explicit destruction cancels its own in-flight clone worker and waits for the final journal acknowledgement before reserving cleanup. Existing ownership-checked cleanup and snapshot dependency retention still apply. A retired request cannot recreate its old verification machine.

Source tests use real Unix/SQLite, lifecycle recovery and command contracts with doubled native allocation, VM and guest effects. They cover both complete layouts, authority isolation, independent disk/guest identities, interrupted acknowledgements and cleanup. They do not qualify actual KVM/ZFS cloning, real application data independence or publication. The installed schema-43 runtime and reboot fixtures remain pinned.

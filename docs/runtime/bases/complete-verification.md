# Complete-layout application verification

Registry schema 58 adds `complete-base-verification` after [complete candidates](complete-candidates.md). It extends the existing application inspection and probe owners with complete storage bindings and plan-owned isolated boots. It does not publish an application base or establish native/application qualification.

Prepare the candidate and its two independent ready verification clones first. Register the explicitly expected source layout:

```sh
sw host runtime prepare-base-verification CANDIDATE_ID \
  --request-id PLAN_REQUEST_ID --storage-layout-id SOURCE_LAYOUT_ID \
  --first-machine FIRST_MACHINE_ID --second-machine SECOND_MACHINE_ID
sw host runtime start-verification-clone PLAN_ID FIRST_MACHINE_ID \
  --storage-layout-id SOURCE_LAYOUT_ID
sw host runtime reserve-base-verification-boot PLAN_ID FIRST_MACHINE_ID \
  --request-id BOOT_REQUEST_ID --storage-layout-id SOURCE_LAYOUT_ID
sw host runtime inspect-base-verification-boot BOOT_ID
```

Repeat for the second clone. The plan retains the actual complete candidate and both destination layout/filesystem sets. Candidate identity remains separate from the underlying disk generation. Root-only complete layouts follow the same path. Legacy root requests and older capabilities cannot acquire complete verification intent.

A deterministic plan/member request owns each isolated boot. Ordinary boot, credential delivery and standalone clone admission remain excluded. Guest activation must reach a checked running acknowledgement before start returns. Lost replies and manager restart reuse that exact attempt. `stop-verification-clone PLAN_ID MACHINE_ID --storage-layout-id SOURCE_LAYOUT_ID` stops the plan-owned attempt gracefully while retaining its verification fence.

Boot reservations retain current native serials, exact ordered volume identities, capacities, filesystem UUIDs and mount roles. Their storage fingerprint and source layout cannot be rebound. Passive readers check retained metadata without native effects. Before application inspection or probes, the runtime rechecks native ancestry and current device identities against the reservation.

The selected verifier includes an observational storage policy. Before application operations and after inspection/probe effects, it checks every declared virtio disk, serial, capacity and ext4 UUID. It requires the correct root, database and container mounts, rejects partitions, device holders, bind subdirectories and unaccounted persistent mounts, and checks persistent data fstab entries. The builder and verifier share the same storage-role profile. This grants no formatting or mount authority.

The existing SQL/Git/toolchain inspection and challenge receipts now bind the entire storage contract. An omitted disk, changed UUID/serial or different layout invalidates the receipt. The next persistence boot is inferred from the retained checked write and its positively inactive release; callers cannot choose a phase or provide a success claim. The existing cold probe then checks its predecessor on a different guest boot. Releasing a boot still grants no publication authority.

Source tests use real Unix/SQLite/API owners, lost-acknowledgement/reopen recovery and executed guest policy with declared sysfs/blkid/mount observations. Prior application/write receipts and native VM/disk/identity effects are explicit test inputs. Inspection selection tests stop at actual binary selection. These are not actual SQL/Git execution, data independence or KVM/ZFS qualification. Schema 59 adds [complete-volume probes and campaign certificates](complete-campaigns.md). Actual cross-clone database/container independence and native campaign qualification, reusable-content/credential policy and expected-head publication still require their own proof. The installed schema-43 runtime and reboot fixtures remain pinned; no existing VM has been converted by this source work.

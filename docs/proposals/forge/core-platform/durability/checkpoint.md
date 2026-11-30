# Checkpoint: as built

Built on 9 November 2026 in the Rust kernel, the machines family, the fake provider, the
scenario world, `forged` and the gates' harness. This is the Checkpoint work package of M6 in the
delivery plan. The durability design
owns the concept, and the README owns the vocabulary. A checkpoint is an Operation,
its pause is the sub-Lease under the resource's owner, and a restore is a new incarnation. No
kernel noun was added.

The gate is: a checkpoint interrupted at any journal boundary leaves the last verified one valid,
and a restored daemon cannot write until exclusive ownership is established. Checkpoint export,
the copy that leaves the host over the portable archive, is a later package. It is one capability
that sits on this boundary.

## What was built

| Part | Where | State machine |
| --- | --- | --- |
| A capability declares `checkpoint`. Registration requires a reconcilable write with an owned Lease that neither releases nor adopts | `core/kernel/src/registry.rs` | — |
| The boundary. Before the capture begins, the kernel establishes it. The owner holds the resource, the checkpoint holds the sub-Lease, and nothing else the owner owns is in flight or ended unknown. Otherwise the checkpoint fails `FORGE_CHECKPOINT_BOUNDARY` before any effect | `core/kernel/src/checkpoint.rs`, `kernel.rs` (`execute`) | `Unestablished::{NoOwner, NotPaused, InFlight, Unknown, Composite}` |
| A live composite that names the resource refuses the checkpoint with `FORGE_CHECKPOINT_COMPOSITE`, naming the composite. Its next action is to wait for it or cancel it (F60) | `checkpoint.rs` (`establish`, `composite_on`), `reason.rs` | `Unestablished::Composite` |
| The seal. A checkpoint that succeeds writes `sealed` in its result entry, in the same transaction. The seal holds the resource, the cursor of the capture's `effect_begun` and the capture's identity | `checkpoint.rs`, `pipeline.rs` (`publish`), `entry.rs` | `Phase::{Pausing, Capturing, Sealed, Unsealed}` |
| The last sealed checkpoint per resource, folded from the seals in log order | `Kernel::checkpoints`, `Kernel::checkpoint` | — |
| Restore. `Kernel::restore` opens a copy of a store as a new incarnation: a new daemon identity, the next epoch, every Lease re-issued, and the transfer `kernel.daemon.restore.v1` waiting on `establish:<daemon>` | `core/kernel/src/restore.rs`, `kernel.rs`, `lease.rs` (`reissue`) | `Authority::{Exclusive, Transferring}`; `Incarnate::{Continue, Restore}` |
| A person's `kernel.daemon.establish.v1`, with evidence, settles the transfer. Then every open write of the copy recovers as interrupted | `restore.rs`, `intent.rs`, `policy/operation-intents.yaml`, `describe.rs` | — |
| The reconciliation the establishment owes is journalled with it: a `resume` entry on every open write, in the transaction that settles the transfer. A reopen recovers each one as interrupted until its write begins, a lookup answers or it ends (F59) | `restore.rs` (`step`, `Recovery`), `kernel.rs` (`begin`), `operation.rs` (`fold`) | `Recovery::{Settled, Owed}`; the fold's `EffectStart::{Not, Resumed, Begun}` |
| The store's lineage. Earlier incarnations' own Operations stay the daemon's own, so their owners keep stepping. Their reads and schedules end at the restore | `kernel.rs` (`Core::lineage`, `Core::own`), `lifetime.rs`, `generations.rs` | — |
| `machine.checkpoint.v1`, through `Lifecycle::transition` with `Action::CHECKPOINT`, the path that start and stop take | `families/family-machines`, `core/compute` | — |
| The fake captures a stopped machine, records the capture in its truth ledger and answers `capture-<n>`. It refuses a live machine | `providers/provider-fake` | — |
| `forged --restore` and `driver::restore`. The transport maps the establish Intent | `daemon/forged`, `core/core`, `daemon/transport` | — |

### Phases of the checkpoint boundary

`Phase` is read from a checkpoint's record and journal:

- `Pausing` is accepted, with the capture not begun. The checkpoint waits for or holds the
  sub-Lease, so no other owned write on the resource begins. A checkpoint refuses a held
  sub-Lease with `lease-held` rather than wait behind it.
- `Pausing` changes to `Capturing { boundary }` when the boundary is established and the
  capture's `effect_begun` commits. That entry's cursor is the boundary. Every entry about the
  resource before it is covered, and no owned write appends after it until the checkpoint
  settles.
- `Capturing` changes to `Sealed(seal)` when the capture succeeds. The seal and the success are
  one transaction, so no crash falls between them.
- `Capturing` changes to `Unsealed` when the capture fails or its outcome stays unknown.
  `Pausing` changes to `Unsealed` when the boundary is refused or the checkpoint is cancelled.
- After a process loss, `Capturing` stays `Capturing`. The kernel asks the provider about the
  same attempt. An absence runs the capture again from a new `effect_begun`, and the boundary
  moves with it.

### A composite between its stages

Built on 10 November 2026 for finding F60, by the owner's decision to refuse and name the
composite. The boundary refuses a checkpoint while a composite that has not settled names
the checkpoint's resource, unless that composite is the checkpoint's own ancestor. A
composite names the resource as the resource fold does, from its owned Lease or its
declared resource member, or through any Lease it declares. The machines family's
lifecycles are handed a machine's bare name and hold their workflow Lease on the name the
instance qualifies, so the resource member alone missed them: a checkpoint between two
stages of a create on `int-1` sealed while the owner held `test/int-1`. That is F44's kind
of mismatch, and `checkpoint_composite.rs` in the machines family proves the refusal on the
real create, provision and refresh, by both names. The refusal is `FORGE_CHECKPOINT_COMPOSITE`, its message names
the composite, and its next action is to wait for it or cancel it with
`kernel.operation.cancel.v1`, then checkpoint again with a new key.

The check runs where the rest of the boundary does: at Execute, in the transaction that
appends the capture's `effect_begun`. No composite can be accepted between the check and
the capture, and a composite accepted after it meets the checkpoint's sub-Lease at its
first machine stage.

### The restore's ownership transfer

`Authority` is read from the log, so a crash never establishes ownership:

- An open of a store with no live transfer is `Exclusive`.
- `Kernel::restore` accepts the transfer, so the daemon is `Transferring { from, transfer }`. In
  that state it admits no new Intent. A retry of an admitted key is answered as before. It
  accepts no delivery except the establishment and the lifetime's give-way. It appends no wake
  and runs no expiry sweep, effect, recovery or schedule. Its Views read as normal.
- A reopen while the transfer is live stays `Transferring` under the restored identity.
- The person's establishment wakes the transfer, which settles `succeeded`. The daemon is then
  `Exclusive`, and every open write the copy holds is treated as interrupted. A reconcilable
  write asks its provider first. A non-replayable write ends unknown and keeps its resources. An
  idempotent write runs again.
- The transaction that settles the transfer also appends a `resume` entry to every open write
  of the copy, at the write's current restart count. The entry is the journalled obligation.
  `Recovery` reads it from the write's journal:
  - `Settled` changes to `Owed` when the `resume` is appended.
  - `Owed` changes to `Settled` when the write's `effect_begun`, a `receipt` or its `result`
    follows it.
  - A reopen recovers every `Owed` write as interrupted, as it does a write whose effect is
    open. A cancel of an `Owed` reconcilable write waits for its lookup.
- A write that never began in the copy has no `effect_begun` to answer. The fold accepts a
  lookup's receipt after its `resume` (`EffectStart::Resumed`), and a pending answer is asked
  again rather than run.

### The identity through a power loss

Built on 10 November 2026. The store names a daemon's identity, and the identity file beside it
is a copy. A restore leaves a durable marker until its first commit is on the disk, so a power
loss in between cannot let a plain start open the copy as an established daemon.

- **The store first.** Every epoch's row in `epochs` names its daemon. A continuing open takes its
  identity from the store's last epoch, whatever `forged.id` says. `Identity::{Stored, New}`
  names the two cases. A new store, a store renamed aside and a restore take a new identity.
- **The file second.** `forged.id` is written after the epoch's transaction commits, through
  `forge_store::durable::replace`: a temporary sibling, synced, renamed over the file, and the
  folder synced. It is rewritten only when it differs from the store.
- **One without the other.** A store with an epoch and no file, or a stale file, opens under the
  store's identity and writes the file again. A file with no epoch in the store, which a power
  loss before the first epoch's commit leaves, is not read. The open takes a new identity, as an
  empty store always did.
- **The restore's marker.** `Kernel::restore` writes `forged.restoring`, naming the daemon it
  restores from, durably before its first transaction. The marker is removed durably once that
  transaction has committed and the identity file is written. A plain `Kernel::open` that finds
  the marker while the store's last epoch is still the daemon it names carries the restore on
  (`Incarnate::Restore`), so it opens `Restored { from }`, under a new identity, waiting on the
  establishment. A marker whose restore epoch is already in the store is stale and is removed.
- **`forged --restore-from` marks what it places.** `place_export` copies the export's store
  snapshot, syncs it, and then writes the marker with `forge_kernel::mark_restore`, which also
  syncs the folder. A daemon that dies between placing the snapshot and the restore's first
  commit starts again as a restore, plain start or not, never as the daemon the export came
  from. `a_marked_copy_opens_as_a_restore_on_a_plain_start` cuts the power right after the mark.
- **The store rule from the cut.** A store opened `Kept` or `Converted` (F81) is the same store,
  so it takes its identity from its last epoch exactly as `Existing` does, and a marker on it
  carries a restore on in the same way.
- **What `inspect` reads.** `forge_kernel::inspect` takes the daemon from the store's last epoch
  too, and from the file only for a store with no epoch.

The hole the restore closes was real. Before this change `Kernel::begin` wrote the new identity
to `forged.id` before the restore's first transaction. A crash or a power loss between the two
left the copy with its source daemon's last epoch and no transfer. The init system's next start
is a plain open, not `forged --restore`, and it opened the copy `Exclusive` under the file's new
identity, or under yet another one if the power loss took the unsynced file. Nothing was
established and no person was asked.

`core/kernel/tests/identity.rs` proves both under the power-loss model of
[storage loss](storage-loss.md). The store's durable writes report their syncs to the model, so
the identity file and the marker are held to what was synced as well as SQLite's files. Before
the change three of its four tests failed:

```text
the_identity_survives_a_power_loss_after_the_first_epoch:
  the daemon keeps the identity its store's epoch names
  left: dmn_01M72N8MG0N8Z4R7CBP4ACHFGZ
 right: dmn_01M72N8MG0D55FJT0TCK9K0631
the_store_names_the_identity_and_the_file_follows_it:
  left: dmn_01M6FYH37WM416B4G08RYAJBBG
 right: dmn_01M72N8MG0D55FJT0TCK9K0631
a_restore_cut_before_its_first_commit_resumes_as_a_restore_on_a_plain_start:
  the plain start carries on the restore
  left: Existing
 right: Restored { from: dmn_01M72N8MG0D55FJT0TCK9K0631 }
```

The first lost the unsynced identity file to the power loss and took a new identity over a store
that already had one. The second let a stale file override the store. The third cut the power
before the restore's first commit's sync and then started the daemon plainly, and it opened as
an established daemon. All four pass now. The restore test cuts at the first WAL sync the
restore makes, found by a dry run on another copy.

### The fence by owner

F58, as built on 10 November 2026:

- **The kernel shows every effect its daemon.** `EffectCall::daemon` and
  `OperationContext::daemon` carry a `DaemonIdentity`: this daemon's identity, and the earlier
  identities its store ran under, which a person's establishment of a restore made its own. It
  is not journalled, so the record catalogue does not move. A restored daemon has a new
  identity, and its store's lineage names the original as an earlier one.
- **The Docker kind labels what it makes** with the daemon that made it
  (`dev.fairlycertain.somewhere.daemon`) and refuses a write to a machine another daemon owns,
  `FORGE_PROVIDER_OWNER_CONFLICT`, before any change. A machine made before the fence carries
  no daemon, and any daemon of the instance may write it until one adopts it.
- **An adoption moves the owner.** The engine cannot change a container's labels, so
  `machine.adopt.v1` calls `Lifecycle::adopt`, and the Docker kind records the new owner in a
  volume beside the machine. The newest record wins.
- **An establishment moves the owner without a record.** The restored daemon owns what its
  store's earlier identities made. Its first write to an instance revokes each of them in a
  volume, and from then on a write by a revoked daemon is refused
  `FORGE_PROVIDER_OWNER_REVOKED`. Until that first write nothing on the engine says the
  original was replaced, so the original's writes still land: old access is rejected only where
  it is revoked. The restored daemon writes nothing before the establishment, since the kernel
  runs no effect while the transfer is live.
- **Shown by** `a_second_daemon_is_refused_a_held_machine_until_it_adopts_it` and
  `a_restored_daemon_revokes_the_original_with_its_first_write` over the fake engine, and by
  the restore test, which checks the identity a restored daemon presents.

### The fence on the live engine

Finished on the real engine on 10 November 2026 (unit L2):

- **Volumes are held to the safety rule.** A volume is read or removed only when its labels
  name the instance and its name is the one the instance gives it (`VolumeRole::{OwnerRecord,
  Revocation}`), whatever the engine's label filter returned. Before this, the removal after an
  adoption or a delete took any volume whose resource label matched, another instance's
  included: the planted version of that rule fails
  `a_volume_the_instance_does_not_own_is_never_read_or_removed`.
- **The engine's volume answers are recorded** under `testdata/engine/volume-*.json`. It
  answers 201 to a create of a volume that exists and keeps that volume's own labels, as the
  documentation says. It dates a volume to the second in the host's offset, such as
  `2026-11-10T22:55:51+01:00`, so two records made in one second carry one date and a string
  sort is wrong across a change of offset.
- **An owner record names its container**, by label and in its name
  (`<prefix><name>.owner.<daemon>.<container>`). A record a delete left behind names a
  container that is gone and counts for nothing, so a machine made again under the same name
  inherits no owner. Records are compared as instants. Two from one second contest the
  machine: every write is refused `FORGE_PROVIDER_OWNER_CONFLICT` until a daemon adopts it
  again, and an adoption fails unless it removes the older records.
- **Two live daemons.** `TestTheDockerKindFencesByOwnerAcrossDaemonsLive`, run by
  `live-docker-kill`, runs a second `forged-harness` with its own store against a machine the
  first made: its start is refused `FORGE_PROVIDER_OWNER_CONFLICT` with the container's status
  and start and finish instants unchanged, it adopts the machine and starts it, and the first
  daemon's stop is then refused. A daemon restored from the first one's export with
  `--restore-from` and established by a person stops the original's machine, the
  `revoked.<daemon>` volume appears, and the original's next start is refused
  `FORGE_PROVIDER_OWNER_REVOKED` with the container unchanged. `the_fence_by_owner_holds_on_the_live_engine`
  does the same through the crate's own live tests. Every live gate and test now removes the
  volumes it made and counts them in what is left.

**The window between establishment and the first write.** The live row shows it: after a person
established the restored daemon, the original's start still succeeded, because nothing on the
engine named it replaced until the restored daemon wrote. It is left open and documented, not
closed, for these reasons:

- Closing it needs the establishment itself to reach every instance, and the establishment is
  the kernel's transfer Operation, which runs no provider effect. The design that would close
  it: a family capability that revokes the earlier identities on one instance, an idempotent
  write through a new `Lifecycle::revoke` whose default does nothing, dispatched by the
  kernel as a background child per instance once the transfer settles. That is a kernel change
  and a new provider trait method, so it is reported, not built.
- Until then the window ends at the restored daemon's first write to the instance, and a person
  who established a restore can end it at once with any write there, such as adopting a
  machine. The establishment's evidence already asserts the original is stopped, so a write
  that lands in the window is a write the person said could not happen.

## Kernel data for the Ownership ledger

The ledger View folds the last sealed checkpoint from these. It does not read the capture:

- `Kernel::checkpoints()` and `Kernel::checkpoint(resource)` answer `checkpoint::Sealed` with these
  members:
  - `resource`: as its owner names it.
  - `checkpoint`: the checkpoint Operation, which is its identity.
  - `key`.
  - `boundary`: the `Cursor` `authority:epoch:seq` its capture began at, under the authority
    that sealed it.
  - `at`: when the result was recorded.
  - `capture`: the provider's answer.
- The journal form is `ResultRecorded::sealed`, `checkpoint::Seal { resource, boundary,
  capture }`. A fold over entries reads it from a `result` entry. The Operation View's `result`
  carries it too.
- `checkpoint::Phase::of(record, journal)` says where one checkpoint stands.

## Design claims that failed in practice

- **"The pause is an exclusive sub-Lease"** did not cover a composite between its
  stages. A create, provision or refresh takes the machine's sub-Lease only inside each
  machine stage and holds the workflow Lease meanwhile, so a checkpoint could take the
  sub-Lease during a rebuild and capture the machine half-built. S22 showed it sealing
  there. The boundary now refuses while a live composite names the machine (F60).
- **"The pause is an exclusive sub-Lease, … no separate pause mechanism is built."** The sub-Lease
  pauses owned writes. It does not settle in-flight effects on its own. An owned write that ends
  unknown gives up its sub-Lease, and only its owner keeps the resource. A checkpoint would then
  take the sub-Lease and capture a machine whose last write nobody can account for. The boundary
  is therefore an explicit check at Execute (decision 26).
- **"Seals the journal cursor it covers."** No separate seal entry was needed. The cursor is the
  capture's own `effect_begun`, and the seal is a member of the result entry (decision 25).
- **"Pins the artifacts the manifest references."** The kernel pins its own record. The last
  sealed checkpoint's result is kept in full, and compaction never deletes it, because it touches
  only `latest_only` recurring reads. The capture lives in the runtime, which keeps no pin
  (F57).
- **"A restore … fences the old owner."** In the kernel this means three things: every Lease the
  copy held takes a new fence, the restored daemon writes nothing until a person's evidence
  establishes exclusive ownership, and it has a new identity. No fence counter can fence another
  host. A provider was never shown the daemon identity, so no runtime could refuse the old owner
  (F58). Since 10 November it is shown, and the Docker kind fences by it ([the fence by
  owner](#the-fence-by-owner)). The Firecracker and Apple kinds wait on their runtime
  (runtime requests).
- **"Preserve Operation and environment identities"** under a new daemon identity left the old
  identity's own Operations orphaned. An owner accepted by the old daemon was no longer the
  daemon's own, so it would never step on release. The store's lineage of identities keeps them
  (decision 30).
- **The checkpoints, grants and pools plan's Leases column says "workflow owner on the source".**
  Since O4, a machine write acts under the machine's owner. The checkpoint's Lease is the owned
  sub-Lease.
- **"Once ownership is established, every open write of the copy is recovered as interrupted"
  (decision 31).** The establishment marked the open writes interrupted in memory only. A
  crash after the transfer settled and before a write was looked up lost the mark, and a write
  that never began in the copy then ran under its original attempt with no lookup. S18 showed
  a second stop on a provider that lists and forgets attempts. The establishment now journals
  a `resume` on each open write in its own transaction (F59).
- **"Even for an Operation with no `effect_begun` in the copy"** (decision 31) did not work
  even without a crash. The lookup's receipt was the journal's first answer with no
  `effect_begun` before it, so the write's journal no longer folded and the Operation could no
  longer be read. A pending answer would also have run the write while the provider said it
  was in progress. The fold now accepts a lookup's answer after a `resume`, and the step asks
  again after a pending answer.
- **"The daemon identity is written to `forged.id`"** (rust-workspace.md, R1 commit 9) read as if
  the file were the identity. The store already recorded it in every epoch, and the file, written
  first and never synced, could disagree with the store after a power loss. The store is now the
  identity and the file its durable copy.
- **"A crash never establishes ownership"** held for the log, but not for the plain start after a
  restore whose first commit was lost. The marker closes it.
- **"The capture is the runtime's disk generation."** Forge cannot call it for a ticket machine
  yet. `POST /v1/machines/{id}/disk-generations` needs a storage layout ID that Forge does not
  hold, and `root-checkpoints` covers the root disk only. The Firecracker and Apple instances
  refuse `checkpoint` before any effect (F56).

## Decisions

Numbered after the unattended recovery package's 20 to 24.

25. **The seal is the capture's `effect_begun` cursor, written in the result entry.** Taken on
    9 November 2026. The sub-Lease keeps every other owned write out between that entry and the
    result, so the cursor is exactly the boundary. Writing the seal with the success makes the
    seal and the success one transaction. The entries Generation moves with the `sealed` member.
26. **The boundary is an explicit check at Execute, not the sub-Lease alone.** Taken on
    9 November 2026. The check refuses a checkpoint whose owner owns an unknown or in-flight
    write, before any effect, with `FORGE_CHECKPOINT_BOUNDARY`. The refusal names the Operation.
    A complete checkpoint is refused rather than weakened.
27. **A checkpoint is a reconcilable write with an owned Lease that neither releases nor adopts
    its resource.** Taken on 9 November 2026. An interrupted capture is looked up by its attempt,
    as "reconcile an interrupted publication by its checkpoint identity" asks. Registration
    refuses any other shape.
28. **The pin is the last seal per resource.** Taken on 9 November 2026. A newer seal supersedes
    the last. A failed, cancelled, refused or unknown checkpoint never does, so the last
    verified one stays valid. Earlier seals stay in the log, and the runtime's retention of
    their captures is F57.
29. **A restore is a new incarnation that writes nothing until a person establishes its
    exclusive ownership.** Taken on 9 November 2026. It has a new daemon identity and the next
    epoch, and every Lease takes its resource's next fence. The person's evidence establishes
    ownership, because local locking cannot fence another host. `--restore` is passed once, for
    the copy's first start. A later start reads the transfer from the log.
30. **A store's own Operations are those of every identity its epochs ran under.** Taken on
    9 November 2026. An owner accepted before the restore keeps holding and stepping, and
    re-pins each epoch. The earlier incarnations' recurring reads, heartbeat, compaction and any
    transfer they left live end at the restore. The new incarnation runs its own.
31. **Once ownership is established, every open write of the copy is recovered as
    interrupted.** Taken on 9 November 2026. A backup can predate effects the original made after
    it, even for an Operation with no `effect_begun` in the copy. Since F59 the establishing
    transaction journals this as a `resume` entry on each open write, so a crash before the
    lookup cannot lose it.
32. **`machine.checkpoint.v1` is declared on every instance with a lifecycle.** Taken on
    9 November 2026. An instance that cannot capture refuses the action before any effect.
    Narrowing an instance's capabilities by its runtime's features belongs to the
    [checkpoints, grants and pools plan's](../checkpoints-grants-pools.md)
    registry refresh.

## Interface changes and what each moves

The contract stays at version 7. Its changes are additive text: the result's `sealed`, the
Entry description and the establish Intent. The entries Generation moves, so an installed store
is renamed aside at the next start, as after O1, O3 and O4.

| Change | What it moves |
| --- | --- |
| `CapabilityDecl::checkpoint`, `checkpoint::{Seal, Sealed, Phase, Unestablished}`, `ResultRecorded::sealed`, `FORGE_CHECKPOINT_BOUNDARY`, `Kernel::{checkpoints, checkpoint}` | The gate's first half. The interrupted-checkpoint kernel test's 5 kill points, and the sweep's floor from 827 to 903 distinct boundaries with S17. The Ownership ledger's checkpoint age reads `Kernel::checkpoints` |
| `Kernel::restore`, `Opened::Restored`, `Recovery::transfer`, `restore::Authority`, `LeaseTable::reissue`, `kernel.daemon.restore.v1`, `kernel.daemon.establish.v1`, `FORGE_RESTORE_UNESTABLISHED`, `FORGE_RESTORE_UNREADABLE` | The gate's second half. The kernel's restore tests and the restore gate on the harness |
| `Core::lineage` | `accepted_work_has_one_owner` and `unknown_retains_ownership` after a restore: the restored copy's owners still step |
| `Action::CHECKPOINT`, `machine.checkpoint.v1`, the fake's capture | The capability that the export, revert, fork and pool reset build on. The family's test and S17 |
| `driver::restore`, `forged --restore`, the transport's establish mapping, `Options.RestoreFrom` | Restore entry through the daemon and the scratch harness, which the restore gate drives |
| The scenario vocabulary `checkpoint: {resource, sealed}` and the gate `M<n>` | S17's expectations |
| F59: `restore::Recovery`, the `resume` the establishment journals, the fold's `EffectStart`, a pending answer asked again for a write that never began, and a cancel that waits on an owed lookup. No record type or member was added, so the record catalogue's Generation does not move | S18 and its sweep, and `an_open_write_that_never_began_in_the_copy_is_looked_up_after_a_crash_that_follows_the_establishment` (kernel). The sweep's floor from 903 to 935 distinct boundaries |
| The scenario vocabulary `daemons[].attempts`, `copy_store`, `restore` and `establish` | S18's steps |

## The gate

| Done when | Shown by |
| --- | --- |
| A checkpoint interrupted at any journal boundary leaves the last verified one valid | `a_checkpoint_interrupted_at_every_kill_point_leaves_the_last_sealed_one_valid` (kernel). A second checkpoint is killed after each of its 5 committed transactions in turn. After each restart the last seal is the first checkpoint, or the second once its result committed. Recovery then seals the second at its last `effect_begun`, with one result and no capture beyond its proven absences. S17 checks the last seal through a runtime outage and a kill with the capture in flight. The sweep kills at S17's 76 distinct boundaries in 30 kill points with the thirteen invariants and no failure. `a_failed_checkpoint_leaves_the_last_sealed_one` and `the_boundary_refuses_a_checkpoint_while_its_owner_holds_an_unknown_write` cover the other unsealed endings |
| A restored daemon cannot write until exclusive ownership is established | `a_restored_daemon_writes_nothing_until_a_person_establishes_its_ownership` (kernel). The copy opens `Restored { from }` under a new identity at the next epoch. Its owner Lease takes a fence past every fence the copy held. A new Intent and a cancel are refused `FORGE_RESTORE_UNESTABLISHED` with nothing recorded. Steps dispatch nothing, and a reopen stays read-only. An establishment without evidence is refused. After the establishment, a wake runs under the same owner on a later fence. `an_open_write_in_the_copy_is_looked_up_before_it_runs_again` and `a_restore_refuses_a_copy_it_cannot_read_and_changes_nothing` complete it. On the scratch harness, `TestARestoredDaemonCannotWriteUntilItsOwnershipIsEstablished` seals a checkpoint on one `forged-harness`, restores its store on a second with `--restore`, and checks the new identity and the copied seal. It sees every write refused across a restart until the establishment, then a start under the checkpoint's owner |
| A checkpoint never captures a machine between a composite's stages (F60) | S22: a refresh stops the machine and rebuilds it for thirty minutes, and a checkpoint during the rebuild is refused with `FORGE_CHECKPOINT_COMPOSITE` and captures nothing. After the refresh settles and the machine stops, a checkpoint seals. Before the change the first checkpoint sealed, with one capture in the truth ledger. `a_checkpoint_between_a_composites_stages_is_refused_naming_it` (kernel) checks that the refusal names the composite. Both sweeps run S22 |
| A crash after the establishment cannot lose the lookup it owes (F59) | S18: the copy is taken once a stop is accepted and before it begins, the original runs the stop, the copy is restored and established, and the daemon is killed once the transfer's result commits. The provider lists and forgets attempts, and the truth ledger shows one stop. The sweep kills at S18's 32 distinct boundaries in 7 kill points with no failure. Before the fix the file failed `no_second_effect_without_absence` with two stops after no proven absence |
| `machine.checkpoint.v1` delivered through the lifecycle | `a_checkpoint_of_a_stopped_machine_seals_and_a_running_one_is_refused` (family, through core's driver). The family's interrupted history replays under `contract-check` |

Gates run, all passing: `make -C cli rust forged-rust contract-check rust-contract-check
contract-kotlin skills-check lint doc-links spellcheck p7-quick`. The sweep reported 903
distinct boundaries in 361 kill points over 16 files with no failure. The Go gates passed against
`forged-harness`, the restore gate among them. `p7-quick` ran because the serve path's open
changed. The Swift comments were written by hand to the generator's pattern and not compiled.
Run `make -C clients/macos generate` on the Mac.

## Findings

F56 to F61 are in the [findings register](../findings.md#durability-m6).

## What's next

1. The runtime owner answers F56 and F57. The Firecracker instance then captures through
   `Lifecycle::transition` and reconciles by request ID, as its start does.
2. The Ownership ledger shows each resource's last seal from `Kernel::checkpoints`, with its
   age.
3. Checkpoint export: one capability over the portable archive, writing a consistent SQLite
   snapshot of the store taken under the boundary, the capture and a sealed manifest to a local
   directory. Restore from that directory goes through `forged --restore` (F61).
4. Install once on both hosts. The entries Generation moved.

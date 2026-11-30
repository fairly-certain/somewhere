# Storage loss: as built

Built on 10 November 2026 for finding F80, part of M6 in the delivery plan. The
crash sweep now has a second fault kind: the killed daemon's host loses power, and its store
keeps only what SQLite synced. The power goes at three kinds of place. At every journal
boundary, 1,186 boundaries in 451 kill points over the 22 files S1 to S4 and S6 to S23. Inside
commits and checkpoints, before a chosen store write or sync, 1,371 cut points out of 15,582
store calls, where 15,013 unsynced writes were lost on the correct store. And between a
checkpoint export's file writes, 18 cut points over S23 (F156). (Up to S22 the figures were
1,114 boundaries and 1,303 cut points of 14,921 calls, and on the 16 files up to S17, 903
boundaries, 890 cut points of 11,307 calls and 10,954 writes lost.) Every invariant,
`acknowledged_record_survives`, `a_key_is_answered_with_one_operation` and
`export_reported_done_verifies` hold at all of them. Two planted missing syncs fail the
power-loss sweeps, and the same plants pass the crash sweep.

S24 joined both sweeps on 19 November 2026 (`b5a6bfed5`), so they now run over 23 files. The
figures on this page are those of the 22 files, and the scorecard holds them as floors. The
faults this model leaves out are in the
observability, fuzz and performance plan, phase 3 item 4.

The failure campaign row "Disposable test storage loses power or drops unflushed writes" asks
two things. It asks to qualify acknowledged record survival apart from process termination, and
to state which storage failures the test covers. This page answers both.

## The main result

| Measure | Value |
| --- | --- |
| Fault kinds the sweep covers | Process kill, and power loss that drops unsynced writes |
| Power losses at journal boundaries, 22 files | 1,186 distinct boundaries in 451 kill points, 0 failures, 0 unsynced writes lost |
| Power cuts inside commits and checkpoints, 22 files | 1,371 cut points of 15,582 store calls, 0 failures, 15,013 unsynced writes lost |
| Power cuts between a checkpoint export's file writes, S23 | 18 cut points of 18 export events, 0 failures, 36 names and contents put back |
| The same cuts at syncs with a seeded subset kept, seeds 1 to 3 over S1, S2 and S16 | 333 cut points, 0 failures, 1,933 unsynced writes lost |
| Power losses after which the store recovered from a WAL | 450 of the 451 kill points |
| Run time, debug build, on this Linux host under other agents' load | The test binary's six tests together 144.9 s on 11 November 2026, the cut points 67.0 s with one thread per file, the export cuts 20.5 s and the planted capture's proof about 70 s beside them. The crash sweep's own test took 102.6 s. Up to S22 the four tests took 163.5 s on a busier host |
| Planted unsynced `Full` commits, power-loss sweep over S1 | Fails at 3 of 6 kill points, naming `acknowledged_record_survives` |
| The same plant, crash sweep over S1 | Passes at all 6 kill points |
| Planted unsynced export capture (F161), power-loss sweep, cuts inside commits and export cuts over S23 | Fail at 17 of 24 kill points, 48 of 68 cut points and 8 of 16 export cut points, naming `export_reported_done_verifies` |
| The same plant, crash sweep over S23 | Passes at all 24 kill points |

A power loss at a journal boundary loses nothing on a correct store. Every boundary follows a
committed transaction, the kernel commits only under `synchronous=FULL`, and SQLite syncs the WAL
at every `FULL` commit and the database file at every checkpoint. Nothing is waiting in the page
cache when the power goes. So the journal-boundary sweep proves only that a missing sync would be
seen. The cut points prove the rest: there the power goes while SQLite has written and not yet
synced, and the store loses real writes.

## The mechanism

The mechanism is an SQLite VFS in a test-only crate, `forge-power-loss` (`testing/power-loss`).

- **It wraps the default VFS.** `install` registers the VFS as the process's default, so the
  store needs no change to use it. Every call goes through to SQLite's own `unix` VFS. The
  wrapper copies the `unix` VFS and replaces `xOpen`, `xDelete`, the file size and the name. The
  other `unix` methods ignore their VFS argument in the bundled SQLite 3.54.1, so the copy calls
  them unchanged.
- **It records changes per file.** For the database, the WAL and a rollback journal under an
  enrolled folder, it records every `xWrite` and `xTruncate` that succeeded. A successful
  `xSync` moves everything recorded so far into the file's durable image. A temporary file and
  any file outside an enrolled folder pass straight through.
- **It numbers every changing call.** Each write, truncate and sync on a followed file gets the
  next number in its folder's log (`calls`). `arm(folder, n)` cuts the power before call `n`.
  That call fails with SQLite's own I/O error code, and so does every later write, truncate or
  sync on the same store, as a process that lost its host never makes them. `CutAt` says whether
  an armed cut is `Unarmed`, `Armed` or `Fired`.
- **A power loss has two steps.** `cut`, or a numbered cut firing, happens before the dying
  process's connection closes. From then on nothing that process writes, syncs or deletes
  reaches the model. This matters because closing a connection runs SQLite's last checkpoint and
  deletes the WAL, which a real power loss never allows. After every connection has closed,
  `restore` writes the durable image back to each file and removes the `-shm` index, which
  SQLite rebuilds.
- **Two kinds of loss.** `Loss::Unsynced` drops every change since a file's last sync.
  `Loss::Reordered { seed }` keeps a seeded subset of those changes, each whole or not at all, as
  a disk that writes its cache back out of order would.
- **It records what each sync asked for.** `syncs` reports how many requests were
  `SQLITE_SYNC_NORMAL`, `SQLITE_SYNC_FULL` and `SQLITE_SYNC_DATAONLY` on a file.
- **It follows the folder's names and the store's own files.** A restore also puts back the
  store's names in its folder, every name that begins with the database's name up to its first
  dot: names created or renamed since the folder's last sync vanish or move back. The model
  learns of a folder sync from SQLite's `unix` VFS, which syncs the folder on the first sync of a
  WAL or journal it opened with `SQLITE_OPEN_CREATE` (`DirSync::Sqlite`), and from the store's
  `durable` writes, which report each file sync, rename and folder sync through
  `forge_store::faults::observe`. `enroll_with(folder, DirSync::Ignored)` stands for a VFS that
  never syncs a folder.

I chose a VFS over copying files at each sync from outside SQLite. Only the VFS sees when SQLite
really syncs. A model outside SQLite would have to assume when the syncs happen, so it could not
catch a missing sync, which is the bug F80 is about.

### Wiring into the sweep

- `Scenario::sweep_under(dir, plant, fault)` runs the crash sweep with `Fault::ProcessKill` or
  `Fault::PowerLoss(loss)`. `Scenario::sweep` is the process kill, as before.
- Under power loss, each run enrolls its folder before the world opens any store. A kill the
  sweep fires goes through `World::stop`, which cuts the killed daemon's store, drops the kernel,
  and restores the store. The init system then restarts the daemon over what is left, as after a
  process kill. A kill a scenario file plans stays a process kill.
- `Scenario::sweep_cuts(dir, plant, loss, choose)` runs the cut points. A counting run numbers
  every changing store call. `choose` picks the calls to cut before, and each runs once with
  the cut armed there. When a kernel call or a daemon's start returns and its store is cut, the
  world treats the daemon as dead at the cut. Nothing the call answered leaves it, and the
  daemon is stopped and its store restored. A cut that falls outside a kernel call, such as in
  the write a newer build makes into a stopped daemon's store (S10), is restored before the step
  is retried.
- `cut_points` chooses, per store: every sync, every call on a rollback journal (made while a
  new store is created), every truncate, the first database write of each checkpoint, and the
  first WAL write after a checkpoint. A write in the middle of a commit's frames is not chosen.
  The cut before that commit's sync loses those frames and more, and the reordered loss keeps any
  subset of them. Cutting before all 11,307 calls would take about 45 minutes at the measured
  rate, against 47.5 seconds for the 890 chosen.
- Every run is the same as its counting run up to its cut. The sweep counts a chosen call that a
  run never reached as `unreached`, and the gate requires zero.
- A kill that lands while a daemon opens is cut late. `Kernel::open` returns `Killed` after it
  has already dropped its store, so that connection's last checkpoint reaches the disk before
  the cut. Every write it checkpoints was synced already, so no record is kept that a power loss
  would take. But the store then reopens without a WAL to recover from. This is the likely
  reason one of the 361 kill points did not recover from a WAL. I did not confirm which one.
- Each daemon is its own host, so a power loss under one daemon leaves the others' stores, the
  fake providers' truth ledgers and the model clients untouched.
- A run the world cannot continue after its kill counts as a failure at that kill point instead
  of ending the whole sweep.

### Two checks beside the thirteen invariants

Both run after every step and at rest, in every sweep. Neither changes the invariants' list.

- **`acknowledged_record_survives`.** Every Operation a daemon named in an answer to a model
  client's root Intent must still be held by that daemon whenever it runs. The check reads every
  answer the world recorded, not only the client's latest one. A retry after a lost record is
  answered with a new Operation, so the latest answer would hide the loss. An Operation the
  kernel refuses because a newer build wrote to it (S10) still counts as held.
- **`a_key_is_answered_with_one_operation`.** Every answer one daemon gave to one client's key
  names the same Operation. A cut before an acceptance's sync takes an Intent that was never
  answered, so its absence after the loss is correct. The client then retries by the same key,
  and this check holds the retry to being accepted once: the first and only Operation the client
  hears of.

### The reordered loss and WAL checksums

`Loss::Reordered` keeps each unsynced write or drops it, at random by seed. What it can show
depends on how SQLite reads a WAL after a crash. Each frame carries the WAL header's salt and a
checksum that covers every frame before it. Recovery reads frames from the start and stops at the
first frame whose salt or checksum does not match, and it ignores frames after the last valid
commit frame.

- **It can show** that a kept later frame without an earlier one is ignored and does not corrupt
  the store, that a kept subset of a checkpoint's page writes leaves the database readable from
  the synced WAL, and that the kernel recovers from a WAL that ends at any commit before the cut.
- **It cannot show** a torn frame, since each write is kept or dropped whole. It cannot show a
  frame that survives with the right checksum over the wrong data, which needs a lying disk, or
  reordering across a sync, since the model keeps every synced write.
- From that reading of SQLite, not from a measurement: a kept frame after a dropped one is
  discarded, so a seed loses the same commits as `Unsynced` in the WAL. Seeds differ in the
  database file during a checkpoint, where page writes carry no checksum and any subset can
  survive.

### The planted bug

`forge-store` has a `faults` feature that `forge-scenario`'s `faults` feature turns on. Under
it, `forge_store::faults::commit_full_unsynced(folder)` makes every `Full` transaction of a
store under that folder commit under `synchronous=NORMAL`. That is the bug the typed durability
exists to prevent. The plant is keyed by folder, so tests that run in parallel in one process do
not see each other's plant. Without the feature, `Store::run` is unchanged.

The proof is `power_loss_sweep_fails_on_unsynced_full_commits` in
`testing/scenario/tests/storage_loss.rs`. It sweeps S1 three times:

```text
quality | power-loss sweep | planted unsynced Full commits: first failure at power loss 8 Signature { daemon: "dmn_A", capability: "machine.start.v1", key: "phone-1-start-int-9313", after: Entry(EffectBegun) }:
  step "start from the phone": acknowledged_record_survives: dmn_A: client android was answered op_01M6GYS6C0SX8PGWW8P1SATRJC for key phone-1-start-int-9313, which the daemon no longer holds
  ...
quality | power-loss sweep | planted unsynced Full commits: 3 of 6 kill points fail, 3 naming acknowledged_record_survives, 520 unsynced writes lost
quality | crash sweep | planted unsynced Full commits: 0 of 6 kill points fail
quality | power-loss sweep | S1 without the plant: 0 of 6 kill points fail
```

The failure is for the right reason. The Android client was answered with an Operation. A power
loss two boundaries later took the uncheckpointed WAL frames, and with them the acceptance. At
the kill points after the provider's answer, `provider_effects_equal_receipts` also fails,
because the fake provider started a machine for an Operation that no journal holds any more.

## F79: a full sync on the Mac

The store's writer now sets `PRAGMA fullfsync = ON` as it opens, before its first transaction.
Every sync the writer asks for is then `SQLITE_SYNC_FULL`. On the Mac the `unix` VFS turns that
into `fcntl(F_FULLFSYNC)`, which asks the drive to flush its cache, and falls back to `fsync` on a
file system that refuses it. On Linux `F_FULLFSYNC` does not exist, so the same request is the
`fdatasync` it was before. `checkpoint_fullfsync` stays off.

This is what the bundled SQLite 3.54.1 does with the two pragmas, read in `sqlite3PagerSetFlags`,
`walFrames`, `walCheckpoint` and `full_fsync`:

| Pragma | A `Full` commit | A `Normal` commit | A checkpoint |
| --- | --- | --- | --- |
| Neither, as before | Syncs the WAL with a plain `fsync` | No sync | Plain `fsync` of the WAL and the database |
| `fullfsync` | Syncs the WAL with `F_FULLFSYNC` | No sync | `F_FULLFSYNC` of the WAL and the database |
| `checkpoint_fullfsync` alone | Plain `fsync` | No sync | `F_FULLFSYNC` |

- **Why `fullfsync` and not only `checkpoint_fullfsync`.** The commit's WAL sync is what makes an
  acceptance survive power loss. Without `fullfsync` it is a plain `fsync`, which on the Mac does
  not reach the drive's platters.
- **Why not `checkpoint_fullfsync` as well.** With `fullfsync` on, a checkpoint already syncs with
  `F_FULLFSYNC`. The second pragma would change nothing.
- **What `Normal` pays.** A `Normal` commit still asks for no sync, so it stays as cheap as before.
  Its checkpoints, about every 1,000 pages of WAL, now use `F_FULLFSYNC`. That is deliberate.
  SQLite's own guidance is that in WAL mode a failed sync can corrupt the store only during a
  checkpoint, so the checkpoint is where a full sync matters most. The replicas store is the
  only user of `Normal`. I did not measure its checkpoint rate.
- **One connection, one setting.** The writer runs both kinds of transaction, and the pragma is a
  setting of the connection that applies only outside a transaction. It is set once at open, not
  per transaction as `synchronous` is.

`a_full_commit_asks_for_a_full_sync_and_a_normal_commit_for_none` in
`core/store/tests/power_loss.rs` proves it on any platform. The flag comes from SQLite's pager,
not from the platform, and the power-loss VFS records what each sync asked for. Before the change
the test failed like this:

```text
assertion `left == right` failed: one Full commit asks for one full sync of the WAL and no plain one
  left: Syncs { normal: 1, full: 0, data_only: 0 }
 right: Syncs { normal: 0, full: 1, data_only: 0 }
```

It passes now, and it also reads back `fullfsync = 1` and `checkpoint_fullfsync = 0` from the
writer.

### Measuring F29 on the Mac

What `F_FULLFSYNC` costs on APFS is F29, and it is measured on the Mac. Two commands give it.

- **The store alone.** `core/store/tests/commit_latency.rs` commits 250 rows of an Intent's size
  150 ms apart and prints the percentiles. It appends `store.full_commit.p95` in milliseconds to
  the scorecard:

  ```text
  FORGE_SCORECARD="$PWD/cli/bin/scorecard.jsonl" FORGE_SCORECARD_RUN=mac \
    cargo test -p forge-store --release --locked --test commit_latency -- --ignored --nocapture
  ```

  `FORGE_COMMIT_DIR` points it at another volume, such as the folder `forged.db` lives in. By
  default it writes under `target/`, never the system's temporary folder, because on Linux that
  is often tmpfs, where a sync costs nothing. On this Linux host's ext4 disk, on 10 November 2026,
  with other work on the machine, it gave p50 1.4 ms and p95 3.6 ms. In `/tmp`, a tmpfs, it gave
  p95 0.1 ms.
- **Acceptance over the socket.** `make -C cli p7` runs 250 Intents one after another through
  `forged-harness` and records `p7.transport.intent_acceptance@full`. `make -C cli p7-quick` runs
  50 and records the `@quick` figure. Neither waits 150 ms between Intents as F29 describes, so
  the store benchmark is the closer match to F29's own test.

Both numbers land in `cli/bin/scorecard.jsonl`. F29's row in the findings is where the result is
recorded against its 50 ms pass mark.

### Slow commits in tests (F164)

With `fullfsync`, a `Full` commit on the Mac takes about 6 ms. Two tests in
`families/family-qa/tests/family.rs` then failed about half the time there and never on Linux.
Their `advance` moved the manual clock and slept 5 ms of real time for the daemon to finish.
With slower commits the work landed after the next tick, so two View reads differed and a failed
read was not yet seen. `advance` now waits until nothing is queued or in flight and the log
stands still across two round trips through the driver.

- **The knob.** Under the store's `faults` feature, `FORGE_TEST_COMMIT_DELAY_MS` holds the
  writer that many milliseconds after each `Full` commit, so Linux reproduces the Mac's commit
  time. `forged` never enables the feature. `make -C cli rust-test-slow-commits` runs the
  workspace's tests and forged's harness tests with 6 ms. It is a manual run, not part of
  `make -C cli rust`, because it takes about 25 minutes on Linux.
- **The rates, 6 ms.** The family tests' binary failed 8 of 10 runs before the fix and 0 of 20
  after. Three runs of the workspace's tests and of forged's harness tests under the delay found
  no other failing test.
- **What it costs.** `make -C cli rust-test` took 113 s without the delay and 1,390 to 1,772 s
  with it. The property test alone took 1,361 s of that, since it commits thousands of times.
  The Mac's own test runs pay the same, which is a reason to give tests that do not test
  durability an explicit store mode without the full sync.

## A store's folder entries

`Store::open` ends with `forge_store::durable::sync_folder` on the store's folder, after the
tables of a new store are created and on every later open. A store this build cannot read is
renamed aside with `durable::rename`, which syncs the folder after each of the three renames, so
the new store never takes the name of a store that is not yet aside on the disk. Neither moves
the record catalogue or a store digest.

`core/store/tests/power_loss.rs` proves it with the folder model. Two tests run under
`DirSync::Ignored`, a VFS that never syncs a folder, so only the store's own sync can keep the
names. Before the change both failed:

```text
a_new_store_and_its_first_commit_survive_a_power_loss_without_sqlites_folder_sync:
  the store is still there
  left: Created
 right: Existing
a_store_renamed_aside_stays_aside_and_its_successor_survives_a_power_loss:
  the old store is still aside
```

Two more tests pin the two sides. With the store's folder syncs planted away
(`forge_store::faults::skip_durable_syncs`) under the same VFS, the new store and its first commit
are gone after the power loss. With SQLite's own folder sync (`DirSync::Sqlite`) and the plant,
the store survives, which is the bundled SQLite's behaviour today.

## A tree of plain files: checkpoint exports

Built for F156. A checkpoint export is a folder of plain files, written with no SQLite
involved. `forge_power_loss::enroll_tree(root)` follows such a tree apart from the store
folders. It hears of each file sync, folder sync and rename through the same observer the
store's durable writes report to, `forge_store::faults::observe`. A power loss,
`restore_tree(root)`, puts the tree back folder by folder from the root:

- renames since a folder's last sync are undone, newest first;
- names created since a folder's last sync vanish, a folder with everything in it;
- a file whose name survives goes back to the content of its last sync;
- a file created since the tree was enrolled and never synced is left empty.

The last rule is stricter than ext4 in its default `data=ordered` mode, which writes a file's
data before the metadata that names its size. POSIX promises a file's data only after the file
itself is synced, and other file systems, such as XFS and APFS, can leave such a file empty or
short. The model takes the POSIX promise.

`arm_tree(root, n)` cuts the power before the tree's reported event `n`. From the cut on, a
sync never reaches the disk, while a rename still moves a name, which the loss must undo. What
the tree held when it was enrolled counts as synced, and a deletion is durable at once.

In the world, every daemon writes its exports into the folder `exports` beside the stores. Under
a power-loss sweep the folder is enrolled as a tree. A power loss under a daemon's host, at a
journal boundary or a cut inside a commit, puts the tree back too. `Scenario::sweep_export_cuts`
counts the tree's events in a run without a cut, then runs once with the power cut before each.
When a cut fires inside an export, the world treats the export's daemon as dead there: nothing
its workers answered leaves it, the daemon stops, its store and the tree are restored, and it
starts again over what is left. `export_reported_done_verifies`, checked after every step and at
rest in every sweep, then holds the folder to whole exports: every export a running daemon
reported written still verifies, and at rest every export has succeeded.

Two fixes to the store folder model came with it:

- **A store is followed only in its own folder.** The VFS followed every store under an
  enrolled folder, at any depth. An export's store snapshot, written by `VACUUM INTO` into the
  exports folder beside the stores, would have been numbered among the store's own calls. Now
  only a store directly in an enrolled folder is followed.
- **A sync of a folder under an enrolled one no longer replaces its names.** A folder sync
  under an enrolled folder was taken as a sync of the enrolled folder itself, with the names of
  the folder below. Events are now matched to their own folder exactly.

## F153: the gate that failed once

On 10 November 2026 `make -C cli rust-power-loss` failed once in six runs at `e11f6d07`, on a
host with a load of about 8. `power_loss_sweep_every_file_at_every_distinct_boundary` panicked
after about 37 seconds on the `unwrap_or_else(|e| panic!("{e}"))` around `sweep_under`. That is
a world error in a run without a kill, not a broken invariant. The panic text was not kept.

I did not reproduce it, and I did not find its cause.

| Runs | Code | Load | Failures |
| --- | --- | --- | --- |
| 16, eight at a time, the two journal-boundary tests only | This branch, 21 files | 7 to 14 | 0 |
| 18, six at a time, the whole test binary with its four tests | This branch, 21 files | up to 72 | 0 |
| 36, twelve at a time, the whole test binary | `e11f6d07`, built apart | up to 20 | 0 |

These are the causes I looked for and excluded, by reading the code:

- **A race between the two tests.** The power-loss registry is behind one mutex, `install` is a
  `OnceLock`, each enrolled folder and each plant is keyed by its own temporary folder, and no
  path of one test is a prefix of another's. The VFS reads or writes a SQLite file with
  `std::fs` only when no handle is open on it, so it cannot drop a lock SQLite holds in the
  process. The planted-bug test also ends within a few seconds, long before the 37 seconds.
- **rusqlite's set-up.** `install` initialises SQLite through `sqlite3_vfs_find`. rusqlite's own
  first-open check only reads the threading mode and calls no `sqlite3_config`, so the order
  does not matter.
- **The wall clock.** The scenario world reads the clock only to time a burst, and the sweep
  checks no expectation. SQLite's 5-second busy timeout is the only wait, and a world is single
  threaded, so I found no second connection that could hold a lock against it.
- **Random order.** The one `HashMap` on the path, the kernel's wake index, is read only by key.

What changed: a run without a kill, or without a cut, that the world cannot carry through is now
reported as that scenario's baseline problem, with the full error and the scenario's name. It no
longer ends the whole sweep with a bare panic. Both tests assert an empty baseline and print it,
so if it happens again the gate's own output names the scenario and the error. This is a
diagnostic fix, not a cause fix, and F153 should stay open until it fails again or many more
runs pass.

## Which storage failures it covers

| Failure | Covered | How, or why not |
| --- | --- | --- |
| Writes since the last sync lost at power loss | Yes | `Loss::Unsynced`, at every journal boundary and at 1,371 cut points inside commits and checkpoints |
| Power loss in the middle of a commit, before its sync | Yes | The cut before each sync. The commit's frames are lost, the answer was never given, and the client's retry is accepted once |
| Power loss in the middle of a checkpoint | Yes | The cuts before the first database write, the database sync, the truncates and the WAL restart |
| A missing sync, such as a commit under `NORMAL` or `OFF` | Yes | Through the loss above. The planted bug proves it |
| The dying connection's last checkpoint and WAL delete | Yes | The cut comes before the close, so neither happens |
| Unsynced writes reaching the disk out of order | Partly | `Loss::Reordered` at every sync of S1, S2 and S16 with three seeds, each write kept or dropped whole |
| A torn write inside one `xWrite` | No | Each write survives or is lost whole. SQLite's WAL frame checksums are meant to catch a torn frame, and the `unix` VFS declares powersafe overwrite, so SQLite does not pad frames |
| A failed `fsync` that the process survives | No | A cut fails the sync and the process dies with it. No case lets the process go on after a failed sync |
| A disk or file system that lies about `fsync` | No | The model trusts a successful sync. It records whether the sync asked for `F_FULLFSYNC` (F79), not whether the drive obeyed |
| Loss of a directory entry | Partly | A store's names created or renamed since its folder was last synced vanish or move back. The folder counts as synced when the store's durable writes sync it, and when SQLite first syncs a WAL or journal it opened, as the `unix` VFS does. A deletion is taken as durable at once |
| Files written outside SQLite | Partly | A file the store writes through `forge_store::durable` goes back to the content of its last reported sync. A file written with plain `std::fs` beside a store keeps its content if its name survives, which is kinder than a real disk. In an enrolled tree, such as the exports folder, a file never synced is left empty |
| A `Normal` transaction losing its record without breaking an invariant | Not in the world | The kernel writes only `Full` transactions. The replicas store that uses `Normal` is not in the scenario world. The crate's tests show a `Normal` commit is lost and a `Full` one kept |

## What it found

- **Nothing in the store or the kernel.** No kill point or cut point breaks an invariant or loses
  an acknowledged record.
- **The crash sweep's process kill closes the store cleanly.** Dropping the kernel closes its
  SQLite connection, which runs a last checkpoint and deletes the WAL. A killed process does
  neither. So the crash sweep never reopened a store through SQLite's recovery from a WAL. The
  power-loss sweep does this at 450 of its 451 kill points, with no failure.
- **Three gaps in the scenario world, which the cuts exposed and which are fixed.** Each made a
  correct kernel look wrong:
  - A person's resolution (`resolve` in S16) was delivered straight to the kernel, not through
    `World::call`, so neither a kill nor a cut there stopped the daemon. It goes through
    `World::call` now.
  - The world's `undo` (S15) and bundle lifecycle steps (S6) did not resend an Intent whose answer
    was lost, unlike `submit` and an agent's Intent. Under a process kill the acceptance was
    durable, so a later step still found it. Under a cut before its sync it was gone, and the
    later step failed. Both resend once by key now.
  - The scenario's `machine.create.v1` is declared an idempotent write: "a repeated run of the
    same Operation makes nothing more". It is built on the fake's allocation, and the sweeps run
    the fake with attempts forgotten. When a cut took the receipt of a create the provider had
    performed, the kernel ran it again, as an idempotent write allows, and the fake refused:
    "already holds a resource of another attempt". The capability now answers the machine its own
    Operation made. The crash sweep never reached this state, because no kill falls between an
    idempotent write's answer and its receipt.
- **The daemon identity file was written without a sync, and fixed.** `Kernel::begin` wrote
  `forged.id` with `std::fs::write` before the epoch committed and never synced it or its folder.
  After a power loss the store could survive while the file was missing, and the daemon took a
  new identity over an existing store. The same order let a plain start open a restored copy
  whose first commit was lost as an established daemon. The store now names the identity, the
  file follows it durably, and a restore keeps a durable marker until its first commit
  ([checkpoint](checkpoint.md#the-identity-through-a-power-loss)).
- **A store with a hot rollback journal was renamed aside as unreadable, and fixed (F162).** S23's
  cuts found it. A placed checkpoint export's snapshot is in rollback-journal mode, as
  `VACUUM INTO` writes it, until its first open turns it to WAL. That change is a rollback
  transaction. A cut after its journal synced and before the database was written left a hot
  journal. On the next start, `Store::open` judged the store's contents through a read-only
  connection, which cannot roll a journal back. It called the store unreadable, renamed it aside
  and opened an empty store in its place, so the restore silently started from nothing. The store
  now rolls a hot journal back through a writing connection, under its lock, before it judges the
  contents. `a_store_with_a_hot_rollback_journal_is_rolled_back_not_renamed_aside` in
  `core/store/tests/power_loss.rs` failed before the change with
  `Replaced { aside: ".../s.db.unreadable-..." }` and passes now.
- **The same hot journal refused a restore and misled the install check, and is fixed (F163).**
  Two callers judge a store before they open it. `Kernel::restore`, which `forged --restore`
  and `--restore-from` run, read the copy's contents through a read-only connection and refused
  it `FORGE_RESTORE_UNREADABLE`, "another catalogue's store". The install check behind
  `forged --check-store` read it the same way and answered `replaced`, which tells a person
  their store will be set aside when the first start keeps it. Both now call
  `forge_store::recover_journal` first. It rolls a hot journal back under the store's lock, as
  `Store::open` does, and answers `Journal::Clean` or `Journal::RolledBack`. With no hot
  journal it takes no lock and touches nothing. While a daemon holds the store the install
  check goes on without it, since that daemon's open rolled any journal back.
  `a_restore_rolls_a_hot_journal_back_and_the_install_check_does_not_call_it_replaced` in
  `core/kernel/tests/kernel/restore.rs` plants a hot journal the way a power loss leaves
  one: a rollback-mode copy, a write that spills its pages into the database after its journal
  is synced, and the files taken while it is open. With the restore's rollback removed the test
  fails with `FORGE_RESTORE_UNREADABLE`. With the install check's removed it fails with
  `Replaced`. The other readers of a store outside its open, `inspect::log`,
  `unreadable_entries` and `check_store`, read through the same read-only connection and are
  not changed. They judge no store as unreadable or set aside. `forged --check-store` runs
  `check_store` only after the install check has rolled the journal back. The other two serve
  the scenario world and the statechart rules over stores in WAL mode.
- **A fourth gap in the scenario world: `establish` did not resend its delivery, and is fixed.**
  S23's cuts found it. A cut before the sync of the commit that settled the transfer took the
  person's establishment, and the world went on as if it had been answered. The daemon stayed in
  its transfer, so the export the snapshot held open never ran again. S18 hid it, since nothing
  after its establishment needs the transfer settled. The world now delivers the establishment
  again once, by the same key, when the daemon died at the delivery, as a client resends a root
  Intent.
- **A new store's folder entry: the store syncs it now, though SQLite already did.** I reported
  that the store never synced its folder after creating the database file, so a power loss could
  leave no store at all after a client was answered. The second half was wrong. The `unix` VFS
  opens the WAL with `SQLITE_OPEN_CREATE` every time, which sets `UNIXFILE_DIRSYNC`, and its first
  sync of that WAL syncs the folder. That first sync is the commit that creates the store's
  tables, before any client can be answered. A folder sync makes every name in the folder
  durable, the database file's among them. So with the bundled SQLite the hazard does not
  happen. The store now syncs the folder itself at the end of every open anyway, and syncs each
  rename of a store renamed aside before the next, because the guarantee was a detail of a VFS the
  store does not own.

## Design claims that failed in practice

- **"The client's persisted record names what it was answered."** The first version of
  `acknowledged_record_survives` read each client's persisted Operation. With the plant, it did
  not fire. The client's retry by key after the loss was answered with a new Operation, and the
  record took that one. The check now reads every answer the world recorded.
- **"A power loss at a journal boundary drops writes."** It drops none while the store is
  correct, because every boundary follows a synced commit. The cut points inside commits were
  added for that reason.
- **"The world's actions all handle a stopped daemon."** A direct kernel call in the resolution,
  and the missing resend in `undo` and the bundle steps, held only because a process kill never
  takes a committed record.
- **"The scenario's create is idempotent."** It was idempotent only while the fake kept
  allocations by attempt.
- **"A new store's directory entry is never synced, so a power loss could take a store whose
  daemon had answered a client."** My own finding from the first part of this unit. SQLite's
  `unix` VFS syncs the folder on the first sync of every WAL it opens, which comes before any
  answer. The store syncs the folder too now, but the hazard was not there.
- **The folder model sees only reported renames.** A rename made with plain `std::fs` looks to
  the model like a new name, which vanishes at a power loss, where a real disk would move the file
  back. The old rename aside was such a rename, so its test failed by losing the store aside
  rather than by moving it back.

## Gates

- `make -C cli rust-power-loss` runs the crate's tests and `testing/scenario/tests/storage_loss.rs`.
  It appends `quality.power_loss.boundaries`, `quality.power_loss.failures`,
  `quality.power_loss.cut_points`, `quality.power_loss.cut_failures`,
  `quality.power_loss.export_cut_points` and `quality.power_loss.export_cut_failures` to the
  scorecard under the run kind `rust`. `cli/testdata/scorecard/thresholds.json` holds each: 1,186,
  1,371 and 18 may only grow, and the failures stay at 0. `make -C cli rust` runs it after
  `rust-sweep`.
- The boundary check's rule 7 refuses `forge-power-loss`, and `forge-store`'s `faults` feature,
  in `forged`'s default graph and its harness graph.
- `boundary.toml` lists `forge-power-loss` with no workspace edges and a reviewed lint
  override. `vfs.rs` alone allows unsafe code, and each block has its SAFETY comment.

## What was not verified

- No real disk lost power. The model is checked against SQLite's documented WAL behaviour and
  the bundled source, not against hardware or a fault-injecting file system such as LazyFS.
- The VFS was developed on Linux. On the Mac the default VFS is also `unix`, and the Mac's `rust`
  gate, which runs the power-loss sweep, exited 0 at `00c2ebe7` on 11 November 2026. No power was
  cut on a real Mac.
- Cuts before the writes in the middle of a commit's frames, other than through the reordered
  loss, are not run. Nor are cuts before every call.
- The reordered loss runs over three files and three seeds only.

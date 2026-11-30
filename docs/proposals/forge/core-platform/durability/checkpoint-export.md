# Checkpoint export: as built

Built on 10 November 2026 in `core/store`, `core/kernel`, `core/compute`,
`families/family-machines`, `daemon/forged` and `providers/provider-docker`. This is the Checkpoint
export work package of M6 in the delivery plan, with findings F61
and F148. A sealed checkpoint can now leave the host as a directory the person names, and come
back on a second home from that directory alone, with its machine.

It is proven live on the Docker kind through `forged-harness` and registered capabilities: 36
runs of `make -C cli live-docker-export` pass, recorded in the
export gate record. Firecracker and Apple refuse the
export, typed, because their kinds fill no capture seam yet (F56).

## What was built

| Part | Where |
| --- | --- |
| A consistent snapshot of a live store: `VACUUM INTO` through a read-only connection of its own, beside the one writer | `forge_store::Reader::snapshot_into`, `forge_kernel::LogReader::snapshot_into` |
| The capture seam: `Captures` writes a capture's bytes to a file and loads them back, answering what a create's `from` names | `core/compute/src/traits.rs`, `Instance::captures` |
| File transfers: a request's body from a file, a successful answer's body into a new file | `forge_compute::Transfer`, `daemon/forged/src/http.rs` |
| The Docker kind's capture export and import over the seam: `GET /images/{name}/get` streamed into the file, `POST /images/load` streamed from it | `providers/provider-docker/src/export.rs` |
| `machine.checkpoint.export.v1` and `machine.checkpoint.import.v1`, the manifest and its verification | `families/family-machines/src/export.rs` |
| `forged --restore-from <export>`: verify, then place the store snapshot and open it as a restore | `daemon/forged/src/serve.rs` (`place_export`), `flags.rs` |
| The ownership View's checkpoint column names where the checkpoint was written | `core/kernel/src/checkpoint.rs`, `ledger.rs` |
| The live gate | `cli/internal/gates/docker_export_test.go`, `make -C cli live-docker-export` |

### The export

`machine.checkpoint.export.v1` takes a sealed `machine.checkpoint.v1` Operation and an absolute
directory. It writes a directory named for the checkpoint Operation inside it:

| File | What it holds |
| --- | --- |
| `store.db` | The daemon's whole store, as one read transaction saw it during the export: the seal and everything before it |
| `capture.bin` | The capture's bytes, as the instance's kind writes them. The Docker kind writes the engine's image tarball |
| `manifest.json` | The format `forge.checkpoint-export/1`, the checkpoint Operation, the resource, the journal cursor the seal covers, the capture as the seal keeps it and its format, the machine, the instance and its kind, the daemon, the build, the export Operation, when, and each file's name, size and SHA-256 |
| `manifest.sha256` | The SHA-256 of `manifest.json`'s bytes: the manifest's seal |

The files are written in a sibling directory, `<checkpoint>.partial-<export Operation>`. Each is
synced, then the directory is renamed into place and its parent synced. The rename is the
export's own seal: before it there is no export, after it a whole one. An earlier export in the
same directory is never touched. Asked again under its key, the export finds the directory and
answers it, after verifying it. The export is an idempotent write for this reason: running it
again cannot make a second export or a second capture image, because it only reads the capture.

The export syncs the capture itself, after the instance wrote it (F161). The `Captures` seam
does not ask an instance to sync the file it writes. The Docker kind syncs it, but a kind that
did not could leave a capture shorter than its manifest after a power loss, under an export the
Operation reported as done. Every file sync, folder sync and rename of the export goes through
`forge_store::durable`, with the same calls as before, so the power-loss model hears of each.

The store snapshot is taken by the export, after the checkpoint sealed, not inside the
checkpoint's boundary. It therefore holds the sealed cursor's prefix and more, never less and
never a torn page. Anything accepted after the seal and before the snapshot comes with it, and a
restore reconciles it as F59 does.

### The restore

1. `forged --restore-from <export>` runs before anything is activated. It verifies the manifest
   against its seal, then every file against its size and SHA-256, and stops with
   `FORGE_CHECKPOINT_EXPORT_DAMAGED` naming the first missing or damaged file. It refuses a home
   that already holds a store. Only then does it copy the store snapshot into place and open it
   as `--restore` does: a new daemon identity, the next epoch, every write refused until a person
   delivers `kernel.daemon.establish.v1` with evidence.
2. `machine.checkpoint.import.v1` verifies the export again, checks the instance is of the kind
   that wrote the capture, and loads the capture through the seam. Its result names `from`.
3. `machine.create.v1` with that `from` makes the machine from the capture.

The step from a seal's capture to a create's `from` is the import's result (F148). I chose a
capability of its own rather than a step inside `--restore-from`, because loading a capture is a
write to a provider, and a restored daemon writes nothing until its ownership is established.

### The capture seam

`Captures` is the first artifact and file-transfer interface, which the core plan adds "when
their first consumer exists". It names no Docker term. A provider never touches the filesystem:
it asks its `UnixHttp` for a transfer, and `forged`'s client streams the file. A capture never
sits in memory, which removes the 1 GiB bound the Docker kind's export had.

| Kind | Captures |
| --- | --- |
| Docker | Yes: the engine's image tarball |
| Firecracker | No: the runtime cannot capture a ticket machine yet (F56) |
| Apple | No |
| Fake | Yes: a short text file naming the capture and its machine, written without a sync. The truth ledger records one `export` or `import` effect per Operation |

The export and the import refuse a kind without the seam with
`FORGE_CHECKPOINT_EXPORT_UNSUPPORTED`, naming the instance and its kind and saying its captures
stay on its host.

### Names

The plans name no export capability. The checkpoints, grants and pools plan declares only
`machine.checkpoint.v1`, `machine.revert.v1` and `machine.fork.v1`. I chose
`machine.checkpoint.export.v1` and `machine.checkpoint.import.v1`, the flag `--restore-from`,
the reasons `FORGE_CHECKPOINT_UNSEALED`, `FORGE_CHECKPOINT_EXPORT_UNSUPPORTED`,
`FORGE_CHECKPOINT_EXPORT_DAMAGED` and `FORGE_CHECKPOINT_EXPORT_FAILED`, the result member
`checkpoint_export`, and the trait `Captures` with `Transfer`.

### The record catalogue

Nothing here moves `core/kernel/testdata/record-catalogue.json`. The capabilities are ordinary
Operations, the ledger's `location` already existed in the contract's `OwnershipCheckpoint`, and
`checkpoint_export` is a member of a result's open output. The kernel's catalogue test passes
unchanged.

## The live gate

`FORGE_DOCKER_LIVE=1 make -C cli live-docker-export` runs `forged-harness` with one `docker`
instance, `forge-docker-test-kill`, in temporary homes. It holds the live Docker gates' lock, so
it never runs beside `live-docker-kill`. Since unit M1 it keeps the release record's timings:
the checkpoint's duration and its pause, read from the checkpoint Operation's journal, the
export's duration and size, the import's duration, the restore's duration from the start of
`forged --restore-from` to the restored machine answering, and the recovery point age. It writes
them, with the manifest of the export it restored from, into its record and into the scorecard as
`durability.docker_export.*@live`. In order:

1. A machine with a marker file is stopped, checkpointed and exported. The ownership View's
   checkpoint column names the export's directory. Asked again under its key, the export answers
   the same Operation.
2. A second checkpoint's export: the daemon dies by SIGKILL at each of its 7 journal boundaries.
   After each, the first export still verifies, the second completes or is found under the same
   key and verifies, and the count of capture images is unchanged.
3. Four damaged copies of the first export: a flipped byte in the store snapshot, in the capture
   and in the manifest, and the capture missing. `forged-harness --restore-from` exits 1 with
   `FORGE_CHECKPOINT_EXPORT_DAMAGED` naming the file, and no store is placed.
4. An older export restored after a later write: a checkpoint of a machine holding 400 MB is still
   committing when an export snapshots the store. The original finishes it. The copy, restored
   and established, holds that checkpoint as running, looks it up (`receipt(completed)`) and
   finds the original's capture: one capture image, not two.
5. The independent destination: the original daemon is killed and its home removed, and every
   container and image with the gate's label is removed from the engine. A second home restores
   from the first export's directory alone, establishes ownership, imports, creates
   `docker/restored` from the capture and reads the marker back.
6. The daemon dies at each of the restore-side create's 20 journal boundaries. Each ends with one
   container, created once and started once.

The verifier in the gate is written in Go, separately from the Rust code that writes an export.

## Checkpoint on stop: not built

The plan's gate says "Checkpoint on stop is a configured default". `machine.stop.v1` is a single
reconcilable write. Following it with a checkpoint needs either a composite stop, which changes
the capability's shape for every kind, or a follow-on mechanism the kernel lacks: an Operation
that, on another's success, submits a child under the same owner. I stopped there, as the brief
allows, rather than invent one. The smallest honest version needs a kernel decision first.

## Under the sweeps

Built on 11 November 2026 for F156. Scenario S23 (`fixtures/scenario-s23.yaml`) runs the export
and the import in the scenario world, under the crash sweep, the power-loss sweep at journal
boundaries, the power cuts inside commits, and power cuts between an export's file writes.

### What runs in the world

The world registers the two capabilities itself, as stand-ins. The family's own capabilities
register through `forge_core`'s composer and reach the daemon through its driver, and the world
has neither: it drives each kernel directly, one step at a time. So every part that writes,
verifies or loads an export is the family's own code, made public for it:

| Part | Family function |
| --- | --- |
| The directory: the partial folder, the snapshot, the capture and its sync, the digests, the manifest, its seal and the rename | `export::write` |
| The answer, with `checkpoint_export` for the ownership View | `export::receipt` |
| The import's verification and the capture's load | `export::verified`, `export::load` |
| The restore's check of an export before anything is placed | `export::verify` |

The stand-ins add only what the family takes from the daemon. They read the checkpoint's seal and
machine from its journal through a reader of the daemon's own log, take the store snapshot
through the same reader's `snapshot_into`, and name the daemon's identity, build and the world's
clock. `boundary.toml` gives `forge-scenario` an edge to `forge-family-machines` for this, and
the composition exception for `forge-scenario` names it. The scenario registers none of the
family's capabilities.

The fake kind fills `Captures` now. Its capture file is a short text naming the capture and its
machine. It never syncs the file. Its truth ledger records one `export` or `import` effect per
Operation, however often a rerun writes the bytes, and a capture it does not hold is refused.

### What S23 does

1. A stopped machine is checkpointed and exported. The export verifies from its own files.
2. A second checkpoint is exported while the daemon dies twice: before the first run writes
   anything, and after the second run has written the directory but before the daemon records
   it. The third run finds the directory under the same key and answers `found`. The truth ledger
   holds two captures in all, and the first export still verifies.
3. Four damaged copies of the first export are offered to a restore: a flipped byte in the store
   snapshot, in the capture and in the manifest, and the capture missing. Each is refused with
   `FORGE_CHECKPOINT_EXPORT_DAMAGED`, naming the file, and nothing is placed.
4. The host is lost. A second daemon starts in a new home from the second export alone, over a
   provider on another host that holds nothing. The world does what `forged --restore-from`
   does: verify, place the snapshot, mark it as a restore, open it as one.
5. A person establishes its ownership. The snapshot holds the second export open, since the
   snapshot is taken during the export. F59's `resume` entry runs it again, and it finds its
   directory.
6. The capture is imported into the new provider and a machine is made from it.

Every run of every sweep also checks `export_reported_done_verifies`: every export a running
daemon reported written still verifies, and at rest every export has succeeded.

### The counts

| Sweep | S23 | All 22 files |
| --- | --- | --- |
| Crash sweep | 72 distinct boundaries in 24 kill points, 0 failures | 1,186 in 451, 0 failures |
| Power loss at journal boundaries | 72 in 24, 0 failures | 1,186 in 451, 0 failures |
| Power cuts inside commits | 68 cut points of 661 store calls, 643 unsynced writes lost, 0 failures | 1,371 of 15,582, 0 failures |
| Power cuts between an export's file writes | 18 cut points of 18 export events, 36 names and contents put back, 0 failures | S23 only |

The export cuts come before each file sync, folder sync and rename the exports report: nine for
an export written from nothing. A cut before the parent's last sync loses the whole new export,
and the export runs again from nothing. A cut after it leaves the export whole. Either way the
earlier export is untouched.

### The planted bug

With the export's sync of the capture skipped (`CaptureSync::Skipped`, through
`forge_store::faults::skip_file_syncs_named`), a power loss after an export was reported written
leaves its capture empty:

```text
quality | power-loss sweep | planted unsynced capture: 17 of 24 kill points fail, 17 naming export_reported_done_verifies; first: step "export the sealed checkpoint into the exports folder, which verifies from its own files": export_reported_done_verifies: dmn_A: export-1 reported .../exports/op_01M6GYS6C0DRS6TAEQ1B5N7BMQ written, which does not verify: capture.bin is 0 bytes, and the manifest says 84
quality | power-loss cuts | planted unsynced capture: 48 of 68 cut points fail, 48 naming export_reported_done_verifies
quality | power-loss export cuts | planted unsynced capture: 8 of 16 cut points fail, 8 naming export_reported_done_verifies
quality | crash sweep | planted unsynced capture: 0 of 24 kill points fail
quality | power-loss sweep and cuts | S23 without the plant: 0 of 24 kill points and 0 of 68 cut points fail
```

A process kill keeps the unsynced capture, so the crash sweep cannot see the plant. The test is
`power_loss_sweeps_fail_on_an_unsynced_capture` in `testing/scenario/tests/storage_loss.rs`.

## Design claims that failed in practice

- **"One capability over the existing portable archive package."** The package the plan names is
  `cli/internal/runtimebackup`, which packs Firecracker disks. The runtime's capture of a ticket
  machine is blocked on F56, which the owner carried past M6, so the export does not build on it,
  and the package is not deleted. The export's portable form is the directory and its sealed
  manifest. Deleting the archive package's standalone commands waits until the Firecracker kind
  fills the seam.
- **"It captures a disk generation snapshot under the boundary."** The export does not capture.
  The capture is the checkpoint's, sealed already, and the export copies its bytes out. The store
  snapshot is taken after the seal, not inside the boundary, so it holds the seal and more.
- **"A live store needs SQLite's backup or `VACUUM INTO`" (F61).** `VACUUM INTO` works on a
  read-only connection beside the writer, but not on one with `query_only` set, which the store's
  readers use. The snapshot opens a read-only connection of its own.
- **"The ledger shows where the last checkpoint was written."** The kernel took `location` from the
  capture, which is written before any export. The checkpoint fold now notes where a later
  export wrote the checkpoint.
- **Checkpoint on stop as a configured default** needs a mechanism the kernel lacks (above).
- **"The export's own files are durable."** Every file the export wrote itself was synced, but
  the capture was the instance's to sync, and the seam never asked for it (F161). The export
  syncs it now.
- **"A restore from an export opens its snapshot as a restore."** The snapshot is in
  rollback-journal mode, as `VACUUM INTO` writes it, until its first open turns it to WAL. A
  power cut inside that change left a hot journal, and the next start renamed the store aside as
  unreadable and opened an empty one (F162). The store rolls a hot journal back first now
  ([storage loss](storage-loss.md#what-it-found)).
- **"The scenario world can register the family's export."** It cannot: the family registers
  through `forge_core`'s composer and reads the daemon through its driver. The world registers
  stand-ins that call the family's functions instead.

## What was not verified

- Restoring into another host, or into an engine other than the one that exported. The second home
  shares this host's Docker engine, with every object of the original removed first.
- A large capture's streaming under memory pressure. The gate's captures are a few megabytes, and
  the 400 MB machine's capture was not exported.
- A power loss during a live export. The live gate's kills are SIGKILL of the daemon. The power
  losses in S23 are the model's, over the fake kind, not a real disk's.
- The family's capabilities themselves under the sweeps. The world runs stand-ins that call the
  family's functions; the argument parsing, the instance resolution and the daemon calls of the
  real capabilities are covered by the live gate only.
- A torn write inside one file of an export, and a file system that reorders a file's data after
  a later folder sync. The model keeps or drops each file whole.
- `restic` or any backup tool carrying the directory off the host.
- Firecracker and Apple: they refuse the export, and no live run tried them.

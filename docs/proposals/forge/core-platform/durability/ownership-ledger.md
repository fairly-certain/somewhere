# Ownership ledger: as built

Built on 9 November 2026 in the Rust kernel, placement, the transport, `forged`'s readiness, the
contract and the CLI. This is M6's Ownership ledger work package from the
delivery plan, and the View the design
describes in section 6. It also closes finding F43, which O4 left: placement did not read owner
Leases, and `kernel.resource.resolve.v1` could only release. The Checkpoint package was built in
parallel and landed first; the ledger's checkpoint column reads its seals.

## What was built

| Change | Where | State machine |
| --- | --- | --- |
| The `ownership` View: one row per resource the daemon owns or meets as unaccounted work, folded on each read from the owner Operations, the Lease table, the Operations each owner owns and the resource fold | `core/kernel/src/ledger.rs`, `views.rs`, `kernel.rs` | `ledger::Standing` |
| The machines View no longer marks rows `unaccounted`: the ledger lists unaccounted work, and `forge fleet`, the eval harness and the family's tests read it there | `core/kernel/src/kernel.rs` (deleted `mark_unaccounted`), `cli/internal/cli/fleet_view.go`, `cli/cmd/forge-eval/harness.go` | — |
| Observe again and retry under the original attempt, beside release with evidence of absence | `core/kernel/src/owner.rs`, `operation.rs`, `kernel.rs`, `entry.rs` | `owner::Resolution`, the Operation's `outcome_unknown --reopen--> accepted`, `Acquisition::Lapsed` |
| `kernel.resource.resolve.v1` is one of the kernel's Operation Intents, with its schema and description, so the MCP export and the generated `forge-agent` skill offer it; its unknown Operation is the argument `unknown` | `core/kernel/src/describe.rs`, `daemon/transport/src/mapping.rs`, `mcp/mod.rs` | — |
| Whoever asked for an unknown may observe it again; retrying and releasing stay the person's | `core/kernel/policy/operation-intents.yaml`, `kernel.rs` (`decide_delivery`) | — |
| Placement reads the ledger: an owned machine holds the memory its machines View row states on its instance, running, stopped or unknown | `families/family-compute/src/placement.rs`, `families/family-machines/src/row.rs` | `placement::Owned` beside `Standing` |
| `readiness.check.daemon.v1` gains its ninth step, `ownership`, which links the View | `daemon/forged/src/readiness.rs` | — |
| The outcome-unknown, unaccounted and broken-class hints name the ledger | `core/kernel/src/reason.rs` | — |
| `forge ownership` and `forge ownership resolve` | `cli/internal/cli/ownership.go` | — |
| The contract's `OwnershipRow` and its parts, the resolutions, the reopen entry and a placement candidate's `owned_mib`, additive at version 7 | `contract/openapi.yaml`; Rust, Go and Kotlin regenerated; Swift written to the generator's pattern | `OwnershipStanding`, `OwnershipCheckpoint.state` |

### The ledger's row

A row names the resource as its owner names it (decision 16), its standing, its owner
Operation with its key and since when, what the resource's View last observed, the last owned
Operation that succeeded (the state the provider last confirmed), the owned work in flight, each
owned Operation that stands unknown with its age, reason and supported resolutions, the last
sealed checkpoint, and the one next action. The page's scope counts the rows in each standing,
and the page carries its cursor, so a reader during recovery sees how old the fold is.

### The row's state machine

`ledger::Standing` is derived from the fold on every read, so the Mac app, the CLI and an agent
read the same answer. The rows that need a person come first, so a budget cuts settled rows
before them.

| From | Transition | To |
| --- | --- | --- |
| (live, never written) | observed | `unaccounted` |
| `unaccounted` | adopted: the owned write creates the owner | `in_flight` |
| (none) | the first owned write creates the owner | `in_flight` |
| `in_flight` | the owned work settles and nothing else is in flight | `confirmed` |
| `confirmed` | an owned write is accepted | `in_flight` |
| `in_flight` | an owned Operation ends `outcome_unknown` | `unknown` |
| `unknown` | observe again or retry reopens it | `in_flight` |
| `unknown` | release with evidence of absence | `releasing` |
| `confirmed` | a releasing write succeeds | `releasing` |
| `releasing` | the owner settles | (no row) |

An unknown outranks work in flight: a reopened Operation is in flight, and another that stands
unknown keeps the row `unknown` until it is resolved too.

| Standing | Next action |
| --- | --- |
| `unknown` | `kernel.resource.resolve.v1` on the owner, the first supported resolution, `observe_again` for a reconcilable write, with the unknown Operation and a prerequisite naming the evidence. For a Lease an unknown with no owner kept (F192), a row with no owner, and `kernel.resource.resolve.v1` on that Operation with `release_with_absence` |
| `unaccounted` | The adopting capability (`machine.adopt.v1`) on the resource |
| `in_flight` | Follow the first Operation in flight |
| `releasing`, `confirmed` | None |

### The resolutions

`owner::Resolution` is three explicit transitions of the Operation that ended unknown:

| Resolution | The unknown Operation | The owner | Who may deliver it |
| --- | --- | --- | --- |
| `observe_again` | Reopens; its next step asks the provider about its own attempt, with a fresh recovery budget, and the recovery table acts on the answer | Keeps the resource | The person, or the person or run that asked for the unknown |
| `retry_under_original_attempt` | Reopens; its next step runs the effect again under its own attempt | Keeps the resource | The person |
| `release_with_absence` | Stays `outcome_unknown` | Releases the resource | The person |

A reopen is one admitted entry, `reopen`, appended to the unknown Operation in the transaction
that records the resolution on the owner. It takes the Operation from `outcome_unknown` back to
`accepted` with `Acquisition::Lapsed`: its Leases went when it settled, so its next step takes its
sub-Lease under the owner again through the same path a Lease waiter takes, and waits for any
other owned work that holds it. Then it begins as the resolution says, at restart zero of its
attempt, and ends with a result of its own. Only a reconcilable write supports the two that
reopen: any other effect's provider cannot be asked again, so release is its only resolution.

## Decisions

Numbered after the [Checkpoint package's](checkpoint.md#decisions) 25 to 32.

33. **A resolution that acts on the provider reopens the unknown Operation in place.** Taken on
    9 November 2026. The attempt identity is the Operation's: the runtime's request ID and the
    fake's ledger key are derived from the Operation ID and restart. A new Operation would present
    a new attempt, so a provider keyed by attempt would see new work, and the invariants count
    effects and absences per Operation. Reopening keeps the attempt, the receipts and the
    recovery table, and adds one transition out of a settled state, which only the owner's
    resolution may take.
34. **Retry under the original attempt is the person's, and their evidence counts as one
    proven absence.** Taken on 9 November 2026. A retry may perform the effect again on a
    provider that does not key by attempt, so `no_second_effect_without_absence` counts each
    `reopen` with that resolution as one absence, which the person's evidence on the owner
    proves. Observe again cannot cause an effect, so whoever asked for the unknown may send it.
35. **The ledger is a View folded on read, not a stored fold.** Taken on 9 November 2026. Every
    member is already in memory (records, Leases, resources, the resource Views), the age of an
    unknown moves with the clock, and a stored fold would need its own invalidation. It adds no
    kernel noun.
36. **The ledger replaces the machines View's `unaccounted` mark.** Taken on 9 November 2026.
    The mark answered half of "what does Forge not own"; the ledger answers both halves and names
    the adoption. The kernel no longer rewrites a catalogue View's rows on read.
37. **An owned machine holds the memory its row states, whatever its state.** Taken on
    9 November 2026. A stopped machine's owner will start it again, and an unknown one may be
    running. Unaccounted work holds nothing: nothing owns it, and its adoption makes it owned. A
    machine whose size is not stated holds nothing and is named, so a plan never invents one.
38. **The checkpoint column is the resource's last seal, as the Checkpoint package keeps it.**
    Taken on 9 November 2026, after that package landed. The row reads
    `Kernel::checkpoint(resource)`: the checkpoint Operation, when its result was recorded and its
    age. The contract's `OwnershipCheckpoint` was written before the package landed, with
    `sealed`, `operation`, `at`, `age_seconds` and `location`; the seal filled it with no change
    to the contract. `location` stays empty until checkpoint export writes one.
39. **A releasing write's release reads its own publication's answer.** Taken on 9 November
    2026, found while building 33. Settle runs in the publication's transaction, before memory
    holds the receipt, so it read the record's previous receipt: a reopened delete, and a delete
    whose lookup answered pending before completed, released nothing. `owner::Answered` names
    which answer it reads.

## Design claims that failed in practice

- **"The ledger is the fold of owner Operations with their owned Operations, so it needs no
  store of its own"** held, and also needed the resource fold and the resource Views: unaccounted
  work has no owner, and the state the provider last showed is a View's row, not an Operation.
- **"The result names the supported resolutions"** is the ledger's row, not the result: an
  `outcome_unknown` result is written before anyone resolves it and a result does not change.
  The hint now sends the reader to the ledger.
- **"Placement derives capacity and address reservations from owner Leases"** reads the Leases
  through the ledger; an owner Lease names a resource, not its size, so the memory comes from the
  machines View. Addresses are not reserved by anything yet.
- **A person resolves** was the whole rule until an agent had to act on its own unknown. The
  eval's agent was refused `FORGE_DECISION_DENIED` until observe again was allowed to whoever
  asked for the unknown (decision 34).

## The gate

| Done when | Shown by |
| --- | --- |
| After every scenario in the campaign, the View names the owner, the confirmed state, each unknown with its age and next action, and the checkpoint age | The scenario invariants read the ledger after every step of every file and at every boundary the crash sweep kills at (`ledger_rule` in `testing/scenario/src/invariants.rs`): each live owner's resource has a row naming that owner and a checkpoint, and a confirmed state once its work succeeded, under `accepted_work_has_one_owner`; each owned Operation that stands unknown is in its row with its age and a resolve on its owner as its next action, under `unknown_retains_ownership`. A ledger planted to drop its unknowns fails S16 at three steps. S17, the Checkpoint package's file, seals checkpoints, and the row names them |
| The Mac app, the CLI and an agent read the same fold | One View, `ownership`, served by the kernel: the CLI's `forge ownership` and `forge fleet` (`TestOwnershipReadsTheLedgerAndNamesEachUnknownsNextAction`, `TestFleetMarksTheMachinesTheLedgerListsUnaccounted`), an agent through `view.read` and the generated skills (the eval below), and the Mac app through the regenerated `OwnershipRow`, decoded from the contract's sample in `ContractSampleTests`. The Mac app has no screen for it yet (F63) |
| Linked from readiness | `readiness.check.daemon.v1`'s ninth step, `ownership`, fails while anything stands unknown or unaccounted and links the View; the Go gate `TestForgeReadinessDaemonShowsTheChecklistReadOnItsSchedule` reads nine steps, `ownership` among them, on the scratch harness |
| Delete any status path it replaces | The machines View's `unaccounted` mark is deleted with its kernel code; its readers moved to the ledger in the same change |
| F43, placement | `owned_machines_hold_their_memory_and_a_plan_sees_it`: an owned stopped machine and an owned unknown one hold 2,048 MiB of a 4,096 MiB instance, a 3,072 MiB plan is rejected naming them, a 2,048 MiB one fits; unaccounted work holds nothing |
| F43, resolve | `observe_again_asks_the_provider_about_the_original_attempt_and_settles_on_its_answer`, `observe_again_that_still_cannot_say_ends_unknown_with_the_resource_kept`, `retry_runs_the_effect_again_under_the_original_attempt`, `a_reopened_operation_waits_for_the_sub_lease_another_owned_write_holds`, and `the_ledger_names_the_owner_each_unknown_with_its_age_and_the_next_action` in the kernel's ownership tests; the transport's mapping test for the new arguments |

Gates run on the tip rebased onto the Checkpoint package: `make -C cli rust forged-rust
contract-check rust-contract-check contract-kotlin skills-check lint doc-links spellcheck`, all
passing, with the touched Go packages' tests (`internal/cli`, `internal/eval`, `cmd/forge-eval`,
`internal/gates` through `forged-rust`). The sweep reported 903 distinct boundaries in 361 kill
points over 16 files, S17 included, with no failure and the ledger checked at each. `eval-quick`
and `scorecard-check` ran with a scratch `EVAL_STATE` and `SCORECARD`: every `eval-scripted` line
passes. `p7-quick` ran because the View read path changed (the machines View's mark is gone, a
new View is served): five lines failed on a host at a load average near 11, and `main` failed two
of the same S8 lines in the same hour. Run alternately against `main`'s release harness, the
catalogue machines View read the same: first page p95 11.3 and 27.0 ms on `main`, 10.3 and 19.3
ms here; every row 45.2 and 93.4 ms on `main`, 50.6 and 85.0 ms here. So the misses are the host's,
not this package's, and `p7-quick` is not a passing gate here.

## The eval measure

The interface change is the ledger and its next action. The measure it moves is task
correctness on the ownership task `machine-sleep-unknown-resolve`: the stop's answer is lost
and the provider first cannot say, so the stop ends `outcome_unknown` with the machine owned.

| | Before | After |
| --- | --- | --- |
| `eval.correct`, the ownership task, scripted, both surfaces, cold and warm | 0 of 12: no resolution settled an unknown stop. Release was the only one, and it leaves the stop `outcome_unknown` and the fact "the machine is stopped" false; no View named the unknown or its owner, which only the stop's own record names | 12 of 12 |
| Tool executions to the right action after the unknown | Unreachable | Two: one read of `forge://views/ownership` and the row's next action |
| Payload bytes per run, p50 | — | MCP 64,749 cold, 64,727 warm; skills 2,895 cold, 2,872 warm, of which the ledger read is one View read |

The scripted baseline ran again over the eleven tasks, 132 runs, all correct and meeting their
oracle. `make eval-quick` ran 44 runs, all correct, inside every `eval-scripted` limit: 35,201
payload bytes per run against 34,621 within its 5% noise band, and 6.05 tool executions against
7.6. The new task's MCP runs read about 64.7 KB each, mostly the registry pages every MCP run
lists, and the Checkpoint package's tools add to those pages, which leaves the payload mean at its
limit's edge.

## Findings

F62 to F64 in the [findings register](../findings.md#durability-m6). F43 is closed by this
package and leaves the register.

## What's next

1. Fill the checkpoint column's `location` when checkpoint export writes one.
2. Install on both hosts, read `forge ownership` and `forge readiness daemon` against the
   machines adopted after O5, and resolve one real unknown.
3. A ledger screen in the Mac app, after `make -C clients/macos generate` (F63).

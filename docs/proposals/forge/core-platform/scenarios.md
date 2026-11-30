# Scenarios and acceptance

These walkthroughs describe the fault and expected result for each scenario. See the [scenario fixtures](fixtures/README.md) and [runner tests](../../../../testing/scenario/tests/scenarios.rs) for executable coverage. The [live gates](../../../contributing/gates.md#live-gates) describe separate provider and runtime qualification.

Each scenario tests a rule of the [kernel](kernel.md) by injecting a fault into a real
instance from the core, [capability](capabilities.md) or
agent plan. The scenario names the noun under test so a pass proves the rule,
not only the instance.

## S1: Start from Android and lose the response

Noun: Intent. Expectation: one environment starts, work survives app closure, reopening
shows its state.

Inject loss after acceptance but before the phone receives the Operation ID. Kill the app,
reopen it, recover. Repeat while the accepting authority is unreachable. Expire the key's
receipt. Change the authority epoch.

Pass: the client kept the root Intent with its authority and digest. It queries or retries by
key at that authority only and recovers the original Operation without another allocation. It
reports unknown acceptance while it cannot reconcile. It never sends the Intent to another
authority. An unsent draft stays distinct. An expired receipt or changed epoch produces
reconciliation, not an assumption that nothing ran. Gates: P0 fake provider, P2, P4.

## S2: Run remotely while the laptop sleeps, and crash-loop a step

Noun: Operation and Lease. Expectation: a workflow advertised as unattended continues after
the initiating laptop closes, and a bad step cannot resume forever.

Inject laptop sleep during a remote build. Restart the workflow owner after a child finishes
but before the owner records it. Make the child result temporarily unavailable. Separately
make one step kill its worker before its next journal entry, six times.

Pass: a persistent owner holds the workflow Lease and schedules later steps from stored waits.
An intermittent owner advertised that limit before acceptance. The child finishes while
dependent steps `wait`. Recovery reattaches children by key with no duplicates. No peer takes
the Lease because the owner is unreachable. The crash-looping step ends `faulted` with reason
restart limit after five resumes, and on each resume the step still projected as running was
failed before anything else ran. Gates: P0 fake provider, P2, P6.

## S3: Explain conflicting namespace evidence

Noun: View. Expectation: the user understands intended, last-deployed and running versions.

Provide three disagreeing sources. Make one stale, then unavailable. Add a partial search and
a valid empty result. Ask an agent for the cause.

Pass: observations keep provenance and distinct meanings. The View identifies unknown causes
and incomplete coverage. It does not make the newest scrape authority or call an unavailable
source empty. The agent's compact packet keeps the contradictions and links to evidence.
Gates: P0 fixtures and the environment connector proof.

## S4: Two agents edit and test one ticket

Noun: Lease. Expectation: agents preserve each other's work and report exactly what they tested.

Run dependency edits alongside tests. Attempt concurrent writes to one workspace. Expire a
Lease while its writer still runs. Change inputs outside Forge during a test. Revert one
agent's step.

Pass: independent work uses isolated inputs or compatible read Leases. A new writer is not
admitted until the old one is fenced. Results bind commit, dirty inputs, environment and
artifacts. External changes produce unverified input stability unless isolation prevented them.
Shared databases and caches have explicit Leases. Revert restores only files the step touched.
Combining edits is a separate Operation. Gate: P6 before concurrent composition.

## S5: Disconnect a board during flash

Noun: Lease and non-replayable Operation. Deferred with the hardware family. Retained as the
gate for exposing flash.

Disconnect mid-flash, reuse the USB path for another board, request cancellation in a
non-interruptible phase, restart the bridge before it records the result.

Pass: the device Lease is bound to the device's resource Generation so the replacement is not
targeted.
Outcome is unknown until a device probe settles it. Cancellation lets the phase finish and
prevents later tests. No generic retry reflashes or power-cycles.

## S6: Add an unfamiliar tool

Noun: Generation. Expectation: an existing Android build and agent session discover and use a
new basic tool.

Install a trusted extension unknown to both clients. Add similar tool names and an incompatible
schema version. Collide with a built-in name. Unload a required dependency during an invocation.

Pass: Discover returns useful descriptors and examples. Clients load the compatible schema,
invoke through the normal Decision and follow the Operation. Old Operations keep their pinned
Generation. The built-in collision fails to load. Missing dependencies have explicit reasons.
Rich presentation requirements stay visible. Measure wrong-tool choices, not only registration.
Gate: extension proof after P2.

## S7: Revoke source access during a workflow

Noun: Decision. Expectation: Forge stops serving protected data to users who lost access.

Read a document, derive a summary, revoke access, resume through another agent session. Retrieve
with an old evidence handle. Send the content to an unapproved model destination.

Pass: each retrieval and later step is a fresh Decision, including derived artifacts. Handles
and agent notes grant nothing. The placement Decision rejects the destination. Cache behaviour
follows the declared access-validity Decision. Already delivered content is outside recall.
Gate: the information connector proof in delivery slice 8.

## S8: Find fleet problems under partial failure

Noun: View. Expectation: useful findings quickly, with scope and limits clear.

Large catalogue with unreachable daemons, expired provider credentials, one noisy log producer,
a slow subscriber and one provider instance whose machine listing hangs. Ask an agent what
needs attention.

Pass: the fleet View returns permitted aggregates and exceptions without waiting for every
host. Coverage separates stale observations from stopped workloads. The slow subscriber gets a
resnapshot instruction and the large log stays on its own channel; neither exhausts control
queues. The hung listing holds only its own instance's writer, and the step loop's p99 stays
within its scorecard limit while it hangs. The agent reads deeper evidence only where needed.
Gates: P3 and P7.

## S9: A person must act outside Forge

Noun: waiting Operation and Intent. Expectation: the person knows what is asked, for which
account and why; Forge carries on once they act without seeing their secret.

Sleep the laptop with the native gateway connected so the VPN asks for a code. Start first-time
setup that needs a local administrator password, and a Google Cloud login whose browser page
asks for a password. Answer an attempt that has been replaced.

Pass: each step is an interaction request naming account and purpose before the prompt. The
code goes once to its consumer. The stale attempt's Intent is refused. Passwords stay with
`sudo` and the browser. Completion shows only after a check observes it. Setup does not fail
while an operating-system prompt waits. Gates: P0 fixtures, delivery slice 2 on the Mac, P4 on
Android.

## S10: Run two builds at once

Noun: Generation. Expectation: upgrading one part of Forge does not break parts still running.

Install a newer `forge` that writes a configuration key the app's bundled build does not know,
so `forge daemon install` repoints the build symlink while the older `forged` is mid-Operation.
Open every app section. Replay a persisted event of a newer schema into the old build.

Pass: the old daemon receives give-way, finishes its non-interruptible phase, releases its busy
claims and exits; the next connection starts the new build, which resumes the Operation. No
client chooses a build. A build meeting an unknown key names it and the build needed; unrelated
sections keep working.
The unknown event is refused or skipped explicitly, never misread. Gates: the configuration
and process rules in P1, the persisted-event rule in P2, both proven in delivery slice 2.

## S11: Hear about a change once, from every client

Noun: recurring Operation and View fold. Expectation: a finished pipeline or changed namespace
is told promptly and once.

Follow one person's pipelines from the Mac, the CLI and an agent, and from Android once slice 6
exists. Finish a pipeline between two reads. Drop a webhook, forge one, exhaust the source
budget. Restart the daemon.

Pass: one recurring Operation serves every client within budget. The finished pipeline
notifies once per subject. The dropped webhook only delays the alert; the forged one triggers a
read that finds no change. The restart's first fold does not alert again. Delayed freshness is
reported. Gates: delivery slice 3 on one daemon; P3 across hosts; P7 at scale.

## S12: Steer a running workflow

Noun: Intent into a running Operation. Expectation: an agent or person redirects work without
cancelling it.

While a composite Operation builds, send a steer Intent to change the test selection, then a
queue Intent, then a steer for a capability that declares `when_busy: reject`. Crash the worker
between admission and application.

Pass: the steer applies at the next safe boundary and the queue at idle, both recorded in the
log before application. The reject returns a typed refusal. After the crash, the resumed
worker sees the admitted steer once. Gate: P6.

## S13: An agent writes its own tool

Noun: Generation and Decision, through a run-scoped capability. Expectation: an agent can
extend Forge during a run without widening its permission or leaving anything behind.

During a diagnosis, let the agent write a script that queries three logs, register it with a
manifest as a capability of its run, invoke it, and have a second agent and the Mac app ask
Discover at the same time. End the run. Then try to invoke the capability by its ID, and try
to register the same script with network access the run was not granted.

Pass: the capability runs in the guest extension runtime under the run's grants and is recorded
as non-replayable with unknown effects. Only the owning run sees it in Discover; the other
principal and the app see neither its name nor a count. After the run ends it is gone and the
invocation returns a typed unknown-capability refusal. The wider grant is denied by the
Decision, not by the runtime. Gate: delivery slice 9, when the guest extension runtime exists.

## S14: Delete code an in-flight Operation pins

Noun: Generation. Expectation: the no-cutover rule and long-lived runs coexist through the
`generations` View and nothing else, and the kernel's own Operations never pin the fleet.

Start two composite Operations that wait on a person, change their capability's input schema
and its prompt, and try to delete the old handler. Abandon one, let the person answer the
other. Separately, with owners on every machine of a fleet, change a kernel schema, install,
and run three epochs.

Pass: the `generations` View lists both Operations under the old tuple. Deleting the handler
while they are listed is refused twice before recovery could meet it: by the CI check against
the fixtures, and by `forge daemon install` against this machine's live View. The abandoned
one ends `failed` with the consequence recorded and its children and Leases released; the
other finishes on its pinned tuple. Nothing migrates and nothing runs an old checkpoint
through the new handler. The install with owners lists none of them: each owner re-pins at
every epoch with one entry per epoch and still holds its resource after the third. Gate:
delivery slice 2 for the first part, O4 of the [ownership design](durability/ownership-and-reconciliation.md#built-o4)
for the owners.

## S15: Undo after a rewind

Noun: Operation, through compensation. Expectation: a rewind in a client never claims more
than the log can reverse.

Create a machine from an agent run, then rewind the run's conversation and files to before
the creation. Send an undo Intent for the create Operation, and separately for an allocation
whose capability declares no compensation: the fake provider's in slice 2, Boat's in slice 7.

Pass: the create's capability declares `compensates`, so the undo creates a delete Operation
under the same parent with its own Decision, and the create records it as its compensation.
The rewind itself changes nothing in the log. The allocation's undo returns a typed refusal
naming the effect that remains, and the resume View still shows the allocation as a completed
step. Gate: delivery slice 2 locally, slice 7 for the remote case.

## S16: Own a machine through a crash

Noun: Lease in owner mode and Operation, through its disposition. Expectation: a machine stays
owned whatever happens to the daemon, the runtime daemon or the provider's answer, and nothing
is launched twice.

Start, stop and delete one machine with the daemon killed at every journal boundary, the
runtime daemon unreachable for thirty seconds during the start. On an evidence-only provider,
answer a lookup with an empty listing before the original request's delayed commit, then let
it commit; make a delete end unknown the same way and resolve it.

Pass: every owned Operation names one owner and the owner holds the resource through every kill.
The start on the unreachable runtime is pending within the provider class's recovery budget,
then present, with zero restarts counted and no fault. The delete releases the machine's owner.
The empty listing is read as unknown, not absent, because it carries no revision that proves
the request cannot commit, and the fake provider's truth ledger shows one effect. The unknown
delete leaves the owner's Lease held until `kernel.resource.resolve.v1` records the evidence.
Each planted ownership bug fails the sweep or the file. Gate: O4 and O5 of the
[ownership design](durability/ownership-and-reconciliation.md#built-o4), then O6 live on
the Linux host. Runs and is swept since O4 ([as built](durability/ownership-and-reconciliation.md#built-o4)),
which moved the unknown delete to the evidence-only provider: an authoritative provider's
unknown faults instead.

## S17: Checkpoint a machine through a crash

Noun: Operation and the sub-Lease under a resource's owner. Expectation: a checkpoint covers
exactly the journal before its capture, and an interrupted, refused or unknown checkpoint never
replaces the last sealed one.

Checkpoint a stopped machine, then capture it again while the runtime daemon is unreachable for
thirty seconds, and again with the daemon killed while the capture is in flight at the runtime.
Start the machine and checkpoint it running. On an evidence-only provider, make a stop end
unknown on an empty listing, then checkpoint that machine.

Pass: each sealed checkpoint names the cursor its capture began at, and the last sealed one
stands through the outage and the kill until the lookup finds the capture completed; the truth
ledger shows one capture per checkpoint. The runtime refuses the running machine with nothing
captured, and the boundary refuses the checkpoint whose owner holds an unknown write with
`FORGE_CHECKPOINT_BOUNDARY` before any capture. The thirteen invariants hold at every journal
boundary under the sweep. Gate: the [checkpoint package](durability/checkpoint.md) of M6.

## S18: Restore a copy that holds an open write

Noun: Operation, through the restore's transfer. Expectation: a write the copy holds open is
looked up before it may run, whatever the daemon does after the establishment.

Take a copy of the store once a stop is accepted and before it begins. Let the original run
the stop, then lose its host. Restore the copy, establish its ownership, and kill the daemon
once the transfer's result commits, before the stop is looked up. The provider lists what it
holds and forgets attempts, so a stop asked again is a second stop.

Pass: the restored daemon writes nothing until the establishment. After the kill the stop is
looked up, found completed and settles `succeeded`, and the truth ledger shows one stop. The
thirteen invariants hold at every journal boundary under the sweep. Gate: finding F59 of the
[checkpoint package](durability/checkpoint.md#the-restores-ownership-transfer).

## S19: Die during every lookup

Noun: Operation, through its restart count. Expectation: a daemon that dies each time it asks
a provider what became of a write stops asking at the write's restart limit, not at the
service manager's start limit.

Lose a stop's answer on the way back, then kill the daemon during each of the next ten
lookups of the stop. The stop's restart limit is five, the default. The provider lists what
it holds and forgets attempts.

Pass: each lookup after a process loss counts one restart. At the limit the stop ends
`faulted` with the code `outcome-unknown` and `FORGE_LOOKUP_RESTART_LIMIT`, the owner still
holds the machine, and the truth ledger shows one stop. The thirteen invariants hold at every
journal boundary under the sweep. Gate: finding F41 of the
[ownership design](durability/ownership-and-reconciliation.md#built-f41-a-lost-lookup-counts-a-restart).

## S20: Reach the restart limit with the last run done

Noun: Operation, through its restart count. Expectation: a write lost during its last run at
the restart limit is looked up before it ends, so Forge never reports a fault for an effect
that happened.

Kill the daemon during a stop's first five runs before they reach the provider, so each
lookup finds the stop absent. Let the sixth run, at the limit, stop the machine, and kill the
daemon before it records the answer.

Pass: the kernel asks the provider about the last run, finds it completed and settles the stop
`succeeded` after five restarts. The truth ledger shows one stop and the owner still holds the
machine. The thirteen invariants hold at every journal boundary under both sweeps. Gate: the
[ownership design](durability/ownership-and-reconciliation.md#built-the-last-run-at-the-restart-limit).

## S21: Sleep through a pending lookup

Noun: Operation, through its disposition. Expectation: a VM frozen under a closed laptop lid
is pending with an age, not unknown, because time the host slept does not count toward the
recovery budget.

Start a machine while the runtime daemon is out of reach for three hours, so the start is
pending with a ten-minute budget. Let the host sleep for two hours, then stay awake.

Pass: after the wake the start is still pending, and five awake minutes later too. It ends
unknown, with its owner still holding the machine, once ten awake minutes have passed. The
thirteen invariants hold at every journal boundary under both sweeps. Gate: finding F50 of
unattended recovery.

## S22: Checkpoint during a refresh

Noun: Operation and the sub-Lease under a resource's owner. Expectation: a checkpoint
never captures a machine half-built between a composite's stages.

Start a refresh that stops the machine, rebuilds its workspace for thirty minutes and
starts it. Checkpoint the machine during the rebuild. Let the refresh settle, stop the
machine and checkpoint it again.

Pass: the first checkpoint is refused with `FORGE_CHECKPOINT_COMPOSITE`, naming the
refresh, and captures nothing. The second seals. The thirteen invariants hold at every
journal boundary under both sweeps. Gate: finding F60 of the
[checkpoint package](durability/checkpoint.md#a-composite-between-its-stages).

## S23: Export a checkpoint and restore it in a second home

Noun: Operation, through checkpoint export and the restore's transfer. Expectation: an export
the daemon reported as written still verifies after any crash or power loss, an earlier export
is never damaged by a later one, a damaged export is refused before anything is activated, and
a restore from an export alone makes a machine again.

Checkpoint a stopped machine and export it. Checkpoint it again and export the second
checkpoint, killing the daemon once before its first run writes and once after its second run
has written. Offer four damaged copies of the first export to a restore: a flipped byte in the
store snapshot, in the capture and in the manifest, and the capture missing. Then lose the host
and restore a second daemon, in a new home over a provider that holds nothing, from the second
export. Establish its ownership, import the capture and make a machine from it.

Pass: the second export is found under its key, and the truth ledger shows two captures and one
export of each. Each damaged copy is refused with `FORGE_CHECKPOINT_EXPORT_DAMAGED`, naming
what is wrong, and nothing is placed. The restored daemon holds the second export open, writes
nothing until the establishment, then runs it again and finds its directory. The import loads
the capture and the create makes the machine. The thirteen invariants and
`export_reported_done_verifies` hold at every journal boundary under both sweeps, at every cut
inside a commit, and at every cut between an export's file writes. Gate: finding F156 of the
[checkpoint export package](durability/checkpoint-export.md#under-the-sweeps).

## Combined preview journey

The P6 proof combines Android and agent paths:

1. From Android, request a preview and tests for an exact workspace and environment.
2. Read permitted specification and namespace Views, preserving conflicts and coverage.
3. Select an approved workflow owner and remote executor. Accept the Intent durably.
4. Lose the phone response, disconnect the phone, recover the original Intent.
5. Restart the workflow owner around a completed child and reconcile its receipt.
6. Resume through a fresh agent session from the resume View, without the conversation.
7. Inspect the result from Android, CLI and the agent. Read deeper evidence when needed.

Require one allocation, the same Operation identities and no duplicate side effects. Results
name tested inputs and retained evidence. Cleanup touches only owned resources. Unavailable
evidence stays explicit. The resumed agent must not claim success from notes alone.

Run local and Boat variants where capabilities permit. Record provider-specific limits rather
than treating one provider as proof of another. The P4 fleet release does not need every
connector or the complete composite Operation.

## Evidence and efficiency

For each scenario retain the injected fault, expected result, observed state and receipts, with
code and contract Generations, provider configuration and fixture identities without
credentials. Mark unexecuted, passed, failed and blocked separately.

Use the agent evaluation contract to compare
correctness, context use and latency. A smaller View fails if it hides a material conflict or
missing source. A faster run fails if it repeats an effect, chooses the wrong target or claims
unsupported success.

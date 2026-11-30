# Forge kernel: six nouns

Status: specification, proposed 2 November 2026 and revised 7 November 2026: migration leaves
the Generation rules, the kernel's own Operations re-pin each epoch, and a pending
reconciliation is bounded by the recovery budget. The Rust kernel in `core/kernel` builds it
since track R, and the gate evidence records what is qualified. Read on
9 November 2026, four parts are not built: the renewal ask of a delegation about to expire,
the loaded capabilities in the resume View, a run's registration through a Decision (S13) and
a prompt Generation a capability declares (S14). Open problems are in the
[findings register](findings.md).
This document owns the kernel's types. Every other document in this folder describes an
instance of them and must not redefine them.

## The one sentence

Everything a daemon does is an Operation in one append-only log. An Operation is named by an
Intent, pinned to the Generations it ran under, holds Leases, is authorised by recorded
Decisions, and is shown to every client as a View folded from the log at a cursor.

Six nouns. A heartbeat, a build, a Google Docs read, a VPN code prompt, a readiness check and
a compaction are all Operations with different properties. A request key, a child step key
and an interaction attempt are all Intents. A schema digest, a daemon epoch and a resource
version are all Generations. A workspace writer, a workflow owner and, when the hardware
family arrives, a flash owner are all Lease holders. A permission ask, a placement check and
an access-validity rule are all Decisions. A fleet page, an evidence packet, a readiness
checklist, a notification rule and a resume View are all Views.

Lowercase "operation" is never used for a kernel Operation. A registered, versioned interface
is a capability. An OpenAPI operation is a contract method. P0 to P7 always mean the core
plan's phases; the agent workflows plan's packages are written "workflows P1" and so on.

The prohibitions that filled the earlier plan become properties of these types. A rule stated
here applies to every instance. An instance document may only add stricter rules.

## Where the log lives

Each Operation has one accepting authority: the daemon whose log holds it. The authority
appends every entry about that Operation and nothing else does. Other daemons hold replicas
of entries they are permitted to see, labelled with origin, and never append as if they were
the authority. A child Operation under another authority lives in that authority's log and is
reattached from the parent by Intent.

This is the one rule Pi Durable does not need and Forge does. Pi is one process, one host and
one database. Forge is federated with external providers. Everything else in this document
transfers unchanged.

## Operation

```text
Operation
  id                 random, authority-assigned, never reused
  authority          daemon ID and epoch that accepted it
  intent             (parent Operation or principal request, key)
  delegation         when the principal is an agent: the person it acts for, ceiling, expiry,
                     and the Decision that granted it
  capability         registered capability and schema digest
  effect             repeatable-read | idempotent-write | reconcilable-write | non-replayable
  arguments          validated payload, secrets as references
  pinned             Generation tuple read at acceptance, including prompt, model and policy
  state              accepted | running | waiting | completing | succeeded | failed
                     | cancelled | faulted | outcome-unknown
  cancel_requested   flag, separate from state, until the worker confirms
  waiting            subjects it waits on, policy (any | fail-fast | all-settled); the kind is
                     read from the subject's prefix and `until` is the earliest time subject
  interaction        kind, subject, purpose, attempt, place and secret path, when waiting on input
  restarts           count of resumes after process loss; faulted past the limit
  restart_limit      five by default; a capability may lower it
  children           Operation IDs this one owns and must settle before completing
  leases             Leases this Operation holds
  decisions          Decision IDs that authorised acceptance and each later step
  schedule           absent, or interval, jitter and source budget for a recurring read
  compensation       the reverse Operation, if an undo Intent created one
  retention          latest-only | full
  progress           stage, completed and total steps, started, elapsed
  result             machine data, human summary, findings, artifact and evidence references,
                     error with the last journal entry on failure
  receipts           provider-native identifiers and responses, as evidence
```

Journal entries for one Operation, in order: accepted, intent recorded, admitted inputs,
effect begun, receipt received, result recorded, published, and settled when children and
Leases are released. Intent is written before the effect. The result is written before anyone
is told. Secrets, tokens and one-time codes are stripped *before* any journal entry or memory
ring is written—never scrubbed post-hoc in SQLite. A process that dies between "effect begun" and "receipt received" leaves an Operation
whose outcome the log cannot settle. An entry carries at most 4 KiB of payload by default;
larger data is an artifact reference, and streaming bytes, token partials and sub-second
progress ticks never enter the SQLite log at all (`raw-output` and volatile rings carry them).
The Operation record is itself a fold of its entries. Durable composite workflows (`Operation`
trees and declarative recipes) advance as explicit data-state steps with deterministic
`BTreeMap`/`BTreeSet` collections and derived child keys—never by replaying imperative code from
line 1 against a side-effect journal.

Effect classes decide what recovery may do:

| Class | On recovery | Default for |
| --- | --- | --- |
| repeatable-read | Run again. Replaying a workflow consumes the recorded result unless a refresh step is explicit | Observations, checks, queries |
| idempotent-write | Run again with the same arguments and key | Writes whose target deduplicates by key |
| reconcilable-write | Ask the provider about the attempt identity first. Its answer is a typed disposition: completed settles, pending waits on a `time:` subject within the provider class's recovery budget and asks again, absent with proof runs the effect again under the same attempt, and unknown ends `outcome-unknown` with the resource still owned. Restarts count process loss only, never an observation | Allocation and anything with a searchable receipt |
| non-replayable | Never run again. Record interruption and possible partial effect. Request a supported recovery action | Everything else, and every imported tool until proven otherwise |

The class is declared by the capability, recorded in the intent entry, and must match the
declaration of the pinned Generation and the current one before recovery runs anything.

States: `waiting` carries the subjects it waits on and a stored wake time, never an in-memory
timer, so an owner that is evicted or asleep can be woken by something else. Every wait is a
wait on subjects: a child's settlement, a Lease's release, an interaction attempt, an instant,
an authority becoming reachable, or an external event such as a pipeline finishing or a merge
request changing. Whatever happens wakes the waiter the same way, by appending an admitted
entry naming the subject, so a subscription is an Operation waiting on an event and survives
restarts like every other wait. An always-on agent run is such a waiter. The subject prefix
names the kind: `operation:<id>:settled` is a child, `operation:<id>:read` the next result
a recurring read records, `lease:<id>:released` a Lease,
`attempt:<n>` an interaction answer, `time:<instant>` an instant, `daemon:<id>:reachable` an
authority, and any other prefix an external event. The wait policy applies over the list:
`any` wakes on the first satisfied subject, `fail_fast` wakes on the first failed child, and
`all_settled` waits for every subject. `until` is not a second timer: it is the earliest
`time:` subject, kept on the record for display. `completing` means the
Operation's own work is done and owned children or leases are still settling. `faulted` is
terminal and names the reason, such as the restart limit. `outcome-unknown` is terminal until
a reconciliation Operation settles it. A worker may not report success without a result entry.

Cancellation is an Intent delivered to the Operation. Abort runs bottom-up through owned
children. A child marked `background` survives its parent's abort and is reported as detached.
A non-interruptible phase may finish after cancellation is requested. Cancelling observation
of an Operation never cancels the Operation.

Undo is an Intent delivered to a settled Operation. A capability may declare a compensating
capability; the undo Intent creates the reverse Operation under the same parent with its own
Decision, and the original records it as `compensation`. Undo of any Operation whose
capability declares no `compensates` is refused with the typed code `no-compensation`, naming
the effect that remains, so a client that rewinds files or a conversation never claims to have
undone it.

Steering is also an Intent delivered to a running Operation. A capability declares `when_busy`
as steer, queue or reject. Steer applies at the Operation's next safe boundary. Queue waits for
idle. The Operation's log records the admission, so a resumed worker sees the same input.

Restarts are counted against `restart_limit`, a field on every Operation that defaults to five
and that a capability may lower. Recovery increments and `synchronous=FULL`-commits `restarts`
(`resume` entry) *before* dispatching the resumed step or any external bundle RPC, so a
poison-pill input that deterministically panics, OOM-kills or crashes its worker before the next
journal entry hits `restart_limit` and ends `faulted` instead of resuming forever. A lookup writes no entry of its own, so the
recovery that begins one after a process loss counts the loss with a `resume` entry before
calling the provider. A
reconcilable write lost during each lookup until its limit ends `faulted` with its outcome
unknown and its resource still owned (`FORGE_LOOKUP_RESTART_LIMIT`). One lost during its last
run at the limit is looked up once first, and that answer decides how it ends. An Operation resumed after process
loss first fails any step still projected as running and reconciles before continuing. When a
parent Operation or reactive worker waits on child steps that share a bounded concurrency pool,
it releases or suspends its own execution slot (`Slot.suspend()` with priority resume) before
parking so parents can never starve the children they wait on.

Recurring Operations exist for observations and heartbeats. They carry a schedule and a source
budget shared by every recurring Operation on that source. Their retention is `latest-only`:
the log keeps the newest result, a change counter and the previous distinct result. A write's
retention is `full`. Compaction is itself an Operation.

Durable Operations survive clients. An interactive exec session is not an Operation. It has
its own explicit disconnect and signal semantics and is never silently detached.

## Intent

```text
Intent
  parent            Operation ID, or the principal and client for a root request
  key               caller-chosen, stable across retries
  payload_digest    canonical hash of the arguments
  principal         who asked: a person, or an agent delegated by a person with a ceiling
                    and an expiry
  expiry            after which the authority may forget the receipt
```

Rules, each true for every instance:

- Same parent, same key, same payload: the same Operation. Return its ID.
- Same parent, same key, different payload: conflict. Nothing runs. The capability is part
  of the payload, so the same arguments sent to another capability under a used key are a
  conflict too, never the earlier Operation's answer.
- Unknown key at this authority: a new Operation, if admitted. Never a guess that an earlier
  attempt did not happen when the key's receipt has expired or the authority epoch changed.
  That case requires reconciliation.
- A child's key is derived from its position among the parent's children unless the parent
  names one. A non-replayable parent never reruns, so its unfinished children are abandoned
  with everything they own before anything else runs.
- A retry goes to the Intent's accepting authority. An unavailable authority means the
  outcome is unknown to the client. It does not permit sending the Intent to another authority.
- An answer to an interaction is an Intent under the waiting Operation, keyed by attempt. An
  answer for an earlier attempt is refused.

A principal is a person, or a delegation: an agent run acting for a person, carrying the
person's identity, a permission ceiling and an expiry. A delegation never widens past the
person and never outlives its expiry; an Operation created under it records both identities.
Each principal has an admission budget, so an agent's Intents never starve a person's. A
delegation that is about to expire while Operations under it still wait raises a renewal ask
in the person's `decisions` queue; if it expires unrenewed, those Operations end `failed` with
reason `delegation-expired`, and their Leases and children settle as for any failure.

Give-way is an Intent delivered to a daemon's own lifetime Operation. The daemon stops
admitting, finishes non-interruptible phases, releases its busy claims as a clean exit does,
and exits; the build that answers the next connection resumes from the log. Each epoch has
its own lifetime Operation: a clean exit ends it `succeeded`, and after a crash the next
epoch ends it `failed` with reason process loss. Nothing reruns it, so it counts no restart.

Clients persist root Intents before sending them, with the authority and the payload digest,
and keep them across restarts. An unsent draft is not an Intent. An Intent whose response was
lost is queried by key at the same authority. The acceptance transaction binds principal,
key, payload digest, pinned Generations and the Decision in one write.

## Generation

```text
Generation
  subject   registry | bundle | schema | recovery | configuration | daemon | resource | projection
            | contract | policy | prompt | model | build | protocol
  id        the subject's identity
  value     monotonic within the subject, or a digest where content identifies the version
```

An Operation pins the tuple of Generations it read at acceptance: the capability registry, the
bundle digest, the input and output schema digests, the recovery revision beside them, the
configuration, the target resource's version, the daemon epoch, the policy snapshot and, for an
Operation that calls a model, the prompt digest and model configuration. The daemon build and each protocol adapter's revision
are Generations too, pinned by the daemon's lifetime Operation rather than by every Operation.
Everything that shaped a run is pinned, so a run that waits for weeks finishes on the versions
it started with. A precondition is "Generation equals". A stale precondition
rejects the action with a typed reason. In-flight Operations keep their pinned tuple until
they complete or are abandoned. Recovery requires code that resumes the pinned recovery
revision, and equal schemas do not prove it. The revision is derived, never remembered: the
digest of the capability's name, schemas, effect class, the class of the provider its lookups
ask for the Operation's arguments, and a semantic revision a person bumps for a change of
meaning under the same shapes. A build resumes its own revision, or an earlier one an
interrupted history of the build proves: a reconcilable write's arguments with the
disposition its hook answers, replayed in CI. Registration refuses a reconcilable write
without a history of its own revision. Missing compatible code blocks recovery visibly rather
than running an old checkpoint through a new handler because the name matches. The
upgrade package records how it is built.

The `generations` View lists in-flight Operations by pinned Generation. One Intent acts on
them: abandon fails an Operation with recorded consequences, releasing its children and
Leases. It is the only way code that an in-flight Operation pins may be deleted. A change that
deletes a handler first drains or abandons through this View; nothing is kept for a window and
nothing is migrated. The person resubmits abandoned work under the new build, where the Intent
key and the reconcile hook make the resubmission safe.

The kernel's own long-lived Operations are the exception to pinning, so that a change to the
kernel's own schemas never pins the fleet: the daemon's lifetime, each resource's owner and the
recurring reads the daemon creates for itself re-pin at the start of every epoch through the
admitted entry the lifetime Operation already appends, and the `generations` View and the
install check leave them out. A recurring read re-pins under its capability's current tuple
while the build still registers it as a read that takes its arguments. Their input schemas are frozen by a digest test in CI, so the
exception stays visible and small.

The `ownership` View is the fold of those owners: one row per resource the daemon owns or meets
as unaccounted work, naming its owner, what the provider last confirmed, the owned work in
flight, each owned Operation that ended `outcome_unknown` with its age and supported
resolutions, and the last sealed checkpoint. A person resolves an unknown with
`kernel.resource.resolve.v1` on the owner: release with evidence of absence, or observe again
and retry under the original attempt, which reopen the unknown Operation, the only transition
out of a settled state. An unknown that no owner holds keeps its own Lease (F192), and the View
lists it in a row with no owner. The person releases it with evidence of absence by delivering
`kernel.resource.resolve.v1` to that Operation. A parent whose child ended unknown takes the
unknown: it fails with the code `outcome-unknown` and keeps its own Lease. The [ownership ledger](durability/ownership-ledger.md) records how it
is built.

Every persisted record type has a schema digest. A generated catalogue lists them. There are no
migration steps. A writer that does not know a record's Generation refuses to write it. A
reader that meets an entry it cannot read refuses or skips it explicitly, never misreads it,
and a reader that meets an unknown enum value disables the affected action and still displays
the value as unknown. A build that cannot read a store at all starts a new incarnation on an
empty one, as the durability design
says.

Contract, API major and capability versions are negotiated before decoding feature payloads.
Optional fields evolve within a version. Unknown configuration keys name the build that wrote
them and the build needed, and do not stop unrelated features.

## Lease

```text
Lease
  resource     workspace, device, workflow, resource mutation, or a daemon's busy claim
  holder       Operation ID
  generation   resource Generation the holder saw
  fence        monotonic number per resource; every effect call presents it
  expiry       authority-monotonic deadline
```

One holder per resource. A Lease expiring does not release it while the holder can still act.
The holder is stopped or fenced first, then the Lease is released, then a new holder may be
admitted. An expired Lease is fenced only when something waits for it; an owner's Lease and a
busy claim are never fenced by expiry, so expiry alone never frees a resource. A Lease is
bound to the resource Generation, so a replaced device on the same USB path or a recreated
machine with the same name does not satisfy an old Lease.

Instances: a workspace's exclusive writer; a build reader's compatible lease while inputs stay
unchanged; the workflow Lease held by a composite Operation, whose authority is therefore the
workflow owner daemon; a resource's owner Lease, held in owner mode by the kernel's owner
Operation for the resource's life, under which every Operation on that resource holds a
sub-Lease; a daemon's busy claim on an Operation it is executing, which a clean
exit, including give-way, releases and a crash preserves for recovery; and, when the hardware family arrives, a flash or
exclusive serial owner on a device. Automatic transfer of a Lease to another daemon requires
fencing against the real provider and is deferred until that is proven.

## Decision

```text
Decision
  id            recorded in the log and pinned by the Operation
  question      principal and its delegation, action, effect class, resources, destination,
                module facts, and the Intent or step
  layers        default (shipped with the build), organisation-managed, user, workspace,
                module facts, saved approvals
  outcome       allow | deny | ask
  ask           durable request to a person; reply once | always | reject; deadline and
                what happens at it: escalate to another person, deny, or fail the Operation
  saved         patterns an "always" reply added, scoped to a workspace or account
```

Evaluation is one pure function. Statement effects form the lattice `none < allow < ask <
deny`, and the outcome is the join of every matching statement across every layer, so a deny
anywhere wins, an allow can never lower an ask or a deny, and reordering layers cannot change
the outcome. An exception to a deny is written into the deny's own selector, never as a
competing allow. A final `none` is a deny: nothing authorised the action. The build ships a
default layer that allows repeatable reads and asks for writes, so a fresh install works and
every grant is still a statement. Layer order matters for two things only: the trace, and
which ask a saved approval may satisfy. Saved approvals are not statements; they are patterns
applied after the join that turn an `ask` into `allow` when the pattern covers the question
and the ask came from a layer at or below the one the person saved for. An organisation
statement marked `final` is never satisfied by one. A question outside the principal's
delegation ceiling joins `deny` before any layer is read. Modules supply facts to the question.
They cannot replace the evaluation. A refresh of managed policy that fails keeps the last
snapshot and never fails open.

Every effect step records a Decision. Approval of a payload does not authorise a changed
payload. A Decision is re-evaluated for each later retrieval of protected content, so an
evidence handle, an agent's note or a cached result grants nothing by itself. Information
placement is a Decision on a transfer: the destination may be compute, a model provider or a
person, and protected content moves only to destinations the Decision allows.

An Operation that an agent creates for another agent never runs with a broader mode or wider
permission than the creating Operation. Denials are typed.

Asks form a queue. The `decisions` View lists every pending ask for a principal with its
deadline, grouped by subject and Operation tree, so a person reviews a day of agent work in
one pass and answers in batches. A reply to one ask never answers another unless its saved
pattern says so. An ask past its deadline follows its recorded expiry policy and is never
silently allowed. An ask is answered by a person, or by an agent for asks raised by runs it
created within its own ceiling; a run never answers an ask raised under its own delegation.

A readiness checklist is the View that lists the steps that would make a Decision allow an
action and make it available, each with whether it holds, a short detail and the Operation or
interaction that fixes it. Each step is a repeatable-read Operation. The `ask` outcome and its waiting Operation is how a person acts
where Forge cannot see. The secret stays with the person's tool or the browser, apart from a
one-time code sent once to its consumer. Forge observes the result through a later check.

## View

```text
View
  fold          the projection function and its schema Generation
  scope         what the principal may see
  cursor        log position the View reflects
  budget        bytes, rows, or both
  rows          folded records
  coverage      per source: status checked | unchecked | unsupported | unavailable,
                freshness current | stale | unknown with observed and received times,
                and complete, whether retrieval finished
  evidence      references with selectors for deeper reads
  contradictions disagreements between sources, with provenance
  omissions     what the budget cut, with a continuation
```

The coverage vocabulary is the agent workflows plan's and is not restated elsewhere. An empty
result is a checked, complete source with no rows. A row may carry its own coverage entry when
sources differ per row.

A View is a pure fold over the log. It is rebuilt from the log when its fold's Generation
changes, and rebuild verifies the last sequence and schema it folded. A client asks for a View
at a cursor and then follows events after it. An expired cursor returns a bounded snapshot,
never an unbounded one, and concurrent resnapshots of the same `(View, seq)` share one
`singleflight` build so lagging followers never stampede the authority. A slow subscriber gets a resnapshot instruction, not a stalled feed.
Raw output such as build logs has its own channel and never travels inside event frames.
Cross-View reads must be tear-free: a client, UI or agent that combines facts from multiple
Views either aligns them at the same monotonic `Cursor` (`(authority, epoch, seq)`) or reads one
kernel-folded composite View / evidence packet (`PacketDecl`) evaluated atomically at one `seq`—never
an unaligned join of independent live watches. Unchanged recurring observations short-circuit on
canonical RFC 8785 `Digest` equality (updating live `observed_at` freshness without appending
redundant log entries or advancing downstream cursors), and reactive stream consumers advance
their persisted cursor only *after* any coalesced or debounced window commits its outcome.

Coverage rules hold for every View. Empty, unavailable, stale and incomplete are different
facts and are never folded into one. A count never reveals hidden rows. Contradictions between
sources stay in the View with their provenance. A smaller View that hides a conflict or a
missing source is wrong, not efficient. A value is retained in full before a bounded View of
it is published. If retention fails, the Operation fails rather than publishing lossy success.

Instances: the fleet catalogue; a resource or Operation detail; the agent's evidence packet;
the resume View of a composite Operation; a readiness checklist; the `decisions` queue; the
`generations` View of in-flight work; a notification, which is a
fold rule naming a subject so a subject keeps only its latest alert, and whose first fold of a
new observation never alerts. Agent notes enter the log as note Intents that the authority
admits and appends; a View shows them apart from verified entries.

The journal is also the trajectory. An Operation tree exports as OpenTelemetry spans and as an
agent trajectory file without a second recording, so evaluation, replay and attribution are
Views over past Operations rather than separate systems. Export formats are adapters pinned to
a revision, since the conventions are still moving.

## The invocation pipeline

Every Intent passes these stages in this order. Modules add inputs at the stages marked
module and cannot reorder or skip a kernel stage.

1. Admit: validate the Intent against its capability's schema Generation. Deduplicate by key.
   Charge the principal's admission budget.
2. Decide: evaluate the Decision. (module inputs) `ask` jumps to Record with the Operation in
   `waiting` on input, and the pipeline resumes from Pin when the reply Intent arrives.
3. Pin: read the Generation tuple. Reject stale preconditions.
4. Acquire: take the Leases the capability declares.
5. Record: append acceptance and intent. Return the Operation ID.
6. Execute: run the effect through a worker leased by effect class and provider instance.
   (module transformers, around only, never reordering guards)
7. Publish: record receipt and result, append them to the publication outbox, fold Views and
   notify subscribers.
8. Settle: release Leases, settle children, mark the terminal state.

"Outbox" means only the publication queue that replication and subscribers read. The worker
that runs effects by class is the effect worker.

Guards that deny or abstain cannot be reordered by modules. An observer that only watches must
pass the call through unchanged. The result entry is frozen once published.

## One mechanism per noun

The nouns collapse further when each has one algorithm behind it. These are the mechanisms M0
builds, and the reason the kernel can stay small while everything above it changes.

| Mechanism | What it replaces | Shape |
| --- | --- | --- |
| Wake index | Timers, child completion callbacks, lease waiters, interaction waiters, webhook handlers, schedule loops | One table of (subject, waiting Operation, policy group), indexed by subject and, for `time:` subjects, by instant. Waking appends an admitted entry. The index is a fold of the log, so recovery rebuilds it |
| Keyed-latest fold | The fleet catalogue, `latest-only` retention, notification rules, readiness checklists, the `decisions` queue, the `generations` View, heartbeat liveness | Group entries by a key, keep the newest and the previous distinct value with a change count, carry coverage per source, cut by budget with a continuation. A notification is this fold plus a predicate over (previous, current); "first fold never alerts" is `previous == nil`. Most Views are a fold specification in data; only the resume View and evidence packets are compiled folds |
| Decision lattice | Per-rule code, load-order precedence, special cases for saved approvals | Effects form `none < allow < ask < deny` and the outcome is the join of every matching statement across layers, so an allow can never lower a deny and reordering layers cannot change the outcome. Layers matter only for which ask a saved approval may satisfy and for the trace. The evaluator is one pure function over rule files, with the [rule file](fixtures/policy-rules.yaml) and [trace](fixtures/decision-trace.json) as fixtures |
| Fencing number | Lease expiry races, the busy claim, device reattachment, ownership | A Lease carries a monotonic number bound to the resource Generation. Every effect call presents it and the effect worker refuses to begin an effect whose number is not current. The busy claim is a Lease on the Operation. A sub-Lease carries its owner's fence too, so an effect under a fenced owner is refused |
| One bucket | Per-source request budgets, per-principal admission budgets, subscriber stream budgets | One token bucket type keyed by string and stored as a row, refilled on read. View byte budgets are a query parameter, not a bucket |
| One digest | Payload digests, schema digests, policy and prompt Generations, fold identities | RFC 8785 canonical JSON then SHA-256, in one crate the daemon and the client core share, with fixtures decoded from Kotlin, Swift and the CLI |
| One cursor | Per-View cursors, replication offsets, resnapshot | (authority, epoch, seq). Replication ships entries by (authority, seq); replicas run the same folds; a cursor outside the retained range gets a bounded resnapshot |
| Scenarios as data | Hand-written integration tests per feature | Each scenario in [scenarios.md](scenarios.md) is a file like [scenario-s1.yaml](fixtures/scenario-s1.yaml): setup, steps, faults at journal boundaries, expectations and the kernel invariants. The runner executes them against the fake provider under an injectable clock and seeded randomness; the property tests draw random sequences of the same steps and faults and check the invariants after each. The fake provider keeps its own truth ledger of effects, and the invariants about effects are checked against it, never against the kernel's receipts alone. An agent that changes the kernel runs the whole folder |

A new instance that needs a new mechanism is a design smell. Add it to this table only with a
fixture and a scenario.

## Retained by other documents

The core plan owns which daemons are authorities for what, the
compute instances of these nouns, federation of replicas, transport, clients and delivery.
The [capability plan](capabilities.md) owns registration, module lifecycle as Generations,
information sources as recurring Operations and Views, and interaction requests as waiting
Operations. The agent interface owns the Views and Intents an agent uses.
The [scenarios](scenarios.md) test the rules above by injecting faults into real instances.

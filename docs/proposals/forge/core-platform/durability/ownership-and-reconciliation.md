# Ownership and reconciliation: implementation design

Status: proposed, 6 November 2026, and amended on 7 November 2026 by the
architecture review of that week (in Git at `44b432f37`): the
recovery budget bounds pending, owners re-pin each epoch, and an absence needs proof. This
document says how to build M6's ownership and reconciliation packages. The
durability design owns the concepts and the README the three invariants.
Where this document departs from the design, it says so and why.

Both packages change kernel semantics, so they are designed together, as the
delivery plan asks. Nothing here adds a kernel noun or a mechanism.
It extends the Lease, the Operation record, the receipt entry and the reconcile hook. The
daemon is Rust after track R, so the packages are
built in the Rust kernel; the Go files named below are the behaviour it replaces, and the type
sketches are Rust.

## What the code does today

| Fact | Where | Consequence |
| --- | --- | --- |
| Each Operation holds its own Leases. `machine.start.v1`, `machine.stop.v1` and `machine.delete.v1` take an exclusive Lease on the machine. Create, provision and refresh take a workflow Lease in owner mode | `core/machines.go`, `core/lifecycle.go` | When any of them settles, its Lease goes. A start that ends `outcome_unknown` frees the machine for the next write |
| The reconcile hook returns an outcome, a found flag and an error | `kernel/capability.go` (`Reconcile`), `kernel/worker.go` (`end`) | "Not visible yet" and "definitely absent" are one answer. An error becomes unknown, and not found lets recovery run the effect again |
| A machine transition's lookup observes the machine's state | `compute/host/provider.go` (`Lookup`) | A machine already in the asked-for state counts as found, whoever put it there |
| A transition request names the machine and the action only | `kernel/provider.go` (`TransitionRequest`) | The provider cannot tell this attempt from another one |
| The Firecracker backend derives the runtime's request ID from the runtime's own attempt ID | `backend/firecracker/lifecycle.go` (`operationID`) | The runtime can answer about its attempt, not about the Forge Operation that asked |
| A receipt entry holds the provider name and its native answer | `kernel/entry.go` (`ReceiptPayload`) | No record says whether recovery saw completion, absence or nothing |

Three core capabilities have a reconcile hook: the machine transitions, machine delete and the
rules change. The fake provider has two more, and a bundle's reconcilable write uses the same
signature.

## Decision 1: ownership is a Lease relation, not a parent

The design makes an environment one Operation, `environment/<id>`, with start, stop and the
lifecycle as its children. That model has three costs in this code:

- Clients send `machine.start.v1` as a root Intent and find it again by its key. A child is
  deduplicated under its parent, so every client's lookup and every agent's resume would change.
- A parent that should never complete fights the completing-parent rule. The design left this
  check open.
- A parent's journal gains entries for every child for the machine's whole life. The design left
  compaction of such a parent open too.

This design keeps the design's owner Operation and its owner Lease, and changes how work attaches
to it. **An Operation is owned, not parented.** It keeps its own Intent identity and its own
journal. It acts under the owner's Lease through a sub-Lease. Both open checks disappear: the
owner is waiting, not completing, and its journal holds only its own few entries.

### The owner Operation

- **Capability.** `kernel.resource.own.v1`, one of the kernel's own capabilities, like the
  daemon's lifetime. Its principal is the daemon, and the default policy layer allows it for the
  daemon only.
- **Key.** `owner/<kind>/<resource ID>`, with the resource ID the capability's Lease declaration
  derives today. One key means one owner per resource, by the kernel's existing deduplication.
- **Lease.** It holds the resource's Lease in owner mode from creation until release. Placement
  derives capacity and address reservations from owner Leases.
- **State.** It waits on the subject `resource:<id>:released`, so it is never running and never
  completing.
- **Creation.** The kernel creates it inside the batch that admits the first owned Operation on
  the resource. An owned Intent is never accepted without its owner.
- **Generations.** Its input is `{kind, id}` and nothing else, and a CI test pins that schema's
  digest, so the schema cannot drift by accident. Like the lifetime Operation, it re-pins the
  build, protocol and epoch at every `BeginEpoch` through an admitted entry, and the
  `generations` View and the install check leave it out. Without this, every owner would be an
  in-flight Operation pinned for the machine's whole life, and the first kernel schema change
  after thirteen machines had owners would make `forge daemon install` list thirteen
  Operations and refuse. The [kernel](../kernel.md#generation) records the rule for every
  kernel-owned Operation.

### Owned Operations

A capability declares an owned Lease with one new field on its Lease declaration:

```rust
pub struct LeaseDecl {
    pub kind: LeaseResourceKind,
    pub mode: LeaseMode,
    pub resource: fn(&RawValue) -> Result<String, Error>,
    pub names: String,
    pub wait: bool,
    /// Takes this Lease under the resource's owner, creating the owner when the resource
    /// has none. The Operation holds a sub-Lease; the owner keeps the resource.
    pub owned: bool,
}
```

At the Acquire stage an owned declaration takes a sub-Lease. The Lease record gains one field:

```rust
pub struct Lease {
    // ...the existing fields...
    /// The owner Lease this sub-Lease acts under; `None` for an ordinary Lease.
    pub under: Option<String>,
}
```

The Lease table's rules for a sub-Lease:

- Only one exclusive sub-Lease exists under an owner at a time, so a stop that arrives during an
  unfinished start waits for it. `Wait` keeps today's meaning.
- A sub-Lease carries the owner's fence. An effect presents both fences, and either one stale
  refuses it, so a sub-Lease is never current after its owner is fenced.
- Releasing a sub-Lease, whatever the Operation's outcome, leaves the owner Lease in place. This
  is what makes `unknown_retains_ownership` hold.

The Operation record gains `owner`, the owner Operation's ID. The ownership ledger is the fold of
owner Operations with their owned Operations, so it needs no store of its own.

### Release

A capability that ends a resource declares it with `Releases bool`. `machine.delete.v1` is the
first. When a releasing Operation settles `succeeded`, and its last disposition is completed or
absent, the kernel appends the owner's wake on `resource:<id>:released`. The owner then settles
`succeeded` and its Lease goes. A releasing Operation that ends unknown wakes nothing, so the
resource stays owned.

A person resolves an unknown with `kernel.resource.resolve.v1`, an Intent on the owner. It names
the evidence, its author and one action the capability supports: observe again, retry under the
original attempt, or release with evidence of absence. There is no force-success action, as the
design requires.

An unknown keeps what it holds (F192, 19 November 2026). Owned work keeps its owner, as above.
Work that no owner holds, such as `qa.deploy.v1`, `workspace.edit.v1`, `vpn.rule.change.v1` and
`machine.stage.retire.v1`, keeps its own Lease when its outcome is unknown: an interrupted or
lost non-replayable write, a reconcilable write whose lookup cannot say, and a composite whose
child ended unknown, which takes that unknown as `failed` with the code `outcome-unknown`. The
ownership View lists each such Lease as an `unknown` row with no owner. A person releases it
with `kernel.resource.resolve.v1` delivered to the unknown Operation itself, with evidence of
absence: with no owner to reopen it under, that is its one resolution. Neither expiry nor an
abandon releases it, and neither does a cancel: a non-replayable write whose effect began and may
have happened ends unknown when it is stopped, cancel or no cancel, and only one whose effect
never began ends `cancelled`. An idempotent write or a read whose answer is lost keeps nothing,
since it may run again. A family says which of its failures is an unknown write by the code its
result carries: `qa.deploy.v1` fails a build not seen to end with `failed`, since its submissions
have their receipts, and lets the namespace go.

Owned work that follows a sibling's unknown still runs under the owner: the owner holds the
resource, and the next owned write takes the sub-Lease in turn, so keeping the resource makes
the unknown visible and resolvable without holding the owner's later work back.

### Transfer

Ownership moves only by an Intent on the owner, recorded atomically before the previous owner
settles. Remote composition (slice 7) and restore (M6's checkpoint package) are the first
consumers. This design records the rule and builds no transfer yet.

## Decision 2: a typed disposition replaces the found flag

The hook's signature becomes:

```rust
fn reconcile(&self, op: &OperationContext) -> Result<Disposition, Error>;

pub struct Disposition {
    pub kind: DispositionKind, // Completed, Pending, Absent or Unknown
    /// The effect's outcome, for Completed.
    pub outcome: Option<Outcome>,
    /// What the provider saw and for which attempt.
    pub observation: Observation,
    /// How long to wait before observing again, for Pending.
    pub retry: Option<Duration>,
}

pub struct Observation {
    pub attempt: Attempt,        // the attempt identity the provider was asked about
    pub source: String,          // the provider and the read it answered from
    pub revision: Option<String>, // the provider's revision or fence, when it has one
    pub observed_at: Timestamp,
    pub detail: String,
}

pub struct Attempt {
    pub operation: String,
    pub restart: u32,
    pub fence: u64,
}
```

An error from the hook is a failed observation, not an answer. From an evidence-only provider it
is unknown. From an authoritative provider it is pending, within the recovery budget below,
because an unreachable link is not a lying one.

An `absent` answer is an answer only with proof. `observation.revision` must name the provider
revision or fence that shows the earlier request cannot commit later: the runtime daemon's
journal position, for a request ID it has never seen, is such a proof; an empty eventually
consistent listing is not. The kernel reads an `absent` without a revision from an evidence-only
provider as unknown, and the planted bug "retry after an unproven absent" fails the sweep.

### Where the disposition is recorded

The receipt entry gains two optional fields, `disposition` and `observation`. Every reconcile
appends one receipt entry, even when nothing completed, so the journal shows why recovery acted.
No new entry kind is added. Absent is a receipt with no native answer and disposition `absent`.

### What recovery does with it

| Disposition | Recovery |
| --- | --- |
| Completed | Record the receipt and settle without running the effect again |
| Pending | Keep every Lease, wait on a `time:` subject `retry` later, and observe again. Observations are charged to the provider's source bucket. The bound is the provider class's recovery budget from the delivery plan, recorded as the Operation's earliest `time:` subject when it first goes pending: past it the Operation ends `outcome_unknown` with its Leases kept by the owner. No observation counts a restart; `restart_limit` counts process loss only |
| Absent | Run the effect again under the same attempt identity and the current authority, within the restart limit, when the observation carries its proof |
| Unknown | End `outcome_unknown`. The owner keeps the resource. The result names the supported resolutions |

The existing hooks map without changing behaviour where the provider can tell the difference:

| Hook | Today | Becomes |
| --- | --- | --- |
| Machine transition | Found when the machine is in the asked-for state | Completed when the runtime knows the attempt and finished it. Pending when it knows it and has not finished. Absent when it has no record of the attempt. Unknown on Apple, which cannot say |
| Machine delete | Found unless the provider says the machine is absent | Completed when the machine is gone. Absent only when the runtime has no record of the delete attempt |
| Rules change | Found when the gateway shows the rules | Completed or unknown: the gateway is evidence only |
| Fake allocation | Found by Operation identity | All four, so the sweep reaches each one |

### Attempt identity reaches the provider

`TransitionRequest` gains `Attempt`. The Firecracker backend derives the runtime's request ID from
it: a hash of the Forge Operation ID and restart number, instead of the runtime's own attempt
ID. The runtime already journals every request ID before it acts, and refuses a changed request
under the same ID. So a lookup of that ID answers definitively: known and finished, known and
running, or never received. That last answer is absence, which an authoritative provider may give.

## Decision 3: provider classes are declared, then earned

The provider factory gains the provider's class and the chain it relies on:

```rust
pub struct Factory {
    // ...the existing fields...
    /// Authoritative or evidence only. `chain` names each supervisor between the daemon and
    /// the process, each of which adopts by a stable identity on restart.
    pub class: ProviderClass,
    pub chain: Vec<String>,
}
```

An instance's capabilities inherit its class. The rules:

- Registration refuses a reconcilable write on an authoritative provider without a reconcile hook,
  as it refuses one without a hook today.
- An unknown disposition from an authoritative provider is a broken promise. The kernel treats it
  as pending, so nothing is released or repeated, and gives the provider the recovery budget to
  answer properly, as after a restart of the runtime daemon. At the budget's end the Operation
  ends `faulted` with `FORGE_PROVIDER_CLASS_BROKEN`, and the scenario that reached it fails. A
  hook error is not an unknown disposition: at the budget's end it ends `outcome_unknown`, and
  the scenario passes if the invariants hold. The restart limit plays no part in either, so a
  runtime daemon that restarts for thirty seconds during a start ends present with zero
  restarts and no fault.
- The fake provider declares both classes, so the sweep checks both promises.

The Firecracker kind is declared **evidence only** until its live gate proves the chain. In that
gate forged asks the runtime by request ID, and the runtime adopts its VM by VM identity after a
kill of every link. The gate then changes one line. The Apple kind stays evidence only until its helper has a
stable name. This is the [ownership split](../checkpoints-grants-pools.md)
applied to class: the provider states the fact, the gate proves it, and the kernel enforces it.

## The three invariants as code

Each joins `kernel.InvariantNames`, so every scenario step and the crash sweep check it.

| Invariant | Check over one daemon's store |
| --- | --- |
| `accepted_work_has_one_owner` | Every Operation with an owned Lease declaration names exactly one owner Operation. Every resource with an owned Operation not yet released has exactly one owner Lease, held by a waiting owner Operation. No two owner Operations name one resource |
| `no_second_effect_without_absence` | For every Operation, the fake provider's own truth ledger holds at most one more effect than the number of the Operation's receipt entries whose disposition is `absent` with a proving revision. The ledger is the provider's record of what it did, kept apart from the kernel's receipts, so an absence the kernel recorded but the provider never saw cannot satisfy the check |
| `unknown_retains_ownership` | Every owned Operation that settled `outcome_unknown` has its owner Lease still held, unless a later `kernel.resource.resolve.v1` on the owner recorded evidence for its release. Since F192, an Operation no owner holds that settled with its outcome unknown still holds a Lease it took, unless a release on it recorded the evidence. A store written before F192's fix may hold unknowns that released their Leases: a debug daemon stops on them at the commit that touches one, and its rest check reports them; start a fresh store or use a release build, which checks no invariant |

The second one replaces the current `provider_effects_equal_receipts` for reconcilable writes,
which cannot tell a retry after proven absence from a duplicate. The campaign row "empty lookup
precedes the original request's delayed commit" is the case that decided its wording: an
evidence-only provider answers absent from an empty listing, recovery retries, the provider
commits both. Counted against receipts the invariant held with two effects; counted against the
ledger it fails, as it must.

## Existing state

Nothing is migrated. The Rust daemon starts on an empty store, so the questions a Go-store
upgrade would raise do not arise.

- **Existing machines.** At the Rust daemon's first start every running machine is unaccounted
  work under the design's empty-store path, and the person adopts each once; its first owned
  Operation then creates its owner. A machine created later gets its owner with its first owned
  Operation.
- **Contract.** The Operation record gains `owner`, the Lease record `under`, and the receipt
  `disposition` and `observation`. The contract version changes once, with the fixtures and the
  client samples in the same commit.
- **Schema.** The store needs no new table. Leases and entries carry the new fields in their JSON
  from the first Rust store on.

## Tests

- **Unit tests** in the kernel for the sub-Lease rules, owner creation inside the admission batch,
  release and resolution, and each disposition's recovery.
- **The fake provider** answers each disposition on demand, and declares each class.
- **A new scenario file, [S16](../scenarios.md#s16-own-a-machine-through-a-crash), "own a machine
  through a crash".** A start, a stop and a delete on one machine, with the runtime daemon
  unreachable for thirty seconds during the start, a delete that ends unknown and a resolution,
  and an empty listing before a delayed commit on the evidence-only class. The crash sweep then
  kills at every boundary of it and checks all thirteen invariants.
- **The S14 variant** with owners on every machine: a kernel schema change, an install that lists
  none of them, and three epochs with one owner entry per epoch.
- **A planted bug for each invariant**, as the sweep's own proof did: release the owner Lease on an
  unknown child, retry after pending instead of waiting, retry after an unproven absent, count a
  restart on a pending observation, and create two owners for one resource. Each must fail the
  sweep.

## Commit order

Each step passes the full test suite and the crash sweep before the next. All of it is built
in the Rust kernel after track R.

1. **O1: typed disposition.** The signature, the receipt fields with the proof rule on `absent`,
   the recovery table with the recovery budget as the pending bound, every existing hook mapped,
   the fake provider's truth ledger, and `no_second_effect_without_absence` over it. No ownership
   change yet.
2. **O2: attempt identity.** The transition request's attempt and the Firecracker request ID
   derived from it. The runtime's API does not change. Before it, one question to the runtime's
   owner: whether `absent` by request ID stays definitive across a runtime upgrade that changes
   its journal retention.
3. **O3: provider classes.** The factory fields, the registration rule, the broken-class fault at
   the budget's end and both classes on the fake provider. Firecracker and Apple are declared
   evidence only.
4. **O4: owners.** The owner Operation with its frozen schema and epoch re-pin, sub-Leases,
   `owned` and `releases`, the resolve Intent, placement reading owner Leases, the two ownership
   invariants, S16 and the S14 variant.
5. **O5: the machine capabilities move under owners.** Start, stop, delete and the lifecycle
   declare owned Leases, with the planted-bug proofs. The contract and samples change here.
6. **O6: the Firecracker live gate**, on the Linux host when its owner allows: kill each link of the
   chain, then declare the kind authoritative.

## Built: O1

Built on 8 November 2026 in the Rust kernel, from `2c15917a`. R1 and R2 had already built
much of the decision: the `Disposition` enum with `Pending` and a proof on `Absent`, the
receipt's `disposition` member, the budget on a capability and the invariant over the truth
ledger (`rust-workspace.md`, "Disposition, with room for O1 to O5"). O1 finished it and
closed what R2 left open. Ownership did not change.

**What was built where the design left a choice.**

- **The proof reaches the journal.** A receipt with a disposition now carries `observation`:
  the run (`restart`) and `fence` the provider was asked about, the `revision` an absence rests
  on, and `budget_ends` for a pending answer. The provider and its native answer stay the
  receipt's own members, and the entry's instant is the observation's. The design sketched
  `source`, `observed_at` and `detail` in the observation; they are those three members, so
  they are not repeated.
- **An empty revision proves nothing.** `ProviderRevision` has no public field and refuses empty
  text, and `Disposition::absent(observation, revision)` is how every hook builds an absence:
  an empty revision makes the answer `Unknown`. So "an `absent` without proof is not a
  disposition the kernel accepts" holds in the type, not in a check.
- **The recovery table is one enum.** `crate::reconcile::Recovery` has four rows, `Settle`,
  `ObserveAgain`, `RunAgain` and `EndUnknown`, and one function builds the row from the
  answer. The kernel's step does what the row says. `EndUnknown` names why: the provider cannot
  say, the lookup failed, or the budget ran out (`Unresolved`).
- **The budget runs from the first pending answer.** R1 counted it from the interrupted run's
  `effect_begun`, so a daemon down longer than the budget ended an Operation unknown without
  asking anyone. The first pending answer now sets the budget's end and records it in its
  receipt, and every later pending answer carries it, so a later build reads the same bound.
  The last observation falls at the budget's end, not past it, and a provider that answers
  pending with no delay is asked again after one second at the earliest. No observation counts
  a restart.
- **A lost answer is looked up.** A reconcilable write whose run answers `outcome-unknown`, an
  effect whose answer was lost on the way back, failed with its Leases released. Now the next
  step asks the provider about the same attempt, as recovery after a process loss does. No
  process was lost, so the restart limit is neither counted nor checked. A write that is not
  reconcilable has no lookup, and its lost answer fails it with the code `outcome-unknown`. An
  idempotent write then releases its Leases, since it may run again. Since F192 (19 November
  2026) a non-replayable write keeps them: its outcome is unknown, and
  unknown work remains owned until a
  person resolves it.
- **A failed lookup is unknown.** Until O3 declares classes, every provider is read as evidence
  only, so a hook error ends `outcome_unknown` with the resource kept. O3 makes it pending
  within the budget for an authoritative provider.
- **The invariant reads the journal.** `no_second_effect_without_absence` counts only `absent`
  receipts whose observation names a revision, and an `absent` receipt without one fails it
  whatever the ledger holds. R2 read the proof from the kernel's types, because the journal
  dropped it.
- **The sweep kills between an answer and its receipt.** See below.
- **The fake forgets attempts on demand.** `Attempts::Forgotten` makes a transition or an
  allocation asked again new work, performed again, while the earlier work still lands. The
  sweep runs against it, so one effect per Operation is the kernel's doing and not the fake's
  keying. The conformance suite fails the mode on its duplicate-Intent line.

**State machines made explicit.** The recovery table, which was four `match` arms in the
kernel's answer handler with the budget check inline, is `Recovery` with its rows and
`Unresolved` with the three ways a lookup ends unknown. A sweep boundary is `After::Entry` or
`After::Answer`, where it was an entry kind alone. The fake's attempt keying is
`Attempts::{Keyed, Forgotten}`.

**Every existing hook, mapped.** No hook's answers changed. What each one's revision rests on:

| Hook | Completed | Pending | Absent, and what its revision rests on | Unknown |
| --- | --- | --- | --- | --- |
| Fake allocation and transition | The work under the attempt is performed | The work is not ready | The ledger's position: no work under the attempt | The work failed |
| Firecracker start | The launch under the request ID booted or runs | Not used: a start left preparing is absent | The launch history's position holds no launch under the request ID, or the launch rests at a preparing stage with no request driving it, so the same request continues it | A launch that never booted |
| Firecracker stop | The machine is stopped | Not used | The machine's observed state: running, or stopping with the stop unfinished | Any other state |
| Apple start and stop | The machine is in the target state | Not used | The listing's state: where the attempt begins | Neither |
| Machine delete | The machine is gone | Not used | The instance still lists the machine | Not used |
| Machine lifecycle stages | The stage's work is in place | Not used | The stage's read finds nothing in place | Not used |
| VPN rules change | The gateway shows the rules | Not used | The rules read do not show the change | Not used |

**Design claims that failed in practice.**

- **The sweep could not see the bug it was meant to catch.** The design says the planted bug
  "retry after an unproven absent" fails the sweep. Over the fourteen files no kill landed
  while a reconcilable write's effect was in flight: every journal boundary falls before
  dispatch, where nothing reached the provider, or after the receipt. A kernel planted to rerun
  without its lookup passed every file, against the keyed fake and against one that forgets
  attempts alike. The world now counts one more boundary per reconcilable write, between the
  provider's answer and the transaction that records it, where the effect happened and the
  journal does not say so. The planted rerun then fails `no_second_effect_without_absence` at
  six kill points, all such answers, in S1, S2, S10 and S15.
- **"Retry after an unproven absent" cannot be planted.** An absence without a revision cannot
  be built, so the bug does not compile. The planted bug is the rerun without a lookup.
- **No swept file reaches a pending answer.** A pending answer needs a lookup while remote work
  is still under way, and no file has a boundary in that window: S2's remote allocation is the
  only work that takes time, and nothing else on its daemon commits while it runs. The kernel's
  integration tests cover the pending rows. S16's first two steps reach them once O3 lands
  (finding F42).
- **Four hooks' revisions are state reads, not journal positions.** The design maps the delete
  to "absent only when the runtime has no record of the delete attempt" and the rules change to
  "completed or unknown". In practice only the fake and the Firecracker start read a record of
  the attempt. The Firecracker stop, the Apple transitions, the delete, the stages and the rules
  change read the target's state, and their absence is honest only because each action
  converges: asking again under the same attempt cannot do it twice. O1 keeps their answers,
  which R2 chose so that an interrupted stop or rule change finishes without a person. O3
  decides whether an evidence-only provider's state read is a proof (finding F40).

**The gate.** `make -C cli rust forged-rust` passes. The sweep over S1 to S4 and S6 to S15
reaches 689 distinct boundaries in 290 kill points with no failure and every one of the eleven
invariants, up from 682 in 283: the seven new boundaries are the reconcilable writes' answers.
`no_second_effect_without_absence` breaks at no boundary of the correct kernel, against
providers that forget attempts. S16 stays blocked, now on O3 to O5.

## Built: O2

Built on 8 November 2026, after O1. R2 had already handed the attempt to every provider call
and keyed the Firecracker start at the runtime by its Operation (`rust-r2.md`, "A start is keyed
at the runtime by its Operation"). O2 made the request ID the attempt's and made the open
retention question a state in the code. The runtime's API did not change.

**What was built where the design left a choice.**

- **The attempt travels beside the request, not inside it.** The design adds `Attempt` to
  `TransitionRequest`. In Rust every provider call takes an `OperationContext` that carries the
  attempt, the allocator's and the executor's too, and a reconcile read takes the request beside
  it. A second copy inside the request could disagree with the first, so the request stays the
  machine, the action and the Generation.
- **The request ID is the attempt's.** `request_id(&Attempt)` is 32 hexadecimal digits of the
  SHA-256 of the Operation ID and the restart number. The fence is not part of it: it moves when
  a lost worker is fenced, and the attempt stays the same. The kernel presents restart zero for
  a reconcilable write's whole life, so a run, a rerun after a proven absence and every lookup
  of one Operation name one launch. The ID differs from R2's, which hashed the Operation alone.
  Installing O1 starts a new store with nothing in flight, so no launch is left under an old ID.
- **The retention assumption is a state.** `RequestRetention::WithinOneGeneration` is the
  assumption, and `RequestRetention::ASSUMED` is what the instance uses. A runtime generation is
  the protocol and registry schema `/v1/status` reports (`RuntimeGeneration`), and the instance
  remembers the last one it read. A launch history with no launch under the request is
  `HistoryAbsence::Proven`, whose revision names the generation, the history's position and the
  request, unless the generation changed since the instance's last read. That is
  `HistoryAbsence::GenerationChanged`, and the lookup answers unknown. The revision reaches the
  journal through O1's receipt, so a person reading an absence sees the generation it was read
  under.
- **The stop keeps no request ID.** The runtime keys only starts. A stop's lookup stays the
  machine's observed state (finding F40).

**Design claims that failed in practice.**

- **"`TransitionRequest` gains `Attempt`" was already true in effect** through R2's
  `OperationContext`. Nothing changed in `forge-compute`.
- **The restart number in the hash is always zero for a reconcilable write**, because this kernel
  presents one attempt for an Operation's whole life. It stays in the hash so that a run under
  another restart, as an idempotent write's rerun is, names another launch and never reuses one.
- **The generation check sees only an upgrade between two reads by one process.** A daemon
  restarted across a runtime upgrade reads the new generation first and has nothing to compare it
  with. That is the case decision 8 leaves open.

**The gate.** `make -C cli rust forged-rust` passes. The sweep is unchanged at 689 distinct
boundaries in 290 kill points with no failure: the fake keeps its work by Operation and the
Firecracker kind is not swept. The kind's tests pin the ID, the same under a moved fence and
another under another restart, the three retention answers, and a lookup over a fake runtime
whose registry schema moves between two reads, which answers unknown where it answered absent.

**State machines made explicit.** The retention assumption is `RequestRetention`, and what an
empty history proves is `HistoryAbsence::{Proven, GenerationChanged}`, where R2 built the
absence inline from the history's position.

## Built: O3

Built on 8 November 2026, after O2. Ownership did not change.

**What was built where the design left a choice.**

- **The class is the handler's answer, not the capability's.** One capability, such as
  `machine.start.v1`, runs on every instance its machine names, so a capability has no one
  class. `Reconcilable::class(arguments)` answers the class of the instance the arguments
  name, and the kernel reads every lookup's answer by it. The machines family answers its
  instance's class; the default is evidence only, the weaker promise.
- **The chain is part of the authoritative class.** `ProviderClass::Authoritative { chain }`
  carries a `Chain`, which refuses no links and unnamed ones, so an authoritative class always
  names what it rests on. Evidence only carries none.
- **The registration rule moved into types and configuration.** The design's rule, refuse a
  reconcilable write on an authoritative provider without a hook, holds in the type:
  `Effect::ReconcilableWrite` carries its hook. What a registry still refuses is an instance
  claiming a stronger class than its kind declares (`RegistryError::ClassWidened`). A kind's
  factory declares the strongest class it may claim, and an instance inherits or narrows it.
- **A failed lookup on an authoritative provider retries every ten seconds.** A pending
  answer names its own retry; an unknown answer or a failed lookup names none, and a runtime
  daemon restarting takes seconds, so the kernel asks again after
  `UNANSWERED_RETRY`, ten seconds, within the same budget, never past its end. At the
  budget's end a write whose lookups only failed ends `outcome_unknown` with its resource
  held, not `FORGE_PROVIDER_CLASS_BROKEN`: an unreachable link has not lied, and the broken
  class is for an authoritative provider that answers unknown. No failed lookup counts a
  restart. `an_authoritative_providers_failed_lookups_are_pending_and_end_unknown_at_the_budgets_end`
  proves it, and S16's thirty-second outage proves it with zero restarts (F32).
- **The journal says what the kernel read as pending.** A pending receipt carries
  `read_as_pending`, `unknown` or `lookup_failed`, when an authoritative provider answered
  something else and the kernel gave it the budget. A person reading the journal sees the
  broken promise or the unreachable link, not a pending answer the provider never gave.
- **The broken-class fault keeps the resource.** At the budget's end an authoritative unknown
  ends `faulted` with code `outcome-unknown` and `FORGE_PROVIDER_CLASS_BROKEN`, and the
  Operation keeps its resource as an unknown does. `ResultRecorded::outcome_unknown` is the
  one test for "the outcome may have happened", which settling, crash recovery and
  `exclusive_lease_single_holder` read.
- **The fake declares both classes.** The fake kind is authoritative over its own one-link
  chain; an instance is evidence only unless its configuration says `authoritative`. Its new
  fault, `unreachable_for`, loses a write's answer and fails every lookup for a span, as a
  runtime daemon restarting does.
- **Firecracker and Apple are evidence only**, by their factories (decision 2).

**F40 decided: what each hook's absence rests on.** An absence now names its basis, and the
journal keeps it in the receipt's observation:

| Hook | Basis | Why it may answer absent | Class today |
| --- | --- | --- | --- |
| Fake allocation and transition | Attempt record | The ledger holds no work under the attempt | Either, by configuration |
| Firecracker start | Attempt record | The launch history holds no launch under the request ID, or one resting at a preparing stage | Evidence only until O6 |
| Firecracker stop | Converging state | A stop of a machine left running stops it once | Evidence only |
| Apple start and stop | Converging state | The tools keep no key; asking again from the observed state finishes the attempt once | Evidence only |
| Machine delete | Converging state | Deleting a machine the instance still lists deletes it once | The instance's |
| Machine lifecycle stages | Converging state | Each stage put in place again puts the same thing in place | The instance's |
| VPN rules change | Converging state | Applying the same rule again leaves the same rules | Evidence only (the gateway) |

A state read proves an absence only for an action that converges, and only such a hook may
build one, through `Disposition::absent_from_state`. Recovery runs the effect again either
way; the basis is the record a person reads, and the line a future non-converging hook cannot
cross without a record of its attempts. The class does not change the rule: an evidence-only
provider's converging state read is a proof, and an empty listing that names no revision is
not, whatever the class.

**Design claims that failed in practice.**

- **"Registration refuses a reconcilable write on an authoritative provider without a reconcile
  hook"** cannot fail in Rust: the effect class and its hook are one value. The rule that
  remains is the class an instance may claim.
- **"Firecracker is declared evidence only" was already the kernel's reading.** Until O3 every
  provider was read as evidence only, so declaring Firecracker so changed no answer.
- **No swept file reaches an authoritative provider.** Every scenario daemon runs over a fake
  instance declared evidence only, so the sweep still checks one promise. S16's authoritative
  daemon is the first, with O4 and O5 (F42).

**State machines made explicit.** The provider class is `ProviderClass::{Authoritative,
EvidenceOnly}`; the recovery table gained the `Fault` row and the
`Unresolved::UnreachableThroughBudget` reason, and reads each answer by its class in one
exhaustive match; what the kernel read as pending is `ReadAsPending::{Unknown, LookupFailed}`;
and what an absence rests on is `AbsenceBasis::{AttemptRecord, ConvergingState}`.

**The gate.** `make -C cli rust forged-rust` passes. The sweep is unchanged at 689 distinct
boundaries in 290 kill points with no failure: no swept daemon declares itself authoritative.
The kernel's tests cover the class rows: an unreachable authoritative provider is pending for
thirty seconds, then completed with no restart counted for the lookups, and an authoritative
unknown faults at the budget's end with the resource held. The entries Generation moves with
the receipt's `basis` and `read_as_pending`.

## Built: O4

Built on 9 November 2026, after O3, in the kernel (`crate::owner`) and the scenario world.
The machines family's own capabilities move under owners in O5.

**What was built where the design left a choice.**

- **One sub-Lease slot per owned resource.** The Lease table keeps an owner's Lease and the
  one sub-Lease under it in separate slots of the same resource, so the owner never blocks
  its own work and a second owned write meets the first's sub-Lease. A sub-Lease names the
  owner Lease of its own resource or none; one under another resource's owner is refused.
  The fences of both slots share the resource's one sequence, so they only increase.
- **Every exclusive Lease on an owned resource is a sub-Lease.** A capability that declares
  no owned Lease but writes an owned machine, such as a build holding the machine
  exclusively, takes the sub-Lease too, so it takes turns with start and stop. Only an
  owned declaration creates an owner; any other writes as before on a resource that has
  none.
- **Owner keys repeat as `owner/<kind>/<id>/<n>`.** A machine deleted and created again
  under its name gets a new owner; the earlier one keeps its key. One live owner per
  resource is the Lease table's, not the key's.
- **The owner's lifecycle is `OwnerAt::{Unowned, Holding, Releasing}`.** A released owner
  settles at its next step; until then work on the resource waits for its Lease rather than
  acting under an owner about to let go.
- **The release travels in the transaction that settles the releasing Operation.** The
  kernel appends the owner's `resource:<id>:released` event beside the releasing
  Operation's settled entry, so no crash falls between the two. A person's resolution
  appends the evidence and the event to the owner together.
- **The record names its owner.** The intent, acquire and answer entries carry `owner`,
  whichever took the Leases, and the record folds it. `accepted_work_has_one_owner` and
  `unknown_retains_ownership` read it.
- **Unaccounted work is refused before acceptance.** An owned write on a live resource
  the daemon never wrote, with no owner, is refused `FORGE_RESOURCE_UNACCOUNTED` and nothing
  is recorded, unless its capability `adopts`. Adoption is that one owned write.
- **The registration rules.** An owner-mode Lease on a resource is the kernel's; a
  capability declaring one is refused. An owned Lease is an exclusive write on a resource,
  at most one per capability, and only a capability with one releases or adopts.
- **Resolution has one action.** `Resolution::ReleaseWithAbsence` is the one built; a
  resolution names its evidence and its author, and is refused when nothing the owner owns
  ended unknown. Observe again and retry under the original attempt are not built.
- **S16's evidence-only provider answers from its listing.** `Lookups::ByListing` makes the
  fake read only what landed, so an empty listing is an absence with no revision, and
  `delay_next_commit` lets the original request land after the lookup.

**Design claims that failed in practice.**

- **"Make the delete end unknown and resolve it" on the authoritative daemon** contradicts
  O3: an authoritative provider's unknown is read as pending and faults at the budget's end.
  S16's unknown delete and its resolution moved to the evidence-only daemon, and the
  authoritative machine's delete now succeeds and releases its owner.
- **"Kill after `effect_begun`" falls before dispatch.** A kill at that journal boundary
  leaves nothing at the provider, so it cannot show an empty listing before a delayed
  commit. S16's fault kills the daemon after the step dispatched the write instead.
- **"Count a restart on a pending observation" fails no invariant.** S16's outage gives
  three observations, below the restart limit, so `no_effect_begun_after` holds. The bug
  fails S16's own expectation of zero restarts, which its test reads; the sweep does not.
- **"Retry after an unproven absent" still cannot be planted**, as in O1. The planted bugs
  are an owner released on an unknown, a retry after pending, a restart counted on a pending
  observation and a second owner.
- **Placement does not read owner Leases yet.** Placement reads the daemon through its
  Views, and no View shows Leases; the ownership ledger, M6's later package, is that View.
  Until then a machine's capacity is not reserved by its owner.

**State machines made explicit.** The owner's lifecycle is `OwnerAt::{Unowned, Holding,
Releasing}`; where a Lease is taken is `OwnerPlan::{None, Under, Create}`; the Lease table's
slots are the holder and the sub-Lease; the evidence-only fake's reading is
`Lookups::{ByAttempt, ByListing}`; and a resolution is `Resolution::ReleaseWithAbsence`.

**The gate.** `make -C cli rust forged-rust` passes. The sweep covers S1 to S4 and S6 to
S16, nothing blocked: 827 distinct boundaries in 331 kill points with the thirteen invariants
and no failure, up from 689 in 290; the floor ratchets to 827. S16 passes all nine steps, and
the S14 variant's install lists none of three owners, each re-pinned once per epoch through
three epochs. The planted bugs fail as above. The entries Generation moves with `owner` and
the resolve entry.

## Built: O5

Built on 9 November 2026, after O4: the machines family's writes act under owners, and the
contract carries them.

**What was built where the design left a choice.**

- **Start, stop, adoption and delete declare owned Leases; delete releases.** Adoption is
  the one owned write that may create the owner of unaccounted work (`adopts`), so a write on
  a running machine the daemon never started is refused until the person adopts it.
- **Each lifecycle stage declares an owned Lease that waits.** The create, provision and
  refresh composites keep their workflow Lease and take no machine Lease: a create's cleanup
  dispatches a stop as its child, which would be refused if the parent held the machine's one
  sub-Lease. Each stage takes the sub-Lease in turn and waits for a start or stop that holds
  it rather than failing the lifecycle.
- **An owner whose only work failed lets the resource go.** A failed or cancelled owned
  Operation, when nothing else its owner owns succeeded or ended unknown, wakes the owner as a
  release does. Without it a start on a name no machine has, or a create refused before its
  machine existed, would leave an owner holding nothing for good. An owner whose work once
  succeeded keeps the machine through a later failure.
- **The contract change is additive.** The Operation's `owner`, a Lease's `under`, a Lease
  declaration's `owned` and the resolve Intent (`resolution` and `evidence`) are optional or
  new, so `contract_version` stays 7. The Entry's description says the new payload members
  move the entries Generation.
- **Samples by hand.** The two start samples gained `owner`, written by hand because no
  writer produces the kernel samples since R3 (F38); the socket test's start is owned and
  matches them. Rust, Go, Kotlin and Swift were regenerated from the contract, Swift on the
  Mac in a worktree of the branch.

**Design claims that failed in practice.**

- **"The lifecycle declares owned Leases"** cannot mean the composite parents: a parent holding
  the sub-Lease blocks the stop its own cleanup dispatches. The stages declare them instead.
- **The design leaves an owner with no release when its work fails.** Release covers a
  releasing capability and a person's resolution; a failed first write would leave the owner
  holding a resource nothing touched. O5 releases such an owner (decision 14).

- **A machine had two names, and so two owners (F44, fixed after the fold).** A machine
  Lease resolved its name through the machines View, which keeps a name it does not list as
  written. A create by the bare name `int-9400` took its owner on `int-9400`; once a read
  listed the machine as `apple/int-9400`, the next stage found no owner under that name and
  met the machine as unaccounted work, and the create failed. The eval's
  ticket-setup-with-fallback reached it on both hosts, because its kill makes the restart's
  inventory read list the new machine between stages; the recurring read would reach it in
  production. And the resource fold recorded a write under the raw argument, so a bare write
  never marked the qualified row written. Now every machine Lease names the machine as the
  View does when it lists it, else as its instance will (`<kind>/<name>`), and a capability
  with an owned Lease names its resource that way in the fold, the precondition and the
  Decision too (decision 16). `accepted_work_has_one_owner` fails an owner whose resource the
  fold knows by another spelling, and the Go gates kill a create by a bare name between
  stages. The scenario world names every machine qualified, so its sweep checks the
  invariant on all fifteen files but cannot reach the bare name itself; the family's test and
  the gate do.
- **The scripted eval's worlds start machines running** (F45, fixed after the fold). They
  were unaccounted on the scratch daemon's empty store, so a stop or refresh was refused with
  no Intent. The harness adopts them as the person before each run's seq and grant, and
  answers each adoption's ask once, since the pinned saved approvals cover the run's
  writes, not the person's.

**State machines made explicit.** None new: the owner's lifecycle stays `OwnerAt`, and the
abandoned owner's release is one more way into its `Releasing` state.

**The gate.** `make -C cli rust forged-rust contract-check` passes. The machines family's
test refuses a stop on unaccounted work with `FORGE_RESOURCE_UNACCOUNTED`, adopts the machine
under a new owner, and stops it under that owner; the kernel's tests release an owner whose
only work failed and keep one whose work succeeded. The Go gates against `forged-harness`
first failed where they provisioned, created, woke or idle-stopped the harness's running
`apple/int-9313`, which is unaccounted at the first start; each now adopts it first, as a
person does once after an install, and all pass. The sweep is unchanged at 827 distinct
boundaries in 331 kill points: the scenario world's machine writes moved under owners in O4.
Kotlin's `./gradlew check` passes; the Swift sample tests were not run, since the Mac
package needs the client core's binary, which was not built.

## Built: F41, a lost lookup counts a restart

Built on 10 November 2026. A lookup writes no entry of its own, so a process lost during a
reconcilable write's lookup counted no restart. A daemon that died on every lookup asked
again until the service manager's start limit stopped it, and the write never ended.

**What was built.**

- **The recovery that begins a lookup after a process loss counts the loss.** It appends a
  `resume` entry at the next restart count in the transaction that hands the lookup out, as
  a composite's lost scheduling is counted. A run already counts its loss in its
  `effect_begun`. The entry existed, so no record type or member was added and the record
  catalogue's Generation does not move.
- **Where the last loss fell is read from the journal.** `LastLoss::Run` holds while the
  write's last `effect_begun` is newer than any `resume`. It changes to `LastLoss::Lookup`
  when a `resume` is appended, and back to `Run` when the lookup finds the effect absent and
  its `effect_begun` is appended. An effect that runs again after such an absence keeps the
  count the `resume` reached, so one loss counts once.
- **At the restart limit a write lost in a lookup ends unknown and stays owned.** It ends
  `faulted` with the code `outcome-unknown` and the reason `FORGE_LOOKUP_RESTART_LIMIT`. The
  resource stays with the owner, the ownership View lists the unknown, and its next action
  is `kernel.resource.resolve.v1` on the owner. A write lost during its run ends at the limit
  as before, with `FORGE_RESTART_LIMIT`.
- **A write whose provider answered pending is recovered after a process loss.** Its next
  lookup counts the loss like any other. The pending observations themselves still count
  nothing, so a runtime daemon unreachable for thirty seconds counts no restart and faults
  nothing (F32), and the recovery budget still bounds pending answers.
- **What does not count.** A lost answer, an observation after a pending answer and a
  person's observe-again each ask again in the same process, so none counts a restart.

**Design claims that failed in practice.**

- **"`restart_limit` counts process loss only"** was true, but a process loss was only
  counted where an `effect_begun` recorded it. A lookup records nothing, so a loss during one
  was never counted and the limit never stopped a crash loop in a lookup. S19 showed ten
  lookups killed under a limit of five with no restart counted.

**State machines made explicit.** `LastLoss::{Run, Lookup}` in the kernel, and the scenario
world's `Down::Supervised` for a kill a fault arms to recur.

**The gate.** S19 loses a stop's answer and kills the daemon during each of the next ten
lookups. Before the change the stop settled `succeeded` after all ten were killed, with no
restart counted. Now it ends `faulted`, `outcome-unknown`, with `FORGE_LOOKUP_RESTART_LIMIT`
after five restarts and six killed lookups, the owner still holds the machine and the truth
ledger shows one stop. The kernel's
`a_daemon_lost_during_every_lookup_ends_the_write_unknown_at_the_restart_limit` and
`a_process_lost_after_a_pending_answer_counts_one_restart_at_its_next_lookup` pass beside the
existing pending and lost-answer tests. The sweep kills at S19's 50 distinct boundaries in 12
kill points with no failure, and its floor moves from 935 to 988 distinct boundaries. S16
and S17 gained a boundary each where a lookup after a loss writes its `resume`, and the
planted restart counted on a pending observation still fails S16.

## Built: the last run at the restart limit

Built on 10 November 2026, after F41. A reconcilable write lost during its run at the restart
limit ended `faulted` with `FORGE_RESTART_LIMIT` and no lookup. The result said the last
effect's outcome was unknown, but it was not typed unknown, so the ownership View listed
nothing for a person to resolve, and nobody had asked the provider.

**What S20 showed before the change.** The daemon died during a stop's first five runs before
they reached the provider, and each lookup found the stop absent. The sixth run, at the limit
of five, stopped the machine, and the daemon died before it recorded the answer. The stop
ended `faulted` with `FORGE_RESTART_LIMIT`, and its last recorded disposition was the absence
before that run, while the truth ledger held the stop. The owner kept the machine: an owner
lets its resource go only when its work failed or was cancelled, and a fault is neither. So no
second writer could take the resource, and no second effect ran. The defect was the claim,
not the ownership.

**What was built.**

- **At the limit, a write whose last loss fell in its run is looked up once.** Recovery
  appends a `resume` at the count already reached, which counts nothing more, and hands out
  the lookup. `LastLoss` is then `Lookup`, so a loss during this lookup ends the write
  unknown and owned with `FORGE_LOOKUP_RESTART_LIMIT`, as F41 does.
- **The answer decides the end.** Completed settles the write `succeeded`. A proven absence
  ends it `faulted` with `FORGE_RESTART_LIMIT`, and its message says the lookup proved the
  last run absent: the journal then holds the proof, and releasing the resource is safe.
  Unknown ends it unknown and owned. Pending waits within the recovery budget as any pending
  answer does.
- **No run passes the limit.** An effect after a proven absence runs at the count its
  `resume` reached. When a run already began at that count, the write ends instead, so
  `no_effect_begun_after` holds.
- **What did not change.** A read and an idempotent write still end at the limit with
  `FORGE_RESTART_LIMIT`, since running them again is safe and a lookup would add nothing.

**The gate.** S20 settles the stop `succeeded` from the lookup at the limit, after five
restarts, with one stop in the truth ledger and the owner still holding the machine. Before
the change it failed with `stop-1 is faulted, want succeeded` and a last disposition of
`Absent`. The kernel's
`a_write_lost_in_its_last_run_at_the_restart_limit_is_looked_up_before_it_faults` proves the
absent end. Both sweeps run S20 at every boundary.

## Built: O6, the Firecracker live gate

Built on 10 November 2026, with the owner's permission to use a disposable machine on the
Linux host's runtime. `make -C cli live-firecracker-kill`, behind `FORGE_FIRECRACKER_LIVE=1`,
passed at `5cb2103b` with 22 runs and none failed (evidence).

**The machine.** The cheapest honest machine is a clone of the published application base
that boots and is not provisioned. The test daemon cannot make it through
`machine.create.v1`: the Firecracker kind plans a create as the machine stage and then the
database, credentials, companion and services stages, which provision organisation-specific. The installed
CLI's hidden stage command runs the machine stage alone, through a gate that stops after it:
`forge host runtime lifecycle run machine` with a create request clones the base and starts the
machine. So the gate makes `o6-test-kill` that way, with 2048 MiB, and the test daemon adopts
it with `machine.adopt.v1` when it runs. A stopped machine is not unaccounted, so a stopped one
is not adopted, and its first owned write creates its owner. One machine cost 28 to 50 s,
5.6 MB of the pool and about 1 GiB of resident memory. The gate makes one when none stands,
reuses it otherwise, and deletes it at the end.

**The installed daemon.** It lists the machine as unaccounted work while it runs, and refuses a
write on it until a person adopts it there, so its idle sweep cannot stop it. Its inventory
read measures the guest's activity through the CLI. Nobody adopted the machine in the
installed daemon.

**The test daemon.** `forged-harness` with one `firecracker` instance, `o6-test-firecracker`,
in its own home, and no `forge` executable. Without one the instance runs no command in a
guest, so its inventory reads of the other people's machines it lists change nothing. The
driver refuses every write, create and delete on a name without the `o6-test-` prefix.

**The kills.** The harness's death and lost answer, built for the Docker kind, now wrap the
firecracker kind too, and the harness gained a death while a request is in flight. For a
start and for a stop the gate kills `forged-harness` by SIGKILL at each of the 7 journal
boundaries, after the provider's answer and before the receipt, after the runtime answered the
request, and with the request in flight for 1.5 s. Each death is followed by a plain start and
the same key sent again. One run more loses the runtime's answer at the socket with the
daemon alive.

**The truth.** The verdict reads the runtime, not only Forge: the launch history
(`GET /v1/launches/page`, every page, or since 16 November 2026 the machine's own pages with
`?machine=` where the runtime lists `machine-launch-history`), the runtime's observation of the machine and systemd's
view of the current attempt's unit (`systemctl show`, read only). A start passes when it made
at most one launch, every launch under its own request ID, exactly one when it succeeded, and
its unit is active. A stop passes when it made no launch and the machine and its units are
stopped. The runtime observes a running machine `unknown` for moments while its guest's control
channel does not answer, so the gate waits up to a minute for the observation to settle before
it judges. The ownership View's row must show the machine confirmed, or unknown and owned, and
an unknown is resolved by observing again before the next run. Every other machine's launch
history is compared before and after, and a change under a request ID the run made fails the
gate.

**What the gate found in the kind.** A stop killed after `effect_begun`, before the runtime was
asked, was looked up while the runtime observed the running machine `unknown`. The lookup
answered unknown, so the stop ended `outcome_unknown` though no stop had reached the runtime.
The runtime records a stop as desired stopped before it acts, so a machine that still desires
running received none. The stop lookup now answers absent from that state, whatever the
machine is observed as, and the rerun converges
(`a_stop_never_received_reads_absent_while_the_runtime_cannot_reach_the_guest`).

**The class verdict.**

- No lookup answered unknown in the final run. Three answered absent, the two boundaries after
  `effect_begun` and the start whose client died in flight, and each reran under the same
  request ID with one launch in all. Seven answered completed. Before the fix above, one stop
  lookup in one run of four answered unknown.
- `RequestRetention::WithinOneGeneration` cost nothing here: the runtime's generation,
  protocol 1 and registry schema 71, did not change, so every empty history was a proven
  absence. Its cost is latent. After a runtime upgrade an empty history answers unknown, and
  that path was not run.
- The kind stays **evidence only**. The gate proved the daemon's side of the chain against
  the live runtime. It did not prove the runtime's side: F35 is unanswered, so an empty history
  rests on a database whose identity no client can read. The runtime daemon and a VM unit were
  killed by the owner on 11 November 2026, and all three rows below pass
  (results).

**The runtime kills, run by the owner on 11 November 2026.** Each needs root on the host. All
three pass (results).

| Row | Command | What it proves |
| --- | --- | --- |
| The runtime daemon dies while its VMs run | While `o6-test-kill` runs under a launch the test daemon made: `sudo systemctl kill --signal=SIGKILL forge-machined.service`, then let `Restart=on-failure` start it | The VM's own unit `forge-vm-<machine>-<attempt>.service` keeps running with the same invocation ID, the restarted runtime adopts the attempt from its record, and a start's lookup with its own read timeout still finds one launch under the request ID |
| The runtime daemon is unreachable for thirty seconds during a start | With `POST /start` in flight: `sudo systemctl kill --signal=SIGSTOP forge-machined.service`, 30 s, then `--signal=SIGCONT` | The kind answers an unknown outcome, its lookups wait without counting a restart (F32), and the start ends with one launch and zero restarts |
| A VM unit dies | `sudo systemctl kill --signal=SIGKILL forge-vm-<machine>-<attempt>.service` | The runtime observes the attempt's exit, the machines View shows the machine not running, and the next start makes exactly one new launch |

**Design claims that failed in practice.**

- **"Kill each link of the chain, then declare the kind authoritative"** could not be done in
  one step. The daemon's links can be killed without privilege, the runtime's cannot, and F35
  stands, so the one-line class change waits.
- **"A disposable machine through `machine.create.v1`"** does not exist for this kind: its
  create always provisions.
- **The CLI deletes only a running machine without `--force`.** Its destruction analysis reads
  repositories in a running guest, and a stopped machine reports `not-running`. The gate
  forces the delete only when that is the analysis's one issue.

- **"The stop's reconcile read is the machine's observed state"** (O2) left the runtime's
  `unknown` observation unread, and a stop that never reached the runtime ended unknown. The
  desired state is the evidence, and the observed one is not needed.

**What stays on the host by design.** The runtime keeps the records of the three
`o6-test-kill` machines the gate made as `destroyed`, and their 109 launch attempts, since no
launch record is deleted.

## Decisions

1. **Owned, not parented.** Taken on 7 November 2026 with the architecture review's agreement.
   The durability design's paragraph now matches.
2. **Firecracker starts evidence only.** Standing. It becomes authoritative only after its live
   gate, so the first release makes the weaker promise on this host.
3. **Adoption.** Decided by the Rust daemon's empty-store first start: every running machine is
   adopted once through that path, and later machines get their owner lazily, with their first
   owned Operation. No backfill is needed.
4. **The recovery budget runs from the first pending answer.** Taken in O1 on 8 November 2026.
   That answer records the budget's end in its receipt and every later pending answer carries
   it, so the bound is in the journal and a later build reads the same one. Counting from the
   interrupted run, as R1 did, ended an Operation unknown without a lookup after any outage
   longer than the budget.
5. **A lost answer is a lookup, not a failure.** Taken in O1. A reconcilable write whose run
   answers `outcome-unknown` asks its provider about the same attempt, with no restart counted.
6. **The sweep runs against providers that forget attempts, and kills between each
   reconcilable write's answer and its receipt.** Taken in O1. Without both, the sweep cannot
   tell a kernel that looks up from one that reruns blindly.
7. **Hooks whose absence is a state read keep their answers until O3.** Taken in O1. Each of
   them converges, so a rerun under the same attempt cannot act twice, and changing them before
   the classes exist would turn every interrupted stop or rule change into a question for the
   person. O3 decided: see decision 9.
8. **Whether `absent` by request ID stays definitive across a runtime upgrade.** Open: the
   runtime's owner was not available on 8 November 2026. O2 assumes it holds within one runtime
   generation, the protocol and registry schema the runtime reports, and names the assumption
   `RequestRetention::WithinOneGeneration`. If the answer is yes, the generation check goes and
   an empty history proves absence across upgrades. If it is no, a lookup must know the
   generation that took the request, which no process can know after its own restart today:
   forged records the runtime generation with the attempt before dispatch, as a provider's
   member of `effect_begun`, which moves the entries Generation; or the runtime reports the
   oldest position its history keeps, and a history that no longer reaches back to the attempt's
   acceptance answers unknown. Either way Firecracker stays evidence only until O6 (decision 2),
   so O3 reads its answers by that class. Finding F35.
9. **A state read proves an absence only for an action that converges, and says so.** Taken in
   O3 on 8 November 2026, closing F40. The five state-read hooks keep their answers, each now
   built through `Disposition::absent_from_state` and journalled with basis
   `converging_state`; the fake and the Firecracker start answer from a record of attempts.
   The provider's class does not change the rule. Making the five hooks unknown instead would
   turn every interrupted stop, delete, stage or rule change into a question for the person,
   which the converging action makes needless.
10. **An instance narrows its kind's class and never widens it.** Taken in O3. A kind's factory
    declares the strongest class it may claim; the fake's is authoritative over its own chain,
    Firecracker's and Apple's evidence only. Configuring a stronger instance is refused
    (`ClassWidened`). The class a capability is read by is its handler's answer for the
    instance its arguments name.
11. **Every exclusive Lease on an owned resource acts under its owner.** Taken in O4 on
    9 November 2026. Otherwise a machine's owner would block any write that does not declare
    an owned Lease for the machine's whole life; as a sub-Lease it takes turns with owned work.
12. **Writes on unaccounted work are refused, and adoption is the owned write that accounts
    for it.** Taken in O4, as R3 left it to M6. The refusal comes before acceptance, so
    nothing is recorded, and the person adopts the machine with `machine.adopt.v1`.
13. **An unknown delete belongs to an evidence-only provider.** Taken in O4 when S16 ran. An
    authoritative provider's unknown is a broken promise (decision 3, O3), so S16's resolution
    runs on the evidence-only daemon.
14. **An owner whose only work failed releases.** Taken in O5 on 9 November 2026. A failed or
    cancelled owned Operation whose owner owns nothing that succeeded or ended unknown wakes
    the owner, so no owner holds a resource no work touched.
15. **The lifecycle's stages, not its composites, act under the owner.** Taken in O5. A
    composite holding the sub-Lease would block the stop its own cleanup dispatches.
16. **A resource has one name for its whole life.** Taken on 9 November 2026 after O5 folded
    (F44). A machine is named as the machines View names it, `<kind>/<name>`, before the
    View lists it as well as after, and the resource fold, the precondition, the Decision and
    the owner all use that name. The family derives it from its instances, since only the
    family knows which instance a bare name means.

Decisions 17 to 19 are the upgrade package's, in upgrade.

## What's next

1. Done 8 November 2026: track R; O1, the disposition with its proof in the journal; O2,
   the attempt's request ID with decision 8 open; O3, the provider classes with F40
   decided (decision 9); and, on 9 November 2026, O4, owners with S16 swept, and O5, the
   machines family under owners with the contract carrying them.
2. Install once, on both hosts, now that O5 has landed. The entries Generation moved with
   O1, O3 and O4, so the installed store goes aside at the first start and the daemon starts
   a new identity, as R3's did: each host enrols again with its peers. Every running machine
   is unaccounted work in the new store, and a start, stop, delete or lifecycle stage on one is
   refused until the person adopts it with `machine.adopt.v1` (decision 3), which creates its
   owner; a machine at rest is not unaccounted, and its first owned write creates its owner.
   The idle sweep's stop on an unaccounted machine is refused the same way until then.
3. Ask the runtime's owner decision 8's question, and change `RequestRetention` by the answer.
4. Done in part 10 November 2026: O6's daemon-side kills on a disposable machine, all 22
   passing ([built](#built-o6-the-firecracker-live-gate)). The runtime daemon and VM unit
   kills wait for the owner, and the class change waits for them and for F35.
5. Done 10 November 2026: the gap O1 left, a process lost during a lookup counting no
   restart (F41). See [Built: F41](#built-f41-a-lost-lookup-counts-a-restart).
6. Done 9 November 2026: the gaps O4 left, placement reading owner Leases and the resolve
   Intent's observe-again and retry, closed with the [ownership ledger](ownership-ledger.md)
   (F43, decisions 33 to 39).

# The Docker kind: as built

Built on 10 November 2026 in `providers/provider-docker`, compiled into `forged`. It is the third
real provider kind and the first test of provider addition, as the owner decided for M6
(delivery plan). A machine is a container. The kind
fills `Allocator`, `Executor` and deletion, which only the fake filled before (F138). It
captures a stopped machine through `machine.checkpoint.v1` and restores a capture as a new
machine on an engine that needs neither the old container nor its image.

The provider conformance suite passes all 22 parts of its nine lines, with none skipped, both
over a fake engine and live against this host's Docker Engine 29.9.2. Adding the kind touched
six files outside its crate, with 30 lines added and 5 removed. Three of those lines are in
`forged`.

## What was built

| Part | Where |
| --- | --- |
| The typed client of the Engine API on its Unix socket, through the `UnixHttp` that `forged` hands a kind. Every path names API 1.56. An engine whose API version was not recorded is refused before any call | `src/engine.rs`, `src/wire.rs` |
| Ownership: labels, container names and the one test of what is the instance's | `src/owner.rs` |
| `Inventory`, `Lifecycle` with start and stop, and `Allocator` | `src/instance.rs` |
| `Ready`. Until K1 phase 3 a `Provisioner` with the machine stage alone and deletion sat beside it in `src/stages.rs` | `src/ready.rs` |
| `Executor` over the engine's exec | `src/exec.rs` |
| `Exporter`: a capture's bytes out of the engine and back in | `src/export.rs` |
| 31 exchanges recorded live from the engine | `testdata/engine/` |
| A fake engine shaped by the recordings, and one fault layer at the socket used over the fake engine and the live one alike | `tests/common/mod.rs` |
| Fixture, fake-engine and conformance tests | `tests/kind.rs` |
| The live run, behind `FORGE_DOCKER_LIVE=1` | `tests/live.rs` |

An instance is configured under `instances` in `forge.yaml`:

```yaml
instances:
  - id: docker
    kind: docker
    configuration:
      image: busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
      command: ["sh", "-c", "trap 'exit 0' TERM; while true; do sleep 1; done"]
```

The image must be pinned by digest. The other members are `socket`, default
`/var/run/docker.sock`, `prefix`, default `forge-<instance>-`, `arch`, `max_memory_mib` and
`stop_grace_seconds`, default 10.

### The safety rule

Every container the kind creates carries `dev.fairlycertain.somewhere.instance=<instance>`,
`dev.fairlycertain.somewhere.resource=<machine>` and `dev.fairlycertain.somewhere.attempt=<attempt key>`. Its name is the
instance's prefix and the machine's name. A container is the instance's only when the instance
label, a valid resource label and the name all agree. The kind lists only such containers. It
checks every row again after the engine's label filter, so an engine that ignored the filter
would still show it nothing else. Every write first inspects the container by name and is refused
with `FORGE_PROVIDER_TARGET_ABSENT` when the container is not the instance's, before any call
that could change it.

Two tests prove it. Over the fake engine, which is made to ignore the label filter, someone's
`withcontext-postgres`, an unlabelled container under the instance's own prefix and a container
labelled for another instance are never listed. A start, stop, checkpoint, allocator delete and
exec naming each is refused, and the fault layer saw no write. Live,
an instance whose prefix is `withcontext-` lists none of the real `withcontext-*` containers on
this host, by a read alone. A container the test made for another instance under the same prefix
is invisible to the first and every write naming it is refused with no write sent.

## Files touched outside the crate

| File | Lines added | Lines removed | Why |
| --- | --- | --- | --- |
| `Cargo.toml` | 1 | 0 | The workspace member |
| `Cargo.lock` | 18 | 0 | The crate's entry, and `forged`'s edge to it |
| `boundary.toml` | 2 | 1 | The crate's row, `forge-compute` and `forge-kernel` only, and `forged`'s edge |
| `core/compute/src/conformance.rs` | 7 | 4 | The suite's allocation timeout part (see the first failed claim below) |
| `daemon/forged/Cargo.toml` | 1 | 0 | The dependency |
| `daemon/forged/src/serve.rs` | 1 | 0 | The factory in `compose`'s shipped list |

This page is the seventh file. `forged`'s `config.rs` and `vpn.rs` needed no change, because an
instance of any registered kind is configured under `instances` and the VPN route follows the
kind's network constraint. No family, kernel or contract file changed. The Apple kind's commit
touched 14 files outside its crate (F139).

## Organisation-neutral provider contract

The shared contract in `forge-compute` carried an organisation-specific ticket flow (F137). This is what the kind
did with each term it met, as first built. Since K1 phase 3 the kind implements no
`Provisioner`, so it meets none of the stage and request terms: the machines family composes a
create, a restore and a delete from its verbs and refuses the organisation-specific request fields
(provider kinds, phase 3). Its `src` names none of the design's
organisation-specific terms. Since K1 phase 5 the contract carries none either: the stages, the lifecycle
request and `Provisioner` are the machines family's, `Checkout` is the workspace family's, and a
factory declares verbs, not capabilities (provider kinds, phase 5).

| Term | What the kind does |
| --- | --- |
| `Stage::Machine` | Implemented: a container made under the attempt and started |
| `Stage::Database`, `Credentials`, `Companion`, `Repositories`, `Build`, `Stack`, `Services`, `Base` | Refused before any effect, `FORGE_PROVIDER_ACTION_UNSUPPORTED` with constraint `stages: machine`. The family still registers `machine.stage.<stage>.v1` for each, because the instance has a provisioner |
| `LifecycleKind::Create` | Implemented: the plan is `[machine]` |
| `LifecycleKind::Provision`, `Refresh` | Refused in the plan, constraint `lifecycle: create`. `machine.provision.v1` and `machine.refresh.v1` are registered for the instance and fail with that reason |
| `LifecycleRequest.machine`, `memory_mib` | Implemented |
| `LifecycleRequest.from` | Carried with a new meaning: the image ID of a capture of this instance to restore from. In the Firecracker flow it names something else |
| `LifecycleRequest.branch`, `seed`, `resource_profile`, `refresh_db`, `resume`, `repair` | Refused in the plan when set, constraint `create: machine, from, memory_mib` |
| `LifecycleRequest.offline`, `no_credentials`, `no_agent_credentials` | Accepted and ignored: the kind never pushes a credential or fetches anything |
| `Deleted.credentials_removed` | Always false |
| A deletion's "destruction analysis" | Not run. The kind cannot know what work a container holds. Since K1 phase 3 it deletes a stopped or broken machine only, and refuses a running one naming its state. The family stops a running machine first when the caller asks for `force` |
| `Guest`, `GuestDir::Repository` (a path under `~/stack`), `BUSY_PROBE` (ports 8080 and 30000) | Not implemented. The instance serves no `Guest`, so facts, diagnosis, build and test capabilities do not reach it and the idle sweep never stops one of its machines. `idle_since` is always none |
| `Checkout`, `HostReport` | Not implemented. Since K1 phase 5 `Checkout` is the workspace family's, which no kind fills |
| The family's state words `running` and `stopped` | Carried: a container that is `created` or `exited` reads `stopped`, so a row can wake it. `paused`, `restarting`, `removing` and `dead` name themselves and take no action |
| The family capability names the factory lists | `inventory.observe.v1`, `machine.create.v1`, `machine.start.v1`, `machine.stop.v1`, `machine.checkpoint.v1`, `machine.delete.v1`. A new family capability was an edit to this list too. Since K1 phase 5 the factory declares the eight verbs instead (`VERBS`), and the machines family derives the same six, in the same order, from the verbs the instance has |
| `Action` names in refusals | `checkpoint.export` and `checkpoint.import` were added as the actions the exporter's refusals name. They are not capabilities |

## Conformance lines and parts skipped

None, in either run. Every part of every line passed.

| Run | How | Parts passed | Parts skipped |
| --- | --- | --- | --- |
| Fake | `cargo test -p forge-provider-docker` over the fake engine, with the fault layer at the socket and a machine seeded before the suite | 22 of 22 | 0 |
| Live | `FORGE_DOCKER_LIVE=1 cargo test -p forge-provider-docker -- --nocapture` against `/var/run/docker.sock`, through a copy of `forged`'s hyper client | 22 of 22 | 0 |

Both runs include `exact_target_deletion` and `resource_leaks`, which the Firecracker and Apple
kinds skip. Three things make the live run complete, and each is in the test, not in the kind:

- The kind takes no fault points itself. The fault layer in `tests/common/mod.rs` sits at the
  socket. A request held before its effect is never sent. A request held after its effect is
  sent and its answer kept back. A lost answer is sent and then dropped. A failed read answers
  500. The layer counts effects from the engine's answers.
- A machine is seeded before the suite, so the transition parts run.
- The allocation `timeout/hang_before` part passes only because the suite now accepts an unknown
  outcome there, as it already did for transitions.

The suite still leaves out provisioning, guest commands, readiness and checkpoint (F138). The
kind's own tests cover them over the fake engine, and the live run covers create, checkpoint,
export, restore and exec.

The live tests are run by `FORGE_DOCKER_LIVE=1 make -C cli live-docker`, under the live Docker
gates' lock, and `live-docker-kill` runs that target first. Until 10 November 2026 nothing ran
them after a change: the create fix of the kill gate made a lost create answer recover within
its call, and the capture test still expected an unknown outcome from it until unit L1. It now
expects the create to finish running, and a lost start answer to stay unknown and be found.

## Provider class: evidence only

The factory declares `ProviderClass::EvidenceOnly`. The chain of supervisors between `forged` and
a container is `dockerd` on `/var/run/docker.sock`, then `containerd`, then a
`containerd-shim-runc-v2` per container, then `runc`. The engine keeps every container by its ID
across a restart of any link, so adoption by a stable identity holds. The class is still evidence
only, for four reasons:

- No request journal. The engine records no request ID for a create, start, stop, commit or exec.
  Every lookup reads current state.
- Some lookups rested on this process's memory. After a restart, the allocator's lookup of an
  attempt that left no container answered unknown, and an exec asked again under its attempt ran
  again. K1 phase 1 made the allocator's lookups read the engine by the request. K1 phase 4
  removed the exec's session memory: a run's lookup answers unknown, and the family declares
  each command a read, idempotent or non-replayable, so the kernel never runs one again on a
  lookup's say-so (F147).
- `live-restore` is off on this host, so a restart of `dockerd` stops every running container.
  A lookup of a start would then answer absent and the start would run again. That converges,
  but it is not the promise an authoritative class makes.
- No restart of `dockerd` or `containerd` has been tried. Other people's containers run on this
  host's engine, so the gate cannot restart it.

The live kill gate below ran on 10 November 2026. In all 90 runs every lookup answered completed
or absent with its proof, never unknown, and no write happened twice. That is the half of the
authoritative promise the gate can show. It stays evidence only, because the gate shows it only
for a dead `forged`. A restart of the engine is untried, every absence rests on converging state
and not on a record of attempts, and the memory-backed lookups of the allocator and the executor
are not reached by any registered capability, so no gate presses them.

## The live kill gate

`make -C cli live-docker-kill`, with `FORGE_DOCKER_LIVE=1`, proves create, restore, start, stop,
checkpoint and delete against a real process death. The evidence of its run on 10 November 2026
is in the live kill gate record.

Since unit M1 every kill row keeps its restart to observation: the time from the daemon's death,
or with an answer lost from the Intent, to the Operation settled, and to the ownership View
showing the machine confirmed, or for a delete gone. The record summarises each scenario's p50,
p95 and maximum beside the 10-minute recovery budget every machine capability declares, and the
scorecard keeps each p95 as `durability.docker_kill.<scenario>.restart_to_settled@live` and
`restart_to_standing@live`. A row that settles past the budget fails. The kind is evidence only,
and the kernel ends such a write unknown at the budget, so a later settle would mean the budget
did not bound recovery. The Firecracker gate keeps the same under `durability.firecracker_kill`.
On 10 November 2026 every scenario's p95 was between 0.9 and 2.1 s.

A `forged-harness` runs with one `docker` instance, `forge-docker-test-kill`, in its own home,
store, socket and configuration. It has no tailnet and touches no installed daemon. For each
scenario:

1. A dry run with every journal boundary recorded counts the boundaries of the Operation and its
   children: 20 for a create or a restore as one machine stage, 32 since K1 phase 3 made it a machine
   stage and a start, and 7 for a start, stop, checkpoint or delete.
2. For each boundary, the gate brings a new machine to the scenario's starting state, starts the
   daemon with the death armed and sends the Intent. The daemon dies by SIGKILL to itself at the
   counted boundary. The gate starts it again plainly, and sends the same key again, as a client
   that lost its answer would.
3. It does the same with the death after the provider's answer and before the kernel records the
   receipt, and after each engine answer inside the provider's call. Since K1 phase 3 a create
   has two such answers, its machine stage's and its start's, and the container is made in the
   one and started in the other. Its `delete-running` scenario, added in phase 3, deletes a
   running machine with `force`, which the family stops and then deletes in one effect, and
   dies after the stop's answer, between the two.
4. It loses each engine answer once with the daemon alive.

The verdict reads the engine's own events over exactly the run's window, its containers and its
images. It checks the Operation's journal, with each lookup's disposition, and the ownership
View. A write passes when the engine shows it happened at most once, a succeeded Operation shows
it happened exactly once and leaves the container in the right state, an unknown one keeps the
machine owned, and the ownership View is `confirmed` after a write and has no row after a delete.

The kill switch is `daemon/forged/src/death.rs`, built only by the `harness` feature. The existing
harness kill ended the process with `std::process::exit`, which runs the C library's exit
handlers. This one sends SIGKILL, so nothing more runs.

### What the gate found

- **A lost create answer left a machine never started.** Before the fix the row read: `create |
  none: the answer to POST /containers/create lost | succeeded | containers 1, created, create 1
  | FAIL: succeeded with 0 start, not 1`. The kind now finds its container in the same call and
  starts it.
- **A create that died between making the container and starting it ended with the machine
  stopped.** The machines family refused the rerun with `FORGE_MACHINE_EXISTS`, because it knew
  only that the machine existed. Unit G0 fixed it in the family. The machine stage's lookup
  answered `Unfinished` for a container its own attempt made and did not start, and the family let
  that one rerun through (`CreateAdmission::OwnUnfinished`). A machine made by anything else was
  still refused. The row before: `create | after the engine answered POST /containers/create |
  succeeded | containers 1, created, create 1`. After: `... receipt(absent) effect_begun receipt
  ... | succeeded | containers 1, running, create 1, start 1 | pass`, and the same for restore.
  K1 phase 3 retired the third answer and the admission rule: a create is now a machine stage
  that makes the machine and a start child that starts it, so a death between them leaves the
  composite between its children, and the start child runs next.
- **Nothing else.** Every other kill, death and lost answer ended succeeded with one effect.

## The capture and the restore

### The capture

`machine.checkpoint.v1` reaches the kind through `Captures::apply` with
`CaptureRequest::Capture`, its own verb since K1 phase 2 (provider kinds).
Before that phase it went through `Lifecycle::transition` with the action `checkpoint`. The
kind refuses a running machine before any effect, constraint `checkpoint: a stopped machine`. For a stopped one it calls `POST /commit` on the container, not paused, into
the repository named for the machine and the tag `capture-<first 16 digits of the attempt key>`.
The image carries `dev.fairlycertain.somewhere.capture=<attempt key>` beside the instance and resource labels.
The engine also copies the container's own labels onto it.

The receipt's `native` is what the kernel seals as the capture:

```json
{"capture": {"image": "sha256:…", "reference": "forge-docker-test-restore-source:capture-287491f44c977a2c",
  "machine": "source", "container": "…", "attempt": "287491f44c977a2cf9f779f366976bed"}}
```

A capture asked again under the same attempt finds the image by its capture label and answers it
again, marked repeated. When two images carry the same capture attempt, as after a lost answer and
a second commit, the kind keeps the one the tag names and removes the other. The lookup reads the
same label.

The capture outlives `machine.delete.v1`: an image is independent of the container it came from.
No retention rule removes a capture. That is the operator's for now (F57).

### The restore

A capture comes back as a new machine through `machine.create.v1` with `from` naming the
capture's image ID. Since K1 phase 3 the create's machine stage is the kind's restore into a new
machine, `Captures::apply` with `RestoreInto::New`: it checks that the image is one of this
instance's captures, then creates the container from it under the stage's attempt and leaves it
stopped. The create's `machine.start.v1` child then starts it. A restore in place is refused,
`FORGE_PROVIDER_ACTION_UNSUPPORTED`. The new container needs only the image.

For a destination that does not even share the engine's image store, `Captures::export` saves a
capture by its tag as the engine's image tarball (`GET /images/{name}/get`), and
`Captures::import` loads it (`POST /images/load`) and answers the image ID, refusing a tarball
that is not this instance's capture.

The live test proves it end to end. It writes a marker in a running machine, stops it, captures
it with the commit's answer lost, finds the capture from an instance that remembers nothing,
exports 2,221,568 bytes, deletes the machine and removes the image, loads the bytes back under the
same image ID, creates a new machine from it and reads the marker back.

### What an absence proof rests on

Every absence the kind answers has the basis `ConvergingState`. None has the basis
`AttemptRecord`, because the engine keeps no record of attempts. The revision of a create's or a
capture's absence names the engine's ID, version and clock at the read, from `GET /info`. The
revision of a start's or a stop's names the container, its status and its Generation.

| Write | Absent when | Why a second run cannot act twice |
| --- | --- | --- |
| Create, by the allocator or the machine stage | No container of the instance carries the attempt's key | The engine admits one container per name, and the name is the prefix and the machine's name. A late landing of the first request and the rerun meet at the name. The one that loses gets 409, finds the other under the same attempt and answers it |
| Start, stop | The container's state is not the one asked for | Both converge. A start of a running container is 304, as is a stop of a stopped one |
| Checkpoint | No image of the instance carries the capture attempt's key, and the machine is stopped | A commit of a stopped, unchanged container captures the same content under the same tag. A second image of the same attempt is removed |
| Allocator delete | This process asked the delete, and the container still stands at the Generation the delete read | A delete converges. After a restart this lookup answers unknown |
| `machine.delete.v1` | The family's own check: the instance still lists the machine | A delete converges |

Since K1 phase 3 the machine stage's lookup is the allocation's, or the restore's: completed for
a container the attempt made, whether it runs or not, and absent when none carries the
attempt's key. The create's start child then starts the machine, and its own lookup reads the
container's state. A create whose answer is lost answers an unknown outcome, and that lookup finds
it. Before phase 3 the stage made and started the machine in one call, and its lookup had a third
answer, `Unfinished`, for a container the attempt made and did not start. The live kill gate had
found the behaviour before that: `create | none: the answer to POST /containers/create lost |
succeeded | containers 1, created, create 1 | FAIL: succeeded with 0 start, not 1`.

## Design claims that failed in practice

- **"Timeout: a request held before its effect refuses with `FORGE_PROVIDER_TIMEOUT`."** The
  suite asked this of every allocator. A kind that reaches its provider over a socket cannot tell
  a request held before its effect from one held after it. The suite already allowed an unknown
  outcome for transitions, for this reason. It now allows the same for a create, and its reconcile
  read must still state which it was. This is the one shared change the kind forced.
- **"A lookup answers about the same attempt."** The suite hands a lookup the effect's
  `OperationContext`, deadline included, and by then the deadline has passed. The kind's first
  live run timed out every lookup at once. The fake engine had never enforced a timeout, so only
  the real engine showed it. A lookup is now bounded by the client's own read timeout. The
  Firecracker kind's lookup read the deadline the same way, hidden by its fake runtime. Since
  F146 the suite asks a lookup under a context of its own, both fakes refuse a request with no
  time left, and the Firecracker kind reads with its own timeout. A planted kind that bounds its
  lookup by the effect's deadline fails the suite's transition timeout parts.
- **"A kill stops the process at its journal boundary, as a process loss does."** The harness's
  existing kill called `std::process::exit`, which runs the C library's exit handlers and flushes
  standard output. The live kill gate's death is SIGKILL to the process itself, so nothing runs
  after it.
- **"A lookup by content" covers a lost create answer.** A create whose answer was lost left the
  container made and not started, and the lookup found it in place, so the create succeeded with
  a machine never started. The live kill gate found it, and the kind now recovers within the
  call.
- **"`Allocator::reconcile` is the read of an earlier attempt."** It carries no request, unlike
  `Lifecycle::reconcile`, which carries one for exactly this reason. A delete leaves nothing on
  the engine to find, so after a restart the kind cannot tell a delete it did from a create that
  never landed. The kind remembers what it asked in memory and answers unknown after a restart.
  K1 should give the generic verbs their request.
- **"A session opened twice under the same attempt is the same session's work."** The engine keeps
  an exec's record, but lists it on no container and stores no attempt identity on it. The kind
  remembered each attempt's session in memory, and after a restart a repeated exec would run
  again. K1 phase 4 removed that memory. The verb is `Executor::run`, its lookup answers
  unknown, and a stopped container answers that it is not running.
- **"The Docker kind implements `Allocator`, `Executor` and deletion" as M6's proof.** No
  production code calls `Instance::allocator` or `Instance::executor`. `machine.create.v1` and
  `machine.delete.v1` reach an instance only through `Provisioner`, and `machine.checkpoint.v1`
  through `Lifecycle`. Filling the two traits moves F138's measure, but the M6 kill gates prove
  only the `Provisioner` and `Lifecycle` paths. Since K1 phase 3 a create, a restore and a delete
  reach the kind through `Allocator`, `Captures` and `Lifecycle`, and the kill gate proves those
  paths. Since K1 phase 4 the machines and workspace families run commands through `Executor`,
  but only on instances that host organisation-specific guests, so no capability calls Docker's executor yet.
  The conformance suite holds it to the verb.
- **"Restore to an independent destination" through the kernel.** No capability restores a
  machine from a seal. `Kernel::restore` restores the daemon's store, not a machine. The kind's
  restore reaches the provider through `machine.create.v1` with `from`, and the export of a
  capture's bytes has no capability at all (F61). A person or a workflow must read the seal's
  `capture.image` and pass it as `from`.
- **A machine stage's lookup "by content".** A container made under the attempt and not yet started
  is half of the stage's effect, and the lookup had two answers, in place or absent, for it.
  Neither was true, and the family's existence check refused the rerun, so the create ended with a
  stopped machine. `StageLookup` gained a third answer, `Unfinished`, which only the attempt's
  own unfinished work gave. This was a shared change to `forge-compute`, five lines. K1 phase 3
  removed it: a stage that makes one effect needs only two answers.

## As a process (K2)

Since [K2 phase 3](../provider-kinds-k2.md) on 14 November 2026 the kind is not compiled
into `forged`. It runs only as its provider bundle's process, `forge-kind-docker`, which
`make -C cli docker-bundle` installs beside `forge.yaml` and every Docker gate installs in its
home. The crate keeps its library, its fake-engine tests and its live tests, and gains the
executable, its role and `bundle/manifest.json`.

- **Every exchange is the daemon's.** The process asks the daemon for each engine request with
  `deps.http`. The daemon makes it with `forged`'s own client, streams a capture's bytes between
  the engine and the file itself, and refuses the daemon's own sockets. The kill gates' deaths
  after an engine answer and in flight, and the lost answer, therefore act in the daemon as
  before.
- **The kill gate gains two checks.** The bundle's process is killed with its group once the
  engine has answered each engine point, the daemon alive, and the scenario must reach its own
  end. After each death of the daemon, no process of the bundle may be left within 2 seconds.
- **The evidence-only class holds.** A bundle may declare no other class (K2, decision 10).

## What was not verified

- The kill gate runs `forged-harness`, the shipped composition with the harness's additions, not
  the dist `forged`. It does go through `forged`'s own Unix-socket client. The crate's own live run
  still uses a copy of that client.
- A restart of `dockerd` or `containerd` during a write was not tried. Other people's containers
  run on this host's engine.
- The allocator's and the executor's memory-backed lookups after a restart were proven only at
  the provider. K1 phases 1 and 4 removed both, so no lookup of the kind rests on memory.
- The gate kills at every boundary the dry run counts. A boundary that a run reaches only on
  another path, such as a pending lookup's retry, is not counted.
- A capture of a large container was not measured. `Exporter::export` reads the whole tarball into
  memory, up to 1 GiB.
- Images on another engine: the import was proven into the same engine after the image was
  removed, not into a second engine.
- Only API 1.56 on Docker Engine 29.9.2 with the containerd image store, on amd64.
- `busybox@sha256:a7dbc319…` was pulled once for the tests and stays on the host without the
  kind's label.

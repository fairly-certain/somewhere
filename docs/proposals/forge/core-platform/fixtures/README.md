# Kernel design fixtures

Status: design fixtures, 2 November 2026. These are the M0 input, not generated samples. At
M0 the kernel's OpenAPI fragment was merged into
[`contract/openapi.yaml`](../../../../../contract/openapi.yaml), which is now the only copy,
and `make -C cli contract` generated the Go types. The Go fixture test in `cli/internal/contract/contracttest` now
validates every JSON fixture strictly against the contract and decodes it into those
types. Swift (`clients/macos`, through swift-openapi-generator) decodes the same files with the same
instance mapping (Kotlin did too until its module was removed on 15 November 2026), so M0's "every fixture decodes" gate was met on these files. The cutover to
generated samples waits for slice 1: the transport adapter that maps kernel records onto the
wire types is the Go mapping that writes real samples into `contract/samples`, and creating it
before a daemon serves them would be a package without a consumer. When those samples decode
in all three languages, the JSON files here are deleted, the YAML files move to the kernel's
test data, and this README stays as the record of the decisions below.

An object key that starts with an underscore, such as `_note`, `_route` or `_trace`, is a
note for the reader, not wire data. The fixture test strips those keys before it validates
a fixture. The YAML files and `decision-trace.json` have no contract schema, so the test
does not decode them.

Each fixture is one instance of a [kernel](../kernel.md) noun. Writing them forced the
decisions below, which the prose had left open.

| Fixture | Noun and situation |
| --- | --- |
| [intent-start-machine.json](intent-start-machine.json) | Root Intent as the Mac app sends it; `machine.start.v1` stands for the existing wake action |
| [operation-start-accepted.json](operation-start-accepted.json) | The Operation it names, just accepted, with its pinned Generations |
| [journal-start-machine.jsonl](journal-start-machine.jsonl) | The seven entries that Operation writes from acceptance to settlement |
| [operation-provision-composite.json](operation-provision-composite.json) | A composite Operation after one restart, waiting on a child that waits on a person |
| [operation-interaction-vpn-code.json](operation-interaction-vpn-code.json) | The waiting interaction, its answer Intent and the refusal of a stale attempt |
| [operation-faulted-restart-limit.json](operation-faulted-restart-limit.json) | A build that killed its worker five times |
| [operation-outcome-unknown.json](operation-outcome-unknown.json) | A Boat allocation whose receipt never arrived |
| [lease-workspace-writer.json](lease-workspace-writer.json) | The provision's exclusive writer Lease with a second writer waiting; a compatible reader is held beside it and never waits (decision 36) |
| [decision-ask-and-saved.json](decision-ask-and-saved.json) | An agent's delete refused by the user layer into an ask, with a save pattern |
| [decision-access-grant-ask.json](decision-access-grant-ask.json) | A person's `access.grant.v1` of a destination to a machine (D2), asked by the default layer, with a save pattern over the machine's destinations |
| [decision-access-grant-ceiling.json](decision-access-grant-ceiling.json) | An agent run's grant outside its delegation ceiling, denied before any layer is read and asked of nobody (D2) |
| [view-machines.json](view-machines.json) | The fleet View with one current host and one stale host |
| [view-daemon.json](view-daemon.json) | The `daemon` View a client compares its build with: one daemon's heartbeat row after a give-way to a new build |
| [view-resume.json](view-resume.json) | The resume View of the composite for a fresh agent |
| [error-intent-conflict.json](error-intent-conflict.json), [error-stale-generation.json](error-stale-generation.json) | Two refusals that run nothing |
| [operation-waiting-event.json](operation-waiting-event.json) | An agent's Operation waiting on a pipeline event with a time subject as poll fallback |
| [intent-delegated-agent.json](intent-delegated-agent.json) | A root Intent from an agent run acting for a person under a ceiling and expiry |
| [operation-undo-compensation.json](operation-undo-compensation.json) | A create, its undo Intent, the compensating delete, and the refusal for an effect with no compensation |
| [view-decisions.json](view-decisions.json) | The pending-ask queue for a person, with deadlines and expiry policies |
| [view-generations.json](view-generations.json) | In-flight Operations by pinned tuple, with abandon available. The fixture still shows migrate until track R regenerates it |
| [policy-rules.yaml](policy-rules.yaml), [decision-trace.json](decision-trace.json) | One policy layer file and the trace that produced `decision-ask-and-saved.json` |
| [scenario-s1.yaml](scenario-s1.yaml), [scenario-s2.yaml](scenario-s2.yaml) | S1 and S2 as data for the scenario runner, with the kernel invariants every scenario checks |
| [scenario-s6.yaml](scenario-s6.yaml), [scenario-s7.yaml](scenario-s7.yaml), [scenario-s10.yaml](scenario-s10.yaml), [scenario-s14.yaml](scenario-s14.yaml) | The Generation and Decision scenarios as data, in the [scenario file vocabulary](#scenario-file-vocabulary); steps the fake provider cannot run are marked live or blocked |
| [scenario-s9.yaml](scenario-s9.yaml) | S9 as data: a VPN code, a local administrator password and a browser sign-in as interaction requests, a replaced attempt refused, a code sent once to its consumer and never logged, and completion only after a check. The Mac's prompts and the Android app are live steps |
| [scenario-s12.yaml](scenario-s12.yaml) | S12 as data: a steer applied at the next boundary, a queue at idle, a `when_busy: reject` refusal, and a steer applied once after a lost worker and after a killed daemon |
| [scenario-s13.yaml](scenario-s13.yaml) | S13 as data: a run registers its own script, invokes it as a non-replayable capability pinned to its run registry, is the only principal whose Discover names it, and loses it when its grant ends; a wider network grant is denied by the Decision. The guest runtime is live and a registration Decision is blocked |
| [scenario-s15.yaml](scenario-s15.yaml) | S15 as data: an agent run's create undone through its declared compensation under the same parent with its own Decision, a rewind that writes nothing, and an allocation's undo refused naming the effect that remains. Boat's allocation is a live step |
| [scenario-s16.yaml](scenario-s16.yaml) | S16 as data, the acceptance test of the [ownership design](../durability/ownership-and-reconciliation.md): a start, stop and delete under one owner, a start pending while the runtime daemon restarts, an unknown delete resolved with evidence, and an empty listing read as unknown. Every step waits on O1 to O5, so the file is reported blocked |
| [scenario-s17.yaml](scenario-s17.yaml) | S17 as data, the acceptance test of the [checkpoint package](../durability/checkpoint.md): a sealed checkpoint, one interrupted by a runtime outage and one by a daemon kill with the capture in flight, a running machine the runtime will not capture, and a checkpoint the boundary refuses while its owner holds an unknown write. Runs and is swept |
| [scenario-s18.yaml](scenario-s18.yaml) | S18 as data, finding F59 of the [checkpoint package](../durability/checkpoint.md#the-restores-ownership-transfer): a copy taken once a stop is accepted, the original running the stop and lost, the copy restored and established, and the daemon killed before the stop is looked up, on a provider that lists and forgets attempts. Runs and is swept |
| [scenario-s19.yaml](scenario-s19.yaml) | S19 as data, finding F41 of the [ownership design](../durability/ownership-and-reconciliation.md#built-f41-a-lost-lookup-counts-a-restart): a stop's answer lost and the daemon killed during each of the next ten lookups, ending unknown and still owned at the restart limit. Runs and is swept |
| [scenario-s20.yaml](scenario-s20.yaml) | S20 as data: a stop lost during its first five runs before they reach the provider, then during its sixth after it lands, at the restart limit. The kernel looks the last run up and settles it once. See the [ownership design](../durability/ownership-and-reconciliation.md#built-the-last-run-at-the-restart-limit). Runs and is swept |
| [scenario-s21.yaml](scenario-s21.yaml) | S21 as data, finding F50 of unattended recovery: a start pending while the runtime is out of reach, a two-hour sleep that does not spend its budget, and the end once its awake time runs out. Runs and is swept |
| [scenario-s22.yaml](scenario-s22.yaml) | S22 as data, finding F60 of the [checkpoint package](../durability/checkpoint.md#a-composite-between-its-stages): a checkpoint during a refresh's rebuild refused naming the refresh, and one after it settles sealed. Runs and is swept |
| [scenario-s23.yaml](scenario-s23.yaml) | S23 as data, finding F156 of [checkpoint export](../durability/checkpoint-export.md#under-the-sweeps): a checkpoint exported, a second export whose daemon dies twice found under its key, four damaged copies refused before anything is activated, and a second daemon restored in a new home from the export alone, established, its open export run again, the capture imported and a machine made from it. Runs, and is swept by both sweeps, the cuts inside commits and the cuts between an export's file writes |
| [scenario-s24.yaml](scenario-s24.yaml) | S24 as data, finding F192: a non-replayable write that holds its machine's workflow Lease under no owner is interrupted after the provider performed it, ends unknown and keeps the Lease, a second writer is refused, a person releases the Lease on the unknown Operation with `resolve`'s `operation`, and the next write runs. Its journals give `UnknownKeepsLease` a real history. Setup `capabilities` may list `machine.signal.v1`, the scenario world's non-replayable write. Runs, and is swept by both sweeps |
| [scenario-s3.yaml](scenario-s3.yaml) | S3 as data: three sources disagree about a namespace; one goes stale, then unavailable, beside a partial search and a valid empty result, and the agent's packet keeps the contradictions and its evidence links |
| [scenario-s4.yaml](scenario-s4.yaml) | S4 as data: two agents edit and test one workspace, a writer is fenced, a step is reverted and an isolated copy is combined |
| [scenario-s8.yaml](scenario-s8.yaml) | S8 as data on one daemon: three provider instances' listings fold into the fleet View; one's credentials expire, another's listing hangs off the step loop, a burst of starts stays fast and a noisy log stays out of the journal |
| [scenario-s11.yaml](scenario-s11.yaml) | S11 as data: four clients follow one recurring pipelines read; a finished pipeline alerts once through a forged and a dropped webhook, a restart and an empty source budget |
| [client-s1.yaml](client-s1.yaml) | S1 from the client's side: the Rust client core against a scripted fake daemon, with the Intent state expected after each step |
| [view-registry.json](view-registry.json) | Discover for an agent run: a built-in, a Google Docs read, an unsupported capability and the run's own tool |
| [envelope-extension-invoke.json](envelope-extension-invoke.json) | A client invokes a capability it has no type for: descriptor, schema, Intent, result View and three refusals |
| [operation-recurring-pipelines.json](operation-recurring-pipelines.json) | One person's GitLab pipelines observed on a schedule, and the notification fold it feeds, including a first fold |
| [view-evidence-packet.json](view-evidence-packet.json) | The S3 packet: intended, last-deployed and running versions that disagree, with stale, unavailable, partial and empty sources |
| [error-duplicate-identity.json](error-duplicate-identity.json) | An enrollment from a cloned image that claims an existing daemon ID under another Tailscale identity, quarantined |
| [operation-workspace-leases.json](operation-workspace-leases.json) | S4: a test reading beside a writer, and a second writer waiting on the first one's release, then committing the next workspace Generation |
| [delegation-proxy.json](delegation-proxy.json) | A wake carried from the person's daemon to the daemon that owns the machine: the proxy credential, the Intent as the owner receives it, the issuer's and the owner's proxy records, and three refusals |
| [operation-remote-child.json](operation-remote-child.json) | S2 with the child at another authority: the parent's journal from dispatch under a proxy to the replicated settlement that woke it, and the child as the owner admitted it |
| [bundle-lifecycle.json](bundle-lifecycle.json) | S6 in process: a test connector's manifest, Discover before and after the lifecycle Operations loaded it, its invocation through the dynamic envelope paused while its required transport was gone and resumed on its pinned Generation, an upgrade, the module rows through a drain and a refused uninstall, and four refusals (decision 42) |
| [host-subprocess.json](host-subprocess.json) | S6 with the supervised external host: the test connector as a real subprocess over the host protocol, its row's isolation partial, the envelope paused and resumed, a body past `max_result_bytes` as head, tail and artifact, and the isolation lines: killed, silent, flooding and exiting in hello, with an untrusted bundle refused, and the ask exchange: answered, cancelled while it waited and expired (decision 43) |
| [placement-plan.json](placement-plan.json) | Placement across two daemons: the providers catalogue View, a plan with every candidate judged and the first fit selected, its apply carried to the owner and admitted, the ledger after it, and three refusals (decision 41) |

## Decisions these fixtures fix

1. **Identifiers** are prefixed Crockford ULIDs: `op_`, `dmn_`, `ls_`, `dec_` and `ev_` for
   evidence. Resource IDs (`res_`), workspace IDs (`ws_`) and provider-native IDs such as a
   Boat sandbox are provider-shaped strings, not ULIDs. Cursors (`cat_...`) are opaque.
   ULIDs are time-ordered and never reused. Intent keys are caller-chosen strings up to 128
   characters. An interaction attempt is a counter under its waiting Operation, `attempt-1`,
   because it only needs to be unique there and it is the answer's Intent key.
2. **Field and enum spelling** follows the existing contract: snake_case fields, snake_case
   state and effect values (`outcome_unknown`, `reconcilable_write`), kebab-case `ErrorCode`
   values (`intent-conflict`). Timestamps are RFC 3339 in UTC.
3. **Cursor** is an opaque string. The fixtures show `daemon:epoch:seq` so a reader can follow
   them; clients store and return cursors and never parse them.
4. **Generations** are one object with named subjects, including `policy`, `prompt` and
   `model` for anything that shaped a run, and `build` and `protocol` pinned by the daemon's
   lifetime Operation. The kernel's `daemon` subject is the field `daemon_epoch` and its
   `schema` subject is the pair `schema_in` and `schema_out`. Integers are monotonic per subject,
   digests identify content, and the same object appears in an Operation's `pinned` and a
   Decision's `pinned`. A precondition failure reports `expected` and `current`.
5. **Journal entry kinds** are `accepted`, `intent`, `admitted` (cancel, steer, queue, answer,
   undo, migrate, abandon, give-way, event, and per decision 29 wait, progress and child),
   `effect_begun`, `receipt`, `result`, `published`, `settled`, `note` and `resnapshot`. The
   state machine is read from these, so an Operation record is itself a fold.
6. **Coverage** uses the agent workflows plan's enum unchanged: status `checked`, `unchecked`,
   `unsupported` or `unavailable`; freshness `current`, `stale` or `unknown`; plus `complete`
   for whether retrieval finished. `view-machines.json` shows a stale host as `unavailable`
   with last-known rows kept.
7. **Budgets** default to the workflows plan's numbers: 16 KiB for a lifecycle or fleet View,
   8 KiB for an agent packet or resume View, 4 KiB per journal entry. They are query parameters.
   Amendment (2026-11-06, performance review finding 9): a page always holds at least one
   row. A row larger than the byte budget on its own is returned alone, with the
   continuation past it, as decision 28 keeps a row past the budget, never omitted where no
   page could reach it. Following continuations therefore always advances.
   Amendment (2026-11-06, memory-under-load review finding 7): a keyed-latest row's
   `previous` counts inside the budget, and the row is not pinned. A changed 1 MiB value
   is a row of about 2 MiB, larger than the 1 MiB maximum, so the first amendment returns
   it alone on its own page. Counting `previous` outside the budget would let every
   changed row double a page beyond what the client asked for, and make the omitted bytes
   measure something other than the rows. Pinning is kept for the uncertain rows of
   decision 28, which move ahead of the fold's order. The review's omission was measured
   on a build before the first amendment.
8. **Children** carry `key`, nullable `id` until dispatch, their own `authority` and
   `background`. A parent waiting on them lists `operation:<id>:settled` subjects; see 18.
9. **Interaction** is an Operation with an `interaction` block. `secret_path` states how the
   secret moves: `none`, `stdin_once`, `request_body_once` or `stays_with_tool`. The answer is
   an Intent under the waiting Operation keyed by attempt; a stale attempt returns the existing
   `attempt-superseded` code.
10. **Error actions** gain kinds `operation`, `view`, `settings`, `login` and `interaction`
    beside `copy`. `run` is deleted in delivery slice 2 with the app's Terminal path.
11. **Paths live under `/v1` and the contract changes in place.** There are no external
    users, so `ContractVersion` bumps whenever semantics change and nothing is kept for a
    window. The M0 baseline was version 1. Delivery slice 1 made the first bump, to version
    2, when it deleted the legacy machine wake and sleep paths, and every fixture in this
    folder followed. Delivery slice 2 made the second, to version 3, when it deleted
    `OperationEvent`, `OperationStage` and the provision path: journal entries replace them,
    `-o jsonl` prints entries from then on, and every fixture here followed again. Delivery
    slice 3 made the third, to version 4, when it deleted the pipeline, account and AWS
    session routes for the `pipelines`, `accounts` and `aws` Views and their Intents, and
    the fourth, to version 5, when it deleted the QA read routes for the `namespace` and
    `qa-*` Views. Delivery slice 5 made the fifth, to version 6, when it deleted the hostname
    rule and client check routes (`listRules`, `changeRule`, `checkHostname`) for the `rules`
    View and the `vpn.rule.change.v1` and `vpn.client.check.v1` Intents. The Mac Rules area
    read those paths, so removing them changes what a client reads, and every fixture here
    followed.
12. **Views are named**: `machines`, `machine`, `operation`, `resume`, `readiness`,
    `build-record`, `decisions`, `generations`, `daemon`, `registry` (Discover) and
    `notifications` to start; delivery slice 3 adds the observation Views `pipelines`,
    `accounts`, `aws`, `qa-namespaces`, `qa-running`, `qa-deployments` and `qa-builds`, and
    the composed `namespace` and `qa-access`. The name is a string the registry resolves, not a closed enum,
    so a capability can add a View. A View's `fold` digest is its projection schema Generation.
    Amendment (slice 4): `evidence` joins the list as Read evidence, the content one
    `EvidenceRef` retains at a `selector`, within `bytes`, after a fresh information-placement
    Decision to the reader's destination (`model:<harness>` for an agent run). The agent
    calls add no paths: Discover is `registry` with `terms`, `domain` and `target`, Describe
    `registry` with `capability`, Observe `operation` with `operation`, `cursor` and `wait`,
    and an agent run reads under the grant its `Forge-Delegation` header names. `export`
    joins too: its one row is an Operation tree's journal as an ATIF trajectory or OTLP/JSON
    spans, each adapter pinned to the dated revision in the daemon's `protocol` Generations
    (`atif`, `otlp`). The `resume` View carries `view-resume.json`'s members as its one row.
    Amendment (slice 5): `peers` joins the list. It is the keyed-latest fold of the
    `kernel.daemon.enroll.v1` and `kernel.daemon.revoke.v1` Operations a person submits on
    the daemon that keeps the table, one contract `Peer` row per enrolled daemon keyed by
    its ID, and a quarantined duplicate claim under a key of its own (decision 32). The
    shipped default layer now names the daemon's own `lifetime` and `heartbeat`
    capabilities instead of all of `kernel.daemon.*`, so an enrollment is a person's write
    that asks like any other. No path was added, so the contract version stays 5: the peer
    routes under `/v1/peers/` (hello, replicate and snapshot) are a protocol between daemons,
    served only on a daemon's tsnet node and never on its socket, pinned by every lifetime as
    the `peers` protocol Generation, so a client never calls them and the app contract does
    not describe them. The `machines`, `hosts` and `daemon` Views became catalogue Views:
    each row keeps its keyed-latest shape and gains the contract `CatalogueRow` labels
    (`owner`, `origin`, `last_seen`, `owner_freshness`, `reachable`, `revoked`, and for the
    daemon View `daemon_health`, `provider_health` and `last_observation`), and a replicated
    row's source is `origin/source`. The members were added and none changed meaning, so the
    version stays 5 here too. The raw-output channel is not a View: `GET /v1/output/{machine}`
    streams a machine's stack and build logs as newline-delimited `OutputFrame`s
    (`application/x-ndjson`), never as event frames or View rows, decided as an
    `information.transfer` read like the evidence View and recorded on a delegated run's grant.
    It is client-facing, so the contract describes it; it adds a path and two schemas and
    changes nothing a client already reads, so the version stays 5 under decision 11, and a
    daemon that predates it answers 404. The daemon that relays it reads the owner's stream on
    `/v1/peers/output/{machine}`, a fourth route of the `peers` protocol Generation, whose
    revision moved to `2026-11-04.2`; the owner decides that read again as the relaying
    daemon, whose identity is the connection's (slice 7: as the person, under the proxy of
    decision 37). `rules` joins the list: the keyed-latest fold
    of `vpn.rules.observe.v1`, the daemon's recurring read of the work VPN gateway's hostname
    rules through the gateway vpn.placement names, one contract `HostnameRuleRow` per name
    sent through the VPN, direct exception, DNS-only suffix and route, keyed by kind and
    name, and one `gateway` row with the settings they share. Adding the View and its schema
    changed nothing a client read; deleting the three hosted routes it replaces did, so the
    version moved to 6 under decision 11 with that deletion. Amendment (the work VPN switch): `vpn.off.v1` and
    `vpn.on.v1` add no View and no path. `VPNState` gains `off`, which `GET /v1/vpn` reports
    for a gateway the person turned off, and `HostnameCheck.verdict` gains `direct`, for a
    name answered publicly while this computer is off. Both are members added with none
    changed, so the version stays 6; a client that decodes either enum strictly needs the
    new member. Amendment (slice 7, providers and placement): `providers` joins the list as a
    catalogue View, the keyed-latest fold of `providers.observe.v1`, one contract
    `ProviderRow` per configured provider instance keyed by instance, replicated with its
    owner like `machines`, `hosts` and `daemon`; and `placements`, the keyed-latest fold of
    each settled `placement.apply.v1` and `placement.release.v1`, one `PlacementLedger` per
    instance at its own daemon, not replicated. Both are additions, so the version stays 7.
    Amendment (slice 8, modules): `modules` joins the list, the keyed-latest fold by bundle
    of the rows the daemon's own lifecycle Operations settle with, one contract `ModuleRow`
    per bundle this daemon started (decision 42). An addition, so the version stays 7.
    Amendment (slice 9, latency and lag): the daemon's own row of the `daemon` View, as
    `GET /v1/daemon` serves it, gains `load` (contract `DaemonLoad`): `queue_depth`,
    `parked`, `in_flight` by effect class, `exchanges`, `detached`, `steps` (count,
    `last_ms` and `p95_ms` over the last minute) and `streams`, each subscriber stream with
    its `lag_frames`. It is read from memory as the request is served and never written to
    the log, so the heartbeat's result does not change while the daemon idles. An
    addition, so the version stays 7.
13. **`restart_limit`** is a field on every Operation, default 5, so a capability can lower it.
14. **A result on failure** carries `error`, `last_entry` and, for reconcilable writes, `receipt`
    and a `reconcile` block with method, next attempt time and count.
15. **A principal** is a person's account, written `example@mac`, or an agent run written
    `agent:<harness>/<run>` carrying a delegation with `for`, `ceiling`, `expires` and
    `granted_by`. One run has one ceiling. Both identities appear on every Operation created
    under the delegation.
16. **An ask** carries `deadline` and `on_expiry` (`escalate`, `deny` or `fail`) beside its
    replies. The `decisions` View lists pending asks per principal with those fields.
17. **Operation Intents** are `cancel`, `steer`, `queue`, `answer`, `undo`, `abandon` and,
    for a daemon's lifetime Operation, `give-way`. Each is a kernel capability
    `kernel.operation.<kind>.v1` and is posted to `/v1/operations/{id}/intents`. Undo requires
    the capability's `compensates`; abandon records a consequence string. Undo of an effect
    with no compensation returns `no-compensation`. Amended 7 November 2026: `migrate` was
    removed with every migration step; the Go daemon serves it until track R deletes it.
18. **Every wait is a list of subjects.** `waiting.subjects` holds `{subject, satisfied}`,
    `policy` is `any`, `fail_fast` or `all_settled`, `until` is the earliest `time:` subject,
    and `on` is the kind read from the first subject's prefix: `operation:` is children,
    `lease:` lease, `attempt:` input, `time:` time, `daemon:` authority, anything else event.
    One wake index serves all of them.
19. **Policy is a lattice.** Statement effects join as `none < allow < ask < deny` across all
    layers and a final `none` is deny; the rule file and trace show the shape. Saved approvals
    are patterns, not statements, applied after the join; they satisfy an ask only at or below
    the layer the person saved for, and never a `final` organisation statement. A question
    outside the delegation ceiling is deny before any layer is read.
    Note, slice 1: the saved approvals file is `saved-approvals.yaml`,
    beside `forge.yaml` and the user layer's `policy.yaml`. It is a YAML list of patterns,
    each with `scope`, `principal`, `action` and `resources`, the members of
    `kernel.SavedPattern` that `Evaluate` reads (`kernel.ParseSaved`). Its digest joins the
    `policy` Generation.
20. **Scenarios are files.** Each has setup, steps, faults named by journal entry boundary,
    expectations and the shared invariant list. The runner and the property tests consume the
    same files. Setup lists the saved approvals the scenario relies on, in the Decision
    evaluator's pattern shape, so nothing is granted implicitly.
    Client fixtures apply the same idea to the client-runtime contract: `client-*.yaml` files
    script a fake daemon and the client's actions, and the Rust and Swift tests replay them
    through the [Rust client core](../../../../../clients/core/README.md).
    Amendment (7 November 2026, Q2): the files after S1 and S2 add members, each listed in
    the [scenario file vocabulary](#scenario-file-vocabulary), and mark the steps the runner
    does not execute as `live` or `requires`.
21. **A delegation** travels on the Intent and is copied onto the Operation: `for`, `ceiling`,
    `expires`, `granted_by`. The Intent's expiry never exceeds the delegation's.
22. **Discover is the `registry` View** of `CapabilityDescriptor` rows at the 8 KiB agent
    budget. `availability` keeps three facts apart: `supported` (the driver), `available`
    (this installation now) and `decision`, a preview that grants nothing; Invoke records its
    own Decision. Describe is the same View for one capability. Schemas are fixed API at
    `/v1/schemas/{digest}`, with size, depth and time limits and no remote references. A View
    echoes its query in `arguments`.
23. **Capability refusals stay distinct.** `unknown-capability` means nothing by that ID is
    visible to the principal; absent and hidden are refused alike. `capability-unsupported`
    means it is registered and visible but the resolved binding cannot do it, and its Discover
    row names alternatives. A schema digest that no longer matches is `stale-generation` with
    subject `schema`. Nothing runs in any of them.
24. **A run-scoped capability** is named `run.<harness>-<run>.<name>.vN`, has no bundle and
    `visibility: run`, and lives in `run_registry`, a Generation that an Operation invoking it
    pins beside `registry`. Other principals' registry Views omit its row, its count and its
    cursor positions.
25. **The dynamic envelope is the Intent**, with no separate type. A client without a
    generated type renders the form from the `SchemaDocument` and the result from `schema_out`
    when `presentation.renderer` is null. Output past `max_result_bytes` arrives as head, tail,
    `omitted_bytes` and an artifact reference.
26. **A recurring Operation** carries `schedule`: `interval_seconds`, `jitter_seconds`, `budget`
    naming the bucket key `source:<instance>`, `next_at` and `delayed_seconds`. Between reads it
    waits on the next `time:` subject and a trigger subject. `latest_only` keeps the newest read
    in `result` and `retained` with `runs`, `changes` and `previous`. A changed read lists the
    event subjects it appended in `result.events`. Amendment (slice 3): the trigger subject is
    satisfied by an Operation Intent of kind `trigger`, `kernel.operation.trigger.v1`, posted
    to the recurring Operation. It adds a kind to decision 17's list. The kernel admits it
    only from the Operation's owner or the daemon itself; a person reaches a daemon's own
    observation through the host, which admits only the daemon's owner and delivers it as
    the daemon. It is recorded as the admitted `event` entry that satisfies the trigger
    subject, with the trigger's key. It only schedules an early read, which decides what
    changed. Amendment (slice 9): `schedule` may carry `while_failing_seconds`, a shorter
    interval the Operation reads at while its last read failed or its capability says the
    result does not hold, with the jitter scaled to it; the first read that holds returns
    it to `interval_seconds`. It is absent when the capability declares none.
27. **A notification** is a `NotificationRule`, a subject key template with a rows pointer and
    `alert_when` over previous and current, folded into one `NotificationRow` per subject.
    `previous: null` is a first fold and never alerts. `refetch` is what a push message names.
28. **An evidence packet** is a domain View at the 8 KiB budget, named by the module that
    registers it, such as `namespace` for S3. Rows hold one `Observation` per field and source
    with its `meaning`, which is never merged with another. `contradictions` give one value per
    meaning and `cause: unknown` unless a deterministic check settles it. `EvidenceRef` binds
    `ref`, the producing `operation`, the `content` digest and a `selector`, an RFC 6901 JSON
    Pointer into the retained result. `CoverageEntry` gains `observed_at` and `received_at`.
    Rows with a conflict or an unknown value sort first and are never cut. Amendment (slice
    3): the daemon's `namespace` View serves the Observations flat, one row per service,
    field and meaning, each naming its `service` and `field` with its source read's
    `observed_at`, `received_at` and `freshness`; `view-evidence-packet.json` groups the same
    Observations by fact for the agent packet of slice 4. Amendment (slice 4): a View's
    `actions` are the contract's `ErrorAction`, which gains the next action's `target`,
    `reason`, `effect`, `prerequisites` and `unblocks` as optional members; the packet's
    action for the pending deploy names its `capability` and `effect` directly.
29. **The journal suffices to fold the record.** Nothing on an Operation record exists
    outside its entries. `accepted` carries what the acceptance transaction binds: the
    Decision, the pinned tuple, `principal`, `key`, `capability` and `payload_digest`.
    `intent` carries `effect`, `arguments`, `parent`, `expires` and the Leases acquired. A
    worker that reaches a wait appends `admitted` with `intent: wait` naming the subjects and
    policy, and whatever wakes it appends `admitted` naming the subject, so the wake index
    folds from the same entries. Each resume appends another `effect_begun` carrying
    `restart`, so `restarts` is their count minus one and S2's six entries are the first run
    plus five resumes. Progress is `admitted` with `intent: progress` carrying stage,
    completed and total. `accepted_at` is the `accepted` entry's `at`, to the millisecond.
    The record's cursor is the `intent` entry's position, because acceptance is one write.
    A parent records each child it dispatches as `admitted` with `intent: child` (key, then
    the child's ID once accepted), so children fold from the parent's own journal. Decision
    5's list of what `admitted` carries therefore gains `wait`, `progress` and `child`.
30. **Evaluation is per resource.** A question naming several resources is evaluated once per
    resource and the outcome is the join across them, so an allow or a ceiling that covers one
    resource never covers the others, while a deny on any one still wins. A question with no
    resources is evaluated once. A ceiling is a named rule file with `layer: ceiling`; the
    question is within it when the join over the ceiling's statements alone is allow or ask, and
    an unknown ceiling is deny with an empty trace. Saved approvals rank layers
    `default < organisation < user < workspace`; a save satisfies asks from layers at or below
    its scope, never a `final` statement. The offered `save_pattern` is derived: the asking
    statement's action glob, the principal's harness for an agent, and the question's resources
    exactly.
31. **The restart limit wins over the unknown outcome.** A step whose worker dies between
    `effect_begun` and `receipt` on every resume ends `faulted` with reason `restart-limit`
    when the limit is reached, as kernel.md says, and its result records `last_entry:
    effect_begun` and an error saying the last effect's outcome is unknown. Only a
    reconcilable write, whose receipt the kernel looks up by Operation identity first, ends
    `outcome_unknown`. The invariant "provider effects equal receipts" therefore exempts a
    terminal Operation whose result's `last_entry` is `effect_begun`, whether it is
    `outcome_unknown` or `faulted`.
32. **Duplicate identity is a typed refusal.** A claim of an existing daemon ID from a
    different identity is `duplicate-identity`, quarantined, never merged; the holder keeps
    the ID. The error's `identity` block names the `claimed` ID, the Tailscale identity it is
    `held_by`, the one `presented`, and `since`. Its action is an enrollment Intent for a fresh
    identity. Nothing runs.

33. **SSE framing.** On `/v1/events` and `/v1/operations/{id}/events` each frame is one
    journal entry: `id` is the entry's cursor, `event` is the entry kind and `data` is the
    `Entry` JSON. A client resumes with `Last-Event-ID` or `after`. A cursor outside the
    retained range, or a subscriber whose stream bucket is empty, receives one frame with
    `event: resnapshot` and `data: {"cursor", "view", "budget"}` naming the cursor to read
    from and the View to re-read; the stream then continues from that cursor. The bounded
    snapshot is the View at that cursor under its budget, 16 KiB by default, paged by
    continuation, so no snapshot frame is ever larger than a View page and raw output never
    travels in a frame. Amended 6 November: the data also carries `longest_gap`
    (`{"ms", "from", "to"}`), the longest the subscriber left frames it was sent unread
    since the stream began or its last resnapshot, the gap it is in included, so a stalled
    follower's stall is recorded although the frames it missed are never sent and
    compaction may delete their entries. It is absent when no frame waited. An addition
    under decision 11 (logging review 2026-11-06, recommendation 11). Amended again
    6 November: compaction's resnapshot entry on a compacted Operation carries
    `longest_gap` in the same shape, the longest time between two of the Operation's
    consecutive reads up to its newest, carried from each compaction to the next, so a
    schedule's stall stays in the log after the reads around it are deleted. It is absent
    before a second read. An addition under decision 11; an older build reads such an
    entry as one it cannot read (`unreadable.go`).
34. **`view-generations.json` is the CI's record of pinned Generations.** Each row names a
    capability and the input schema digest Operations in flight may pin; `current` names the
    tree's schema for each. `TestTheTreeRunsEveryGenerationTheFixturePins` in
    `cli/internal/core` (`cli/internal/core/pinned_fixture_test.go`, deleted with the Go daemon in R3) fails when
    a row's capability has no handler in the tree, when `current` no longer names the tree's
    schema, or when a row pins a schema other than the tree's. `forge daemon install` makes
    the same check against the machine's live `generations` View through
    `forged --check-store`. Amended 7 November 2026: there are no migration steps. To change a
    pinned capability's input schema, finish or abandon every Operation in flight that pins the
    old digest, then set `current` to the new digest and move the row. Kernel-owned Operations
    (the lifetime, resource owners, the daemon's own reads) are not rows: they re-pin at every
    epoch and their input schemas are frozen by a digest test.
35. **Steer and queue are two admitted entries each.** A steer
    (`kernel.operation.steer.v1`) or a queue (`kernel.operation.queue.v1`) carries
    `arguments`, the argument members it replaces. Its capability's `when_busy` decides:
    `steer` takes both, `queue` takes a queue, and `reject` or none refuses both with
    `when-busy-rejected` and an error `when_busy` block naming the Operation, the capability,
    the declaration and the refused Intent. Only the members the capability declares
    steerable may change. Admission appends `admitted` with `intent: steer` or `queue`, the
    `key`, the members in `arguments`, their `arguments_digest` and the Operation's own
    `decision`. The worker later appends a second entry with the same intent and key,
    `applied` (`boundary` or `idle`), the Operation's whole `arguments` after it and their
    digest, and the record folds those arguments. A steer applies at the next safe boundary,
    a queue only when the Operation also waits on nothing with no owned child in flight, and
    neither inside an effect. The applied entry is the dedupe, so a worker lost between the
    two entries applies the steer once on resume. These are members of `admitted` per
    decision 5, not new entry kinds, so the contract version stays 6.
    [`operation-steer-provision.json`](operation-steer-provision.json) records S12 on
    `machine.provision.v1`, which declares `when_busy: steer` over `offline`.

36. **A workspace is a resource with a Generation the kernel keeps.** Its ID is
    `ws:<machine>#<repositories>`, and its Generation counts the writer steps committed to
    it: each step is `admitted` with `intent: step`, the `workspace`, the `generation` it
    moved to, the `touched` paths (the first 32 of `touched_count`) and the `snapshot`, an
    evidence reference to the touched files' content before the step. A writer holds the
    `exclusive_write` Lease; a compatible read Lease is held beside it, never waits and is
    `invalidated` once a step moves the Generation it was bound to. A declaration that waits
    (`lease_declarations[].waits`) records a held resource as a wait on
    `lease:<id>:released` with no Lease, and the Operation takes its Leases in an
    `admitted` entry with `intent: acquire` once the holder settles. An expired Lease
    another Operation waits for is fenced, never released while its holder can act; the
    holder's journal records `lease:<id>:fenced` as an event, its next effect call is
    refused `SW_LEASE_FENCED`, and its settled entry releases the Lease. A build or test
    result carries `inputs` (`WorkspaceInputs`), `input_stability` (`verified` under a
    private worktree, `unchanged`, or `unverified` with its reason) and `leases`
    (`LeaseBinding`). The machine's database slice and build cache are `resource` Leases,
    `database:<machine>` and `build-cache:<machine>`. These are members of `admitted` per
    decision 5 and schemas beside the others, so the contract version stays 6.
    [`lease-workspace-writer.json`](lease-workspace-writer.json) now shows a second writer
    waiting rather than a reader, and
    [`operation-workspace-leases.json`](operation-workspace-leases.json) records S4's waiting
    writer.

37. **A proxy is an audience-bound delegation of kind `proxy`.** When a daemon carries a
    person's Intent or read to the daemon that owns what it acts on, it records a
    `kernel.delegation.proxy.v1` Operation in its own log as its own principal, with
    `issued` arguments: the `audience`, the person as `principal`, the `scope` and an
    `expires` five minutes ahead (a hypothesis). The credential it presents in the
    `Forge-Proxy` header on the peer routes is a `ProxyCredential`: that record as `proxy`,
    the `issuer` and its `epoch`, the audience, the person, the scope, the expiry and the
    Decision the record was accepted with as `granted_by`. The scope is the one Intent, by
    `action` (its capability), `parent`, `key` and `payload_digest`, or the one read,
    `information.transfer` of `resources` to the reader's own `destination`, so a run's read
    stays a read to its model. The audience admits the credential only from the enrolled
    daemon the connection's Tailscale identity resolves to, as its issuer, only when it is
    the audience, and only before the expiry, refusing `SW_PROXY_AUDIENCE`,
    `SW_PROXY_ISSUER` and `SW_PROXY_EXPIRED` (`delegation-expired`); an unenrolled
    identity is `SW_PEER_UNENROLLED` before the credential is read, so no credential is
    ever re-presented to a third daemon. It records the credential as its own Operation of
    the same capability with `admitted` arguments and admits the Intent or read as the
    person under a delegation with `kind: proxy`, `for`, `ceiling: proxy`, `audience`,
    `via` (the issuer), `proxy` and `scope`: a question outside the scope joins deny before
    any layer is read, and inside it the owner's own policy decides as the person, so an ask
    lands in the person's `decisions` queue there. Each record notes what it carried: an
    `admitted` entry with `intent: proxied` and the `proxied` Operation at its authority,
    or `intent: read` with the Decision that allowed it and the bytes sent. A person is
    carried as decision 39 says. A delegated agent run is carried as itself: its grant
    lives in its own daemon's log, which the owner cannot read, so the issuer checks it is
    in force and the credential carries it as `run` (`ProxyRun`: `grant`, `granted_by`,
    `for`, `ceiling`, `expires`, which the credential never outlives). The owner admits the
    Intent as the run for that person, with `ceiling` set to the grant's ceiling name, and
    decides it inside both the proxy's scope and its own ceiling of that name, so a
    ceiling it does not name denies it; the issuer records what was carried on the run's
    grant as it records the run's reads. A run's relayed reads are still carried as the
    person it acts for, to its model. Replication lets a peer see the Operations admitted under its own proxies
    beside the catalogue capabilities, so the issuer serves their records, keys and events
    from its replica with the owner as `authority`. An ask the owner raises for such an
    Operation is the person's at the issuer too: the wait on an ask's attempt carries the
    `ask` as the Decision raised it, so the issuer folds the replicated Operation's open
    attempt into its own `decisions` View for the principal it is addressed to, with
    `authority` naming the owner and the owner's replication as that source's coverage. An
    answer sent to the issuer is relayed under a fresh proxy for that answer, and the ask's
    `save_pattern` ends `at <owner>`, where an approval is saved and the policy runs.
    `POST /v1/peers/intents` and `GET /v1/peers/intents/{key}` join the peer routes, which
    move to `2026-11-04.3`; an Operation Intent's or a child's `parent` travels in the
    query, since the wire Intent has none. The delegation's members and the schemas are
    additions, so the contract version stays 6.
    [`delegation-proxy.json`](delegation-proxy.json) records a wake carried this way.

38. **A child at another authority is dispatched under a proxy and found by key in the
    replica.** A composite's child whose authority is another daemon goes there under a
    proxy for that one child Intent, with the parent's Operation as its `parent`; the
    child's handler then acts as the person under the owner's own policy, and a proxy never
    covers the children it dispatches. The parent records the child before it is sent and
    the Operation that accepted it after, and waits on `operation:<id>:settled` with the
    wait in its log. To wake the parent and to reattach the child on recovery, the kernel
    finds the child by key: in the replica once it holds the child, so the settlement that
    wakes the parent is the replicated one, and at the child's authority until then. An
    authority that cannot be reached is a stored wait, never a reason for another daemon
    to run the parent: the parent Intent names its authority, the other daemon refuses it
    as `SW_INTENT_OTHER_AUTHORITY`, and the workflow Lease stays with the parent's
    authority. [`operation-remote-child.json`](operation-remote-child.json) records it.

39. **The tailnet login is the person across daemons; the socket principal is the person
    on one host.** A socket principal is `user@host`, so one person is `example@mac` on one
    daemon and `dev-user@linux` on another, and an owner's saved approval for its own
    principal never matches the person's proxied Intent. A proxy credential therefore
    carries its `person` (`ProxyPerson`): `local`, the socket principal on the issuer's
    host, and `login`, the tailnet login the issuer's own enrollment recorded for its node
    (the `login` of its `self` row in `peers`). A tagged node has no login and the
    credential carries none: no login is ever made up, and nothing a caller sends sets
    it. The audience takes the login only when its own enrollment of the issuer recorded
    the same one, refusing `SW_PROXY_LOGIN` otherwise, and refuses a `person.local`
    that is not the principal, or the person a run acts for, as `SW_PROXY_PERSON`. It
    puts the login on the proxy delegation as `login`. The principal stays the socket
    principal: the Intent, the Operation and the ask are recorded under it, and the ask
    is addressed to it, where it is answered (decision 37). Only identity data changes;
    no pipeline stage moves.

    The selector form is `login:<glob>` in a statement's `principal` or a saved approval's
    `principal`. It matches a question under a proxy whose delegation carries a login the
    glob matches, and nothing else; every other principal glob matches the principal
    only, so `*@gmail.com` never matches a login. Saved approvals keyed by an owner's
    local principal still match only that principal. When a `login:` glob decided a layer,
    the Decision's layer records `matched_by: login`, as do the trace's matching statement
    and the saved candidate; a layer decided by the principal carries no `matched_by`. An
    ask under a proxy that carried a login offers to save for `login:<login>` at the
    owner. [`delegation-proxy-person.json`](delegation-proxy-person.json) records a wake
    allowed by the owner's approval for the login, and a run's credential. The members are
    additions, so the contract version stays 6; the peer routes move to `2026-11-04.4`.
    Amended 5 November: `Decision.saved` lists the saved approvals (`SavedApproval`) that
    turned the Decision's ask into allow, absent when none did, an addition under decision 11.

40. **No hosted route remains; the contract is version 7.** Slice 7 deleted the last seven
    paths tagged `desktop`, which `forged` served by running forge's own commands:
    `watchVPN`, `getVPNPlacement`, `startVPNPlacement`, `upgradeGateway`, `listMachines`,
    `submitQADeployment` and `watchQADeployment`, and the `desktop` tag with them. Each is
    now a View or an Intent. The VPN's placement, state and health, a cloud gateway's
    machine and the switch are the `vpn` View (`VPNRow`), read by `vpn.observe.v1` and
    followed by cursor; starting an installed gateway is the gateway step of
    `vpn.setup.v1`; replacing the cloud gateway's daemon is `vpn.gateway.upgrade.v1`, with
    `UpgradeResult`; the machines list is the `machines` and `hosts` catalogue Views; a QA
    deployment is `qa.deploy.v1`, whose wait on the deployment history is woken by the
    history read's next result (`operation:<id>:read`, kernel.md) and whose events replace
    the watch stream. Removing paths a client reads is a change of semantics under
    decision 11, so the version moves from 6 to 7, and the daemon's API range, the Go,
    Kotlin and Rust constants and every sample and fixture follow; `VPNRow` and
    `VPNSwitch` are additions. The Rust client core's `request` and `request_lines`, which
    carried the hosted routes, are deleted with them. An app built for version 6 refuses a
    version 7 daemon, as decision 11 requires, until its own unit swaps its hosted calls
    for these Views and Intents and moves to 7.
41. **A placement plan is a read; applying it is an Intent at the instance's owner that pins
    the placement Generation the plan read.** `POST /v1/placements/plan` takes
    `PlacementRequirements` (only `memory_mib` required) and answers a `PlacementPlan`: every
    instance in the `providers` catalogue View as a `PlacementCandidate`, accepted or rejected
    with every `PlacementReason` that applies, its price or `cost: null` with `cost_known:
    false`, the memory still free and the placement and configuration Generations read; the
    candidates in first-fit order, the answering daemon's instances first and then each other
    daemon's by ID; `selected`, the first accepted, or null; `read`, every Generation the plan
    pinned; `read_at`, `expires` two minutes later (a hypothesis) and `plan_digest` over what
    it read and decided, not when; and `apply`, the `PlacementApply` arguments of the
    selection. `placement.plan.v1` records the same plan as evidence for an agent. An
    instance whose capacity is unknown is rejected, because admission needs a number to be
    atomic; a budget rejects an unknown price. `placement.apply.v1` is an idempotent write
    submitted to the daemon a client talks to, which carries it under a proxy (decision 37)
    to the `owner` its arguments name. Its target is the resource `placement:<instance>`,
    whose Generation is the ledger's, so the plan's `resource_generation` is the usual
    precondition and a moved one is `stale-generation`; it takes that resource's exclusive
    Lease, so a second apply while the first runs is `lease-held`; its handler refuses an
    expired plan and a moved configuration and evaluates the requirements again against the
    live ledger before it reserves. Its undo is `placement.release.v1`. A reservation is
    admitted capacity, not an allocation: the allocation that consumes it belongs to
    composition. The fixture is generated from the two-core rig. Every member is an
    addition, so the version stays 7 under decision 11. Amended 5 November: a host's own
    instance is of its machine kind, so the rig's `local` rows are of kind `host-fake`.
    Amended again: `ProviderConstraints.network` (`host` or `gateway`) says how a kind's
    guests reach the company network, an addition under decision 11.

42. **A bundle is its manifest's digest, and a module changes only through the daemon's own
    Operations.** A bundle's manifest is the contract's `BundleManifest`, with every member
    the capability plan lists and `steerable` beside `when_busy`; its RFC 8785 digest is the
    bundle Generation an Operation pins. The compiled built-in bundle's manifest is
    generated from the registrations the composition root makes, the kernel's own among
    them, and validated like any other, so `sha256:builtin` is gone: its digest moves with
    the build and with any registration. A registry row's `bundle` stays `id@version`, as
    decision 22 shows it, and `bundle_digest` beside it carries the digest. Validation
    refuses, before anything is built, an incomplete manifest, a capability ID outside the
    namespace grammar or in `kernel.` or `run.`, a host protocol range or platform that
    excludes this build, a schema digest no source holds or whose document differs, a schema
    holding a reference, and an example its input schema refuses. A bundle loads whole in
    one registry Generation: an ID the registry holds, built-in or loaded, fails the whole
    bundle with `SW_BUNDLE_COLLISION` naming who holds it, and load order never replaces
    an implementation; an incompatible input schema is a new registration under a new
    version suffix. A binding resolves to the instance an Intent names, the only one, or the
    configured default; two or more with no default is `SW_BINDING_AMBIGUOUS` (422)
    naming the candidates. The lifecycle is `kernel.module.start.v1`, `drain`, `stop` and
    `uninstall`, the daemon's own Operations, allowed by the shipped default layer for its
    principal only. Start resolves requirements (a missing one fails the start with nothing
    registered), acquires under a scope, registers and probes, unwinding in reverse on
    failure; a start of another digest of a ready module is the upgrade, which binds new
    Operations only. Drain withholds the bundle: a new Intent is `SW_MODULE_DRAINING`
    (409), while an Intent whose key the log holds still answers and a child of an
    Operation in flight is admitted. Stop waits for the Operations in flight and keeps the
    registrations, so recovery keeps its handler. Uninstall is `SW_MODULE_RETAINED` while
    an Operation in flight pins one of the bundle's capabilities, until it is abandoned. A
    dependent Operation whose required capability stops admitting waits on
    `capability:<id>:ready`, the reason as the wait's purpose and a five-minute poll beside
    it, and a start announces that subject. Each refusal carries `ErrorDetail.module`
    (`ModuleRefusal`); a refused lifecycle change settles failed with the module's row
    unchanged but for its reason. Every member is an addition, so the version stays 7.
    [bundle-lifecycle.json](bundle-lifecycle.json) is generated from the transport rig by
    `TestContractSamplesOfTheBundleLifecycle` and compared on every run.
    Amendment (slice 8, 5 November, in-place upgrade across a restart): an upgrade replaces
    the old Generation's registrations only when the registry holds them. After a daemon
    restart under a build that no longer compiles the old Generation in, nothing of it is
    loaded, so a start of the new one replaces nothing, loads it as a first start does, and
    moves the row to the new digest with the old one as `previous`. Restore no longer
    leaves such a row `ready`: the daemon's own `kernel.module.stop.v1`, keyed
    `restore-stop-<bundle>-<epoch>`, records it `stopped` with `SW_MODULE_NOT_COMPILED`
    and the compiled Generations in `detail`. Drain, stop and uninstall of such a row need
    none of its code. Each lifecycle Intent takes its own key: a root Intent key already
    used for another capability is `SW_INTENT_PAYLOAD_MISMATCH` (`intent-conflict`)
    naming the earlier Operation, so a stop under a failed start's key is refused rather
    than answered with the start's failure. The recorded exchange is unchanged, and
    `SW_MODULE_NOT_COMPILED` is a new reason string, so the version stays 7.

43. **A subprocess bundle speaks the host protocol on private pipes, and the host says what it
    cannot enforce.** The protocol is JSON-RPC 2.0 over the process's stdin and stdout, one
    document per line split only on LF, each frame at most 4 MiB, at the version
    `host_protocol` names: `hello` (the process answers the protocol, the digest of the
    manifest it serves and its capabilities, and any mismatch fails the start), `probe` (the
    Ready hook), `invoke` (Operation, capability, arguments, pinned Generations, deadline
    and secret handles; a result's data and summary, or a typed error in the `ErrorDetail`
    shape), `cancel` (sent only at a phase the manifest declares), `progress` (the
    Operation's progress entries, at most 64 per invocation) and `secret.redeem` (a handle
    redeemed once, for its own invocation, answered on stdin; a secret is never an argument
    or an environment variable). Asks are not built. Trust is the operator's, from the
    bundle's `install.json`, never the manifest's: a subprocess is a crash boundary, not a
    sandbox, so the host enforces a cleared environment, a private working directory,
    private pipes and secrets by handle, records the filesystem, network, device and
    permission grants it cannot enforce, and says so in the module row's `isolation`
    (`ModuleIsolation`, `partial`); an untrusted bundle is refused at start,
    `SW_EXTENSION_ISOLATION`. A module runs at most two invocations at once, half the
    read workers, and a third fails at once, `SW_EXTENSION_BUSY`; an invocation is bounded
    by `timeout_seconds`, `SW_EXTENSION_TIMEOUT`. A process that exits or breaks the
    protocol fails the invocations it ran with `SW_EXTENSION_EXITED` or
    `SW_EXTENSION_PROTOCOL`, never cancelled; the daemon records the module failed
    through its own `kernel.module.stop.v1` carrying the failure (`SW_MODULE_FAILED` for
    new Intents) and starts it again as a new `kernel.module.start.v1` within the restart
    limit. Spilled bulk text is carried at its member as head, tail, `omitted_bytes` and
    the artifact (decision 25); the artifact is the JSON object holding the member in full,
    and the evidence selector is the member's pointer, which resolves in it. After a daemon restart a
    ready subprocess module is `SW_MODULE_STARTING` until the daemon's own start spawns
    it again. The daemon's owner sends a lifecycle Intent on the socket or through
    `forge mcp call`, and the host delivers it as the daemon's own, as it delivers a
    give-way. `ModuleIsolation` and `ModuleRow.isolation` are additions, so the version
    stays 7. [host-subprocess.json](host-subprocess.json) is generated from the transport
    rig by `TestContractSamplesOfTheSubprocessHost`, with the connector a real subprocess.
44. **Effect workers are leased by effect class and provider instance.** A write whose
    capability names the provider instance it acts on leases its class's worker on that
    instance, and its `effect_begun` names it `<daemon>/w<n>/<instance>`; repeatable reads,
    the kernel's own capabilities and writes that name no instance keep `<daemon>/w<n>`.
    Writes against one instance still run one at a time under the busy claim and its
    fence, and instances never wait on each other. The owner approved this on 5 November
    2026 after P7 finding 2. The worker is an opaque string, so the contract does not
    change; the generated `kernel-journal-start-machine.json` sample now shows
    `/w3/local`, and the hand-written fixtures keep their `/w2` workers. Each provider
    machine capability declares its `timeout_seconds` in the built-in manifest (start, stop
    and the lifecycle parents 300, the inventory read 120, delete 600, the stages 600 to
    7,200), enforced as a
    compiled capability's is: a run still going at the deadline fails
    `SW_PROVIDER_TIMEOUT` and returns its worker, one that ignores its context goes on
    detached with its late answer discarded, and past two such runs of a capability on one
    instance a new one fails `SW_PROVIDER_BUSY` with nothing run. Only the built-in
    bundle's digest moves.

    Amendment (slice 8, 5 November): asks are built. `ask` (process to host) is a request
    on the same pipes as `secret.redeem`, naming the invocation's Operation and the
    interaction block's `kind`, `subject`, `purpose`, `place`, optional `account` and
    `secret_path`, with `expiry_seconds`. The host raises it as the Operation's
    interaction (decision 9), so the Operation waits on `attempt:<op>/attempt-<n>` and the
    `decisions` View lists it, and keeps the invocation's call in flight. The answer is
    the existing answer Intent keyed by the attempt; the host then answers the ask on the
    process's stdin with `{"outcome": "answered", "attempt"}` and follows the same call to
    its result. An Operation that ends while the ask waits answers it with its terminal
    state and the typed error when it has one: `cancelled`, or `failed` with
    `SW_INTERACTION_EXPIRED` and code `timeout` at the deadline, so the process
    finishes; its invocation's answer is discarded. The wait also names
    `module:<bundle>:exited`, which the daemon's own stop for an exit announces, and
    `capability:<id>:ready`, which a start announces, so a lost process fails the
    Operation `SW_EXTENSION_EXITED`: an ask is valid only during the invocation that
    raised it, one at a time. Any other ask is refused `SW_INTERACTION_INVALID`. The
    expiry is at most the invocation's deadline, so a capability that asks declares a
    `timeout_seconds` long enough for the person and the work. An ask's answer carries no
    value: the kinds are `confirm`, `browser_sign_in`, `code_entry`,
    `local_admin_password` and `mfa`, and the secret path `none` or `stays_with_tool`; a
    one-time code on stdin, `input`, `select` and a reject reply are not built, so a
    person refuses by cancelling the Operation. Nothing on the contract changed, so the
    version stays 7. The test connector, 0.4.0, proves it with
    `testconn.http.confirm.v1`, and the fixture's `ask` section is the transcript of the
    process's pipes.

45. **The daemon sleeps idle machines with its own recurring read and an ordinary stop.**
    `machine.idle-sweep.v1` is the daemon's own (`own`) recurring Operation for its primary
    instance, key `idle-sweep:<instance>`, every five minutes with up to 30 s of jitter on
    its own budget `source:<instance>/idle-sweep`, started when `machines.idle_timeout` is
    above zero. The kernel lets only a repeatable read recur, so the sweep is one, with
    `latest_only` retention: it reads the machines View, the Lease table and the log and
    changes nothing itself. Idleness is unchanged: the inventory read's dry run of the idle
    policy puts `sleep_action`, `idle` and `idle_reason` in each fleet row, and the sweep
    acts on `would-stop` and `would-suspend` only while the instance's read is checked and
    current. For each such machine it dispatches `machine.stop.v1` as its background child
    under the daemon's principal, key `idle-sweep:<machine>:<resource generation>`, with
    that Generation as the precondition, so the stop is the same Operation a person's
    `forge fleet sleep` makes and is found again by key. A run records every running
    machine it considered with its action and reason, and skips one with a Lease held on
    it, its workspace, database slice or build cache, or an Operation by a person or agent
    run on it that has not settled or settled within the timeout. The default layer's
    `writes-ask` names people and agent runs, so a daemon's stop matched nothing and was
    denied, never asked; the shipped statement `daemon-sleeps-idle-machines` allows a
    `dmn_*` principal `machine.stop.v1` alone. The owner's configuration decides the rest:
    `machines.idle_timeout: 0` starts no sweep and a sweep already in the log stops
    nothing, and a statement in `policy.yaml` can make the stops ask or deny them, which
    each stop's Decision follows. The capability is an addition under decision 11; no wire
    member changes, so the version stays 7. The launchd job the host sleep job and
    the systemd timers that ran `forge machine sleep` are deleted with that command; a host
    that still has one installed sees the `retired sleep job` step under its `machine:<kind>` subject
    naming the command that removes it.

46. **A handler that panics fails its Operation, not the daemon.** forged's effect
    executor recovers a panic in an effect's handler, including one a provider's handler
    raises under its timeout on `capability.Bounded`'s goroutine, which `Bounded` raises
    again on the executor's. It logs the stack once as an `operation.panicked` event with
    the Operation ID and the worker, and ends the run through `kernel.EffectRun.Fail`: the
    Operation fails with code `failed` and the new reason `SW_EFFECT_PANICKED`, its
    message the panic value, and its worker is returned. Before this, one panic stopped the
    daemon and every effect in flight, and a replayable read that panicked again on each
    restart ended `SW_OPERATION_RESTART_LIMIT` with nothing linking it to the panic. A
    panic on the step loop or in the store still stops the daemon. `SW_EFFECT_PANICKED`
    is a new reason string, so the version stays 7 (logging review 2026-11-06,
    recommendation 7).

    Amendment (same unit, recommendation 4): at each start the daemon retires every one of
    its own recurring Operations whose arguments name a provider instance it no longer
    serves. It abandons each as its own principal under the key `retire-unknown-instance`,
    with a consequence that begins `SW_PROVIDER_INSTANCE_UNKNOWN`, so the Operation
    ends failed with `SW_OPERATION_ABANDONED` and is never read again. An instance
    configured again gets a new schedule under the next key, `inventory:<instance>/2` and
    so on, since the retired one's key would only find it again. The daemon subject gains
    the step `schedules` (`readiness.check.schedules.v1`), which does not hold while a
    schedule has failed three reads in a row and names each one. Both are additions; the
    version stays 7.

    Amendment (recommendations 2 and 9): a failed effect's result error keeps its whole
    error chain. A typed error keeps every typed detail member it has, and `ErrorDetail`
    gains `provider` (`action`, `resource`, `constraint`), a provider refusal's detail.
    An error that names its own code, such as a provider's `SW_MACHINE_START_FAILED`,
    gives that reason instead of `SW_EFFECT_FAILED`. `ErrorDetail.detail` holds the
    chain, wrapper text and causes, when it says more than `message`, at most 1024 bytes
    with the middle elided. An unknown outcome keeps its cause there. `operation.failed`
    logs `detail`. A provider run abandoned at its timeout that returns later is logged
    as `effect.late_answer`. The authority also notes the answer on the Operation as
    `kernel.operation.note.v1` under the key `late-answer-<run>-<restart>`, and the
    timeout stays the result. An Operation's authority may now note it. A call from a run
    whose Operation already has its result is refused as an abandoned run, and its note
    says `unrecorded`. These are additions under decision 11; the version stays 7.

## Scenario file vocabulary

The scenario runner in `cli/internal/kernel/scenario` loads every `scenario-*.yaml` file
strictly: a key it does not know fails the load, so this list is complete. S1 and S2 set
the first vocabulary. The members below were added for the later files (finding F15). Each
group lives in its own file beside the runner, named in its heading, and the fake
provider's capabilities they list live in `cli/internal/kernel/fake`. A file that uses none
of a group runs as before.

A setup capability's `restart_limit` applies to that capability, whichever it is, and a limit
above the default of five is lowered to five. Until 10 November 2026 the Rust runner applied
it only to `build.flaky.v1` and ignored it elsewhere without a word (F151).

### Steps the runner does not execute

Two marks on a step keep it out of the run. The loader still reads the step strictly. The
runner never executes it and never counts it as passed: `go test ./internal/kernel/scenario/...`
reports each one as a skipped subtest of `TestStepsTheRunnerDoesNotExecuteAreReportedNotPassed`,
with its status and reason. No other form exists: a top-level `live` or `requires` list
fails the load.

| Member | Where | Meaning |
| --- | --- | --- |
| `live: { needs, reason }` | step | The step needs something the fake provider cannot stand in for. `needs` is one of `provider`, `model`, `person`, `transport` (the transport adapter's streams) or `federation` (daemons on other hosts). The reason says what the step does and where its live evidence or covering test is. The runner reports it as not executed |
| `requires: { work: [...], reason }` | step | The step needs kernel work that is not built, named by its package or finding, such as `O4` or `F26`. The runner reports it as blocked. A file whose every step is blocked is blocked as a whole: `Run` returns a `BlockedError`, `Sweep` reports it blocked, and its pass conditions are not evaluated |

### What became of a step's action or Intent (`refusal.go`)

A step that carries a Generation and Decision action or an Intent to an Operation records
what the kernel did with it. A kernel refusal is an outcome, not a runner error. Only an
action the runner cannot carry out stops the run. A step that expects an outcome carries
exactly one action or Intent.

| Member | Where | Meaning |
| --- | --- | --- |
| `refusal: { code, reason, names, when_busy, undo }` | expect | The kernel refused the step's action or Intent with this `code` (a contract `ErrorCode`, such as `stale-generation`). `reason` (such as `SW_GENERATION_PINNED`) and `names`, text the refusal's message, hint or module holder contains, are checked when given. `when_busy` and `undo: { capability, remaining_effect }` check the typed detail of a refused Intent to an Operation. A refused Intent appends nothing to its target's journal and leaves no new Operation under its key |
| `accepted: { outcome, operation }` | expect | The kernel took the step's action or Intent. For an Intent to an Operation, `outcome` is `new` or `existing` and `operation` is the path of the Operation it answered with; both are optional. An action takes `accepted: {}` |

Without `refusal`, a refused Intent to an Operation fails the step. A refused action is
checked only when the step names `refusal` or `accepted`, because an evidence read's denial
is its Decision, which `decision` checks.

### Generation and Decision actions (`generations.go`, `generations_run.go`)

S6, S7, S10 and S14 use these. Setup adds two members to a daemon:

- `store: sqlite` runs the daemon over a SQLite file of its own, whatever store the run was
  given. `check_install` and `write_newer_entry` need it, since they read or write that
  file. The runner removes the file when the run ends.
- `build` is the build the daemon's lifetime Operation pins.

Setup `capabilities` also accepts `change.review.v1` and `change.workflow.v1` (S14) and
`docs.read.v1` and `docs.summarise.v1` (S7) from the fake provider. A step carries at most
one of these actions. Each runs after the step's client action and before its `then`:

- `register: { id, capability }` replaces a capability in the daemon's live registry, as a
  build that changes a handler does. `capability` names a setup capability or a
  registration: `change.workflow.v1@next` is `change.workflow.v1` with the next build's input
  schema.
- `check_install: { id, drop, add }` is `forged --check-store`, the kernel half of
  `forge daemon install`. It checks this build's registry, less `drop` and with `add`, against
  the daemon's store.
- `give_way: { id, build, at: { key, after_entry }, probe }` sends the installer's give-way
  Intent to the daemon's lifetime Operation. With `at`, it is sent when the Operation keyed
  `key` passes that journal boundary, during the step's client action. `probe` is a root
  Intent sent while the daemon gives way, and its refusal is the step's outcome. The daemon
  finishes its phase and stops, and the runner starts `build` at the next epoch, as the next
  connection does.
- `write_newer_entry: { id, key, kind, payload, restart_as }` writes an entry of `kind`,
  which this build does not know, for the Operation keyed `key` into the daemon's store
  file after the log's last entry. The daemon then restarts as the build `restart_as`.
- `intent: { principal, key, capability, arguments, schema_of }` sends a root Intent from a
  descriptor, as a client with no generated type does. `schema_of` sends another
  capability's input schema, as a client holding a stale descriptor does.
- `abandon: { key, principal, consequence }` and `note: { key, principal, text }` send
  `kernel.operation.abandon.v1` and `kernel.operation.note.v1` to the Operation keyed `key`.
  The first note registers the kernel's agent capabilities, as a daemon serving agent clients
  does.
- `bundle: { id, load | unload | withhold }` loads, unloads or withholds one of the fake
  provider's test bundles by id@version, as a module's lifecycle Operation does. The bundles
  are `ext-transport@0.1.0`, `ext-connector@0.1.0` and `@0.2.0`, `ext-lookalike@0.1.0` and
  `ext-collider@0.1.0`. A withheld bundle refuses new Intents with `SW_MODULE_DRAINING`.
- `read_evidence: { key, principal, destination }` reads the first evidence reference of the
  Operation keyed `key` to `destination`, by default the principal's own. The read records
  its Decision.

The expectations these actions add:

- `operations` is a list. Each names an Operation by `key`, or its child by `key` and `child`,
  and checks any of `state`, `reason` and `message` of its error, `restarts`, `waiting_on`
  (subject prefixes), `purpose_contains`, `pinned` (`bundle` by id@version, `schema` by
  capability or registration, `registry: at_submit`, `build`), `leases` (held by it and its
  children) and `own_decision`. `refused` (a reason) and `refused_kind` (text the refusal
  names) expect reading the record to be refused instead.
- `generations: { principal, rows }` is the generations View: exactly these rows, each with
  `capability`, the `keys` of its Operations, `schema` and `handler_retained`.
- `lifetimes` is a list of `{ id, epoch, state, build, reason }`, one lifetime Operation each.
- `decision: { outcome, statement, fresh }` is the Decision of the step's evidence read.
  `fresh` means it was recorded and no earlier read of the run was given it.

S10 reads the `machines` View with the `view` expectation below, whose `skipped` names the
Operations `write_newer_entry` made unreadable.

### Discover (`discover.go`)

| Member | Where | Meaning |
| --- | --- | --- |
| `discover: [{ id, principal, target, domain, terms, capabilities, rows, sees, hides, run_row, unchanged }]` | expect | Discover at the daemon `id`, by default the first, as `principal` with its delegation, over `target`, `domain` and `terms`, every page read. `capabilities` must be exactly the rows listed. Each of `rows` checks a row's `bundle`, `example`, `renderer` and `schema_differs_from`. `sees` must be listed; `hides` must appear nowhere in the View. `run_row` names a run-scoped row's `capability`, `effect`, `unknown_effects` and `expires_with`. `unchanged` means as many rows as the principal's Discover listed at the first daemon before the first step, and one registry in scope, so no count reveals another run |

### Intents to Operations (`more.go` and one file per scenario)

S9, S12, S13 and S15 use these. An Operation is named by a path: a root Intent key, then
child keys, such as `suite-1/compile`. A step delivers at most one Intent to an Operation.

| Member | Where | Meaning |
| --- | --- | --- |
| `steer`, `queue: { operation, key, arguments, principal }` | step | Deliver a steer or queue Intent to the Operation, replacing the named argument members. The principal defaults to the Operation's own |
| `arm: { operation, after_entry, action }` | fault or then | Arm `kill_worker` or `kill_daemon` at the Operation's next boundary after an entry of that kind. The kernel takes it at the Operation's next entry |
| `steers: { operation, entries }` | expect | The Operation's steer and queue entries in journal order. Each entry has `intent`, `key` and `applied` (empty while only admitted). An applied entry may add `after_settled: <child>`, `before_child: <child>` and `after_resume: true` |
| `arguments: { operation, are }` | expect | The arguments the Operation's record holds |
| `journal.applied(operation=<path>, key=<key>).count == N` | pass | How many applied entries the steer or queue `key` has |
| `answer: { operation, attempt, code, reply, principal, no_run }` | step | Answer the attempt the Operation waits on, by default the one it waits on now: with a one-time `code`, a `reply` to an ask, or nothing, which says the person acted where Forge cannot see. The principal defaults to the person the request is addressed to. With `no_run` the daemons do not run after it, as when the process dies right after the answer's entry is durable |
| `outside: { consumer, request, state }` | fault or then | What a person or a consumer did outside Forge: the fake consumer asks under a new request, or its state changes |
| `interaction: { operation, kind, subject, account, purpose, place, consumer, secret_path, attempt, request }` | expect | The Operation waits on an interaction whose named members match |
| `consumer: { name, state, received, stale }` | expect | The fake consumer's state, the codes it took for its current request in order, and how many arrived for a replaced request |
| `secret_absent: [...]` | expect | No log entry, Operation record or Decision of any daemon holds any of these strings |
| `consumer(<name>).received.count == N`, `consumer(<name>).stale.count == N` | pass | How many codes the consumer took, or refused as stale |
| `ceilings: { <name>: <rule file> }` | setup | Delegation ceilings, each a rule file of layer `ceiling` written inline |
| `delegations: [{ run, for, ceiling, lasts }]` | setup | Grants the person makes before the first step, at the first daemon. Each lasts the given time from the start. The grant is decided like any write, so the setup lists its saved approval. Every later Intent from the run carries its delegation |
| `invoke: { principal, key, capability, arguments, parent }` | step | An Intent from any principal, under the Operation at `parent` or as a root at the authority its arguments name |
| `undo: { operation, key, principal }` | step | Deliver an undo Intent to the Operation |
| `rewind: <what>` | step | A client rewinds its own conversation or files. It sends the daemons nothing, so the runner does nothing |
| `compensation: { operation, by, capability, decision, state }` | expect | The Operation records the Operation keyed `by` as its compensation, in an undo entry after its settled entry, and keeps its state. The compensation is of `capability`, under the same parent, names the original in `compensates`, and has its own Decision with outcome `decision` |
| `resume: { operation, completed }` | expect | The composite's resume View shows each named child as a completed step that succeeded |
| `appended: N` | expect | How many entries the step appended across every daemon's log |
| `register_run: { run, capability, logs, network }` | step | Register the fake script as a capability of the run at the first daemon. It reads `logs`, and each log and each `net:<host>` is a resource the Decision reads. The registry's refusal is the step's outcome |
| `recorded: { operation, effect, run_registry }` | expect | The Operation's recorded effect class and the run registry Generation it pinned |
| `provider.reads.count == N` | pass | How many repeatable reads the fake provider served |

### Ownership (`ownership.go`)

S16's vocabulary comes from the [ownership design](../durability/ownership-and-reconciliation.md),
whose packages O1 to O5 are not built. The loader checks its shape, and accepts it only in a
blocked step, or in a file whose every step is blocked. The runner never executes it.

| Member | Where | Meaning |
| --- | --- | --- |
| `provider_class: authoritative \| evidence_only` | setup daemon | The provider class the daemon's provider declares (O3) |
| `runtime_unreachable: { daemon, for }` | fault | The runtime daemon behind the provider is unreachable for a while |
| `lose_receipt: { key }` | fault | The Operation's effect happens and its receipt never arrives |
| `empty_listing_before_commit: { key, kill_after, commits_after }` | fault | The daemon is killed after the named entry, a lookup finds an empty listing, and the original request commits after the delay |
| `resolve: { resource, action, evidence, author, operation }` | step | `kernel.resource.resolve.v1` on the resource's owner, or, with `operation`, on the keyed unknown Operation that keeps its own Lease on the resource (F192, S24). The action is `observe_again`, `retry_original` or `release_with_absence`; there is no forced success |
| `owner: { resource, state, held, owns }` | expect | The resource's owner Operation: its state, whether it holds the owner Lease, and the owned Operations that name it |
| `disposition: { operation, kind, proof }` | expect | The last disposition recovery recorded (`completed`, `pending`, `absent` or `unknown`) and whether its observation carried a proving revision |
| `truth: { operation, effects }` | expect | How many effects the fake provider's truth ledger holds for the Operation |
| `checkpoint: { resource, sealed }` | expect | The key of the checkpoint Operation whose seal is the resource's last, or `null` when none is sealed (S17, the [checkpoint package](../durability/checkpoint.md)) |
| `owners(resource=<id>).count == N`, `provider.truth.effects(operation=<path>).count == N` | pass | How many owners the resource has, and the truth ledger's effects for the Operation |
| `accepted_work_has_one_owner`, `no_second_effect_without_absence`, `unknown_retains_ownership` | invariants | The design's three invariants. Any other name must be one of the kernel's `InvariantNames` |

### Results and pass forms (`hooks.go`)

- `expect.results`: a list of result checks. Each names an Operation by `key`. `at` maps an
  RFC 6901 pointer into the result's machine data to the value expected there. The value
  `present` means anything but null, and a string such as `">= 1"` compares a number.
  `same_as` and `differs_from` name another Operation's `key` and the pointers `at` which
  the two results hold the same, or different, values.
- `pass` gains `operations.count(capability=<id>) == <n>`, the Operations accepted for a
  capability across every daemon, and `workspace.generation(<id>) == <n>`, a workspace's
  Generation on the only daemon.

### Workspaces and Leases, S4 (`workspace.go`)

- `setup.daemons[].workspaces`: the workspaces the daemon's provider holds at the start, each
  with `id`, `commit` and `files`, a map of path to content.
- `setup.capabilities` may list `workspace.edit.v1`, `workspace.revert.v1` and
  `workspace.combine.v1`, writers under the workspace's exclusive Lease, and
  `workspace.test.v1`, a read under a compatible Lease with exclusive Leases on the shared
  `database` and `cache` its arguments name. Their arguments are `workspace`, `minutes` of
  work, an edit's `writes`, a test's `isolated` and `environment`, a revert's `step` key and
  a combine's `from` workspace. A test's result binds the commit, dirty inputs and their
  digest, the environment's digest, a retained report and its input stability.
- `fault: { change_outside: { workspace, path, content } }`: changes a file without Forge,
  as a person's editor does. No Operation records it.
- `expect.holds`: maps an Intent key to a Lease mode the Operation holds now, unfenced.
- `expect.waits_on_lease`: maps a waiter's key to a holder's key. The waiter holds no Lease
  and waits on the release of a Lease the holder holds.
- `expect.fenced`: keys whose Operation holds a fenced Lease.
- `expect.admitted_after_release`: maps a waiter's key to a holder's key. The waiter's
  acquire entry follows the holder's settled entry that released its Lease.
- `expect.workspace`: a workspace's `id`, its `generation`, and some of its `files`, where
  null means the file must not exist.
- `expect.descriptor`: a `capability` and the `leases` its registry row declares, in order,
  each with `kind`, `mode`, `names` and `waits`.

### Views and recurring reads, S3, S8, S10 and S11 (`views.go`)

- `setup.views`: Views beyond `machines` that every daemon folds, by name. `notifications`
  folds the `pipeline-finished` rule over each published pipelines read. `namespace` folds
  each source read by source and service; a client reads it as the module's evidence packet
  (decision 28): one row per service, field and meaning with `source`, `value` (null when
  unknown, with `ambiguous` and `detail`), the read's times, `freshness` and `evidence`,
  a contradiction with cause `unknown` wherever meanings disagree, and contradicted and
  unknown rows first and never cut.
- `setup.daemons[].pipelines`: the pipelines the provider's source reports at the start,
  each with `project`, `pipeline`, `ref` and `status`.
- `setup.daemons[].sources`: information sources, each with `name`, the `meaning` of what it
  reports (`intended`, `last_deployed` or `running`), whether a read is `complete`, the
  `detail` a read gives, and its `services`, each with `service`, `version` and `status`.
  A status of `UNKNOWN` is a probe that could not tell.
- `setup.capabilities` may list `gitlab.pipelines.observe.v1`, the recurring pipelines read
  of `operation-recurring-pipelines.json`, publishing each read to `notifications`, and
  `namespace.observe.v1`, a read of the `source` its arguments name that retains the whole
  document as evidence and publishes to `namespace`.
- `fault: { set_source: {...} }`: what a source reports from now on, in the setup's shape,
  ending any failure. `fault: { fail_source: { source, error } }`: every read of the
  source fails with the error.
- `follow: { view, clients }`: each client reads the View and keeps a ledger of the alerts
  it was shown, one per subject and alert time.
- `trigger: { operation, key }`: the step's client delivers `kernel.operation.trigger.v1`,
  under `key`, to the recurring Operation whose Intent key is `operation`. The step's
  `expect.outcome`, S1's member, is the trigger's outcome.
- `fault: { set_pipelines: [...] }`: the pipelines every provider's source reports from now
  on.
- `fault: { exhaust_budget: <key> }`: moves the clock to just before the recurring
  Operation's next read, takes every token from its source budget, as another reader of
  the source would, and runs the daemons through the read's instant.
- `expect.view: { name, daemon, budget, rows, coverage, contradictions, no_contradiction,
  omissions, evidence_resolves, skipped }`: a View read on `daemon`, the only one when
  absent, within `budget`, no limit when absent. `rows` select rows by the values at the
  dotted paths of `where`, require `count` of them, at least one when absent, and require
  each selected row's values at the paths of `has`; `rows: [{ count: 2 }]` requires exactly
  two rows. A missing member reads as null. `coverage` maps a source to its `status`,
  `freshness`, `complete` and a `detail` substring. `contradictions` give a `field` with its
  `cause`, `values` by meaning and a `detail` substring; `no_contradiction` lists fields
  that must have none. `omissions` give the `rows` the budget cut and whether a
  `continuation` was given. A row's `selects` is the value its evidence reference selects,
  read through the `evidence` View as the first principal, a fresh Decision.
  `evidence_resolves: true` reads every row's evidence that way: each must name the
  artifact's Operation and content digest and, when the row has a value, select it.
  `skipped` names Operations, by Intent key, that `write_newer_entry` made unreadable and
  that the View's coverage must say it skipped.
- `expect.alerts_shown`: maps a client to how many distinct alerts it has been shown since
  the scenario began.
- `expect.retained`: a recurring Operation's `key` and its `runs` and `changes`.
- `expect.schedule`: a recurring Operation's `key` and whether its last read was `delayed`
  past its schedule.

### The fleet under partial failure, S8 (`fleet.go`)

- `setup.daemons[].instances`: provider instances, each with `name`, how many `machines`
  it holds, named `<name>/m-000` on, and how many of the first are `stopped`. A daemon
  with instances runs its effects through the world's hanging executor.
- `setup.capabilities` may list `fleet.list.v1`, a recurring listing of the `instance` its
  arguments name, every minute, on that instance's own source budget, retained whole and
  folded into the `fleet` View; `fleet.machine.start.v1`, a start of a `machine` leased
  on its instance's own writer; and `fleet.logs.v1`, a read of a `machine`'s log of
  `lines` lines, carried inline up to 2048 bytes and retained whole as an artifact.
- `setup.views` may name `fleet`: one row per machine, stale after 150 seconds, with a
  source that has not been read for 300 seconds unavailable and its rows kept.
- `fault: { expire_credentials: { instance, error } }`: every call to the instance fails
  with the error.
- `fault: { hang_listing: <instance> }`: every later effect on the instance is held by the
  executor and never returns, as a provider call blocked on a dead connection would. Every
  other effect runs at once.
- `burst: { principal, capability, key, first, count, arguments }`: the step's client
  submits `count` Intents keyed `<key>-<n>`, `n` from `first` written with three digits,
  with every `{n}` in a string argument replaced by it. Each Submit and each daemon step
  after it is timed.
- `expect.effect_begun`: maps an Intent key to whether its Operation's effect has begun.
- `expect.step_p99_ms`: a comparison, such as `"< 100"`, of the p99 in milliseconds of what
  the last burst timed. It is a coarse guard on the runner's machine. It records nothing
  in the scorecard: `kernel.step.p99` times the real driver's steps under the same load in
  the Rust `forge-core` (finding F5, [rust-r2.md](../rust-workspace.md)).
- `expect.largest_entry_bytes`: a comparison of the largest entry payload in any log, as
  JSON, in bytes.

### Checkpoint export and import, S23 (`exports.rs`)

S23 uses these. Setup `capabilities` may list `machine.checkpoint.export.v1` and
`machine.checkpoint.import.v1`, both idempotent writes. The world's export and import call the
machines family's own code for the directory, its verification and the import's load. Every
daemon writes its exports into the folder `exports` beside the stores, which the world makes when
the setup lists either.

| Member | Where | Meaning |
| --- | --- | --- |
| `{ operation: <key> }` | a submitted argument | The ID of the Operation keyed `key` |
| `{ exports: <daemon> }` | a submitted argument | The absolute folder the daemon writes its exports into |
| `{ result: <key>, at: <pointer> }` | a submitted argument | The value at the RFC 6901 pointer into the keyed Operation's result, such as `/export/location` or `/import/from` |
| `restore: { daemon, export, damage }` | step | With `export`, an export Operation's key, the daemon's host is lost and its replacement starts in a new home from that export alone, as `forged --restore-from` does: verified, placed, marked as a restore and opened as one, over a provider on another host that holds nothing. The truth ledger of the earlier home still counts. With `damage: { file, kind }`, a copy of the export with `kind` `flipped_byte` or `missing` done to `file` is offered instead. Its refusal is the step's outcome, which `refusal` checks, and nothing changes |
| `exports: [{ key, verifies }]` | expect | Whether the export each keyed Operation reported written verifies from its own files |
| `truth: { operation, action, effects }` | expect | `operation` is optional now. With `action`, only the truth ledger's effects of that action count, such as `checkpoint` for captures and `export` or `import`. Without `operation`, every daemon's ledger counts |

`machine.create.v1` takes an optional `from`: the provider must hold that capture loaded, or the
create fails. `machine.delete.v1` must be listed beside it, as its compensation.

The sweeps check `export_reported_done_verifies` after every step and at rest, as they check
`acknowledged_record_survives`: every export a running daemon reported written still verifies,
and at rest every export has succeeded.

## Still open after the fixtures

Settled at M0: `Entry` payloads are typed per kind in `cli/internal/kernel`, flat beside
`seq`, `operation`, `kind` and `at`; the contract keeps `additionalProperties` until the Go
mapping writes the samples.

- RFC 8785 is the canonical JSON form for every digest. Swift at M0: `KernelFixtureTests.swift`
  in the Mac app's `ForgeAPITests` checks every vector in
  [`digest-vectors.json`](../../../../../core/digest/testdata/digest-vectors.json), which live
  with the Rust digest crate the daemon and the client core share:
  the digest is SHA-256 over the canonical bytes, `JSONDecoder` accepts every input and
  canonical form, and each canonical number reads back as its double. Swift does not
  canonicalise. From slice 1, `DigestVectorTests.swift` in the Mac app's `ForgeCoreTests`
  checks every vector through the Rust client core's `canonical_json` and `json_digest`;
  Kotlin is to do the same through its bindings when phone work starts. The Android
  contract module, which made the same three checks at M0, was removed on 15 November 2026.
- How View arguments travel on `getView`: query parameters declared by each View's fold, or a
  request body. The fixtures echo them in `arguments`.
- How a second client asking for an observation that already recurs finds the existing
  Operation: by source instance and query, or by a shared Intent key. The fixture's Operation
  was created by the Mac app, and other clients only subscribe to it.
- A selector syntax for text artifacts such as logs. JSON Pointer covers structured results only.

# Where each behaviour is proven

Read this page before you write or delete a test. Each kind of behaviour has one owner: the
place that proves it once, with the mechanism that fits it. A test of the same behaviour
anywhere else costs time on every run and proves nothing new. The rule is item 2 of
[phase 7 of the development loop plan](gates.md).

## The owners

Where the tree does not yet follow the rule, the row says what is true today.

| Behaviour | Proven once in | Mechanism | Do not write elsewhere |
| --- | --- | --- | --- |
| A kernel rule: what an Operation, a Lease, an Intent or a recovery may do | `core/kernel/tests/kernel`, and the crash sweep in `testing/scenario` | The reference model (`model.rs`), driven against the real kernel with kills and restarts; one planted violation for each invariant (`planted.rs`, and `testing/scenario/src/invariants/planted.rs` for the `World` scope); the step properties (`core/kernel/src/invariant/step.rs`), checked at each commit of a debug kernel (`invariant.rs`). The sweep (`testing/scenario/tests/sweep.rs`) kills the daemon at every journal boundary of each scenario file and checks every invariant after each restart. The five TLA+ models in `spec/` and their rules (`testing/scenario/tests/statechart.rs`) hold the state machines | An example test of a state the model observes; a Go gate of a kernel rule; a family's copy of a kernel rule. Asserts the model does not observe, which `model.rs` lists, stay as example tests in `core/kernel/tests/kernel` |
| A verb's behaviour: its outcome, refusals, schema, declaration and recovery | `families/<family>/tests` | `classes.rs`: the class laws, each registered verb checked against its effect class on core's real driver loop and the manual clock. `failures.rs` and `failures.json`: every failure as the handlers raise it, a golden table. `schemas.rs`, `declarations.rs`: snapshots, so a wire or declaration change is a reviewed diff. `reasons.rs`: each reason's class and the next action its hint gives. `recovery.rs` and `recovery.json`: each reconcilable write's interrupted histories, in the two families that have them, machines and vpn | A daemon test or a CLI test of a verb's outcome. Today `tools/internal/gates` still holds such tests; phase 7 items F and G delete or move them |
| A provider kind | The conformance suite, `testing/conformance/src/lib.rs` (`conformance::run`) | Each kind's own tests run the whole suite: `testing/provider-fake/tests/conformance.rs` (with `faults`, and broken variants that each fail their line), `sdk/rust/tests/kind.rs`, `providers/compute/docker/tests/docker/kind.rs` and `process.rs`, `providers/compute/firecracker/tests/kind.rs`, `providers/compute/apple/tests/kind.rs`. `testing/conform` (`sw-conform`) runs the same suite for a kind in its own process, behind `sw provider conform` | A test in one kind of what a conformance line already checks. A new obligation of every kind is a new line in the suite |
| The wire: the contract's types and the socket's answers | `core/contract/tests/fixtures.rs` and `daemon/transport/tests` | Every fixture and `contract/samples/*.json` decodes strictly into its generated type; the socket's answers decode strictly and match the samples (`socket.rs`); the event streams (`streams.rs`); every kernel enum lists its contract twin's values (`enums.rs`). Go's side is `make contract-check` and `TestContractSamples` in `clients/cli/pkg/cli` | An assert of a JSON shape in a gate |
| Daemon wiring: that a flag, a configuration key or a route reaches the code behind it | One row on the harness for each flag, key or route: `daemon/swd/tests/harness`, on `testing/harness` | Each row starts the `swd-harness` or `swd` that Cargo built from the same source, with real flags over a real socket and its own home, waits for the daemon's ready line, and drives it through `sw-client-core` (`wiring.rs`). Smoke runs the rows for a change to `swd` or `testing/harness`, and `make swd-rust` runs them in targeted. The Go gates in `tools/internal/gates` still hold the wiring rows not yet moved; phase 7 item G moves them | The rule behind the wiring. A wiring row shows that the flag reaches its owner; the owner's tests prove what the owner does. A new Go gate for a daemon claim |
| The CLI's own behaviour: rendering, flags, exit codes | `clients/cli/pkg/cli`, and `tools/internal/gates` where a real daemon is needed | Go unit tests of each command against fakes; the gates for what only a real `swd-harness` shows, such as a reason rendered from the registry | Daemon state the CLI does not print |
| What only a live gate proves: a real `SIGKILL`, a real engine, a real volume's sync | The live gates: `make live-docker-kill`, the live Firecracker gates, `providers/compute/docker/tests/live.rs` ([Live gates](gates.md#live-gates)) | A real daemon killed by the operating system at a boundary, a real container engine or Firecracker runtime, a real disk | Anything a fake reproduces. The sweep proves the kernel's side of a kill on the fake providers |

## Before you add a test

1. Find the owner in the table. If the owner already proves the behaviour, do not add the test.
   If the owner lacks it, add it there, with the owner's mechanism: a case in the model, a
   planted case, a class law, a golden row, a conformance line.
2. Do not add a Go gate in `tools/internal/gates` for a daemon claim. The gates' lines are a
   scorecard ratchet, `devloop.tests.lines.gates`, so a gate that adds lines needs the
   orchestrator to raise the limit, and only for a gate that proves the CLI's behaviour. The
   ratchet counts only `tools/internal/gates`; a gate in another package escapes it, so the rule
   still applies there.
3. If the test compares two runs, waits on anything or times anything, run it 200 times on a
   loaded host before you commit it: `go test -count=200 -run '^TestName$'`, or
   `cargo nextest run --stress-count 200 -E 'test(name)'`. Say so in the commit. A class-law
   test that failed one run in three landed because nobody did this.

## Before you delete a test

A test is redundant only when another test fails for the same reason. Prove it before you
delete it:

1. Break the claimed behaviour in the source, the smallest change that breaks it.
2. Run the owner's test. It must fail.
3. Run the old test on the same break. It must fail for the same reason.
4. Record the break and both failures in the commit message, then delete the test and undo the
   break.

A test that fails for another reason proves something else. Move it to that thing's owner or
keep it. A test that does not fail on any break of its claim proves nothing; delete it and say
so.

## Timing tests

A test that measures real latency is a measurement, not a correctness test. It lives with its
gate: the P7 rigs in `tools/internal/gates/p7_test.go` and `p7_fleet_test.go`, the step loop's
p99 in `core/driver/tests/step.rs`, and the live gates' timings in
`tools/internal/gates/live_timings_test.go`. It records a scorecard line and is held to a
threshold in `tools/testdata/scorecard/thresholds.json`, whose reason states the budget's source,
such as the core plan's target.

It may read real time, which every other test may not ([the time class](gates.md)).
In Rust, mark each read `// ast-grep-ignore: <rule> -- ok(time): <metric>, budget from <source>`.
The scorecard counts these exemptions (`devloop.exempt.rust_test.time`) with a ceiling, so a
new one needs a reviewer to raise it. Today the step loop's one read of real time carries `ok(time)`. Go's rule refuses only `time.Sleep` in tests, so a Go measurement needs no mark.
A tokio timeout in a Rust test is marked too: `bound(timeout)` when it bounds an event, and
`debt(timeout)` or `ok(timeout)` when the test expects it to run out, which is a real wait of
its whole duration ([the counts](gates.md#the-scorecard-and-its-ratchets)).

A timing test runs only in a quiet tier: `make p7-quick`, `make p7` and the nightly run, the
live gates, and `make dev-loop-measures`. Smoke and `targeted` never run one at its measured size,
because a busy host fails it (F170, F172, F174). At the smoke size the P7 rigs record nothing
and fail no target.

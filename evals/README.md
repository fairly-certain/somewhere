# Somewhere agent evaluation suite

This directory holds Somewhere's agent evaluations: the task packs, the fixture they run on, the
graders, the harness adapters, the suites and the committed baseline scorecards. It extends
`sw-eval` (`tools/cmd/sw-eval`, `tools/internal/eval`) and does not replace it.

The suite answers one question at four costs: does a change make agents faster, cheaper or
more correct on Somewhere machines?

## The four tiers

| Tier | What runs | Model | Cost | Time | When |
| --- | --- | --- | ---: | ---: | --- |
| **0: micro-bench** | `scripts/tier0-workspace-bench.sh`: timed contract probes of the workspace verbs on one machine | none | $0 | ~7 s | Every change to the workspace family, the guest daemon or `sw fs` |
| **1: scripted** | `sw-eval run --all --mode scripted`: each task's own scripted agent against a scratch `swd-harness` | none | $0 | ~25 s | Every change to capabilities, Views, the MCP export or skills |
| **2: live sandbox** | `scripts/run-task.sh`: a real model codes, audits or triages a task pack on one machine | one | ~$1–3 per task | 5–20 min per task | Before a workspace release, or after a change to the agent surface |
| **3: matrix** | Tier 2 across providers × models × surfaces, three trials per cell | several | ≤ $15 | hours | Release cuts only, with the owner's permission |

Tiers 0 and 1 together are `suites/pr-fast.yaml` and run in under a minute
(`scripts/run-suite.sh`). Tiers 2 and 3 are `suites/workspace-coding.yaml` and
`suites/release-matrix.yaml`.

Each tier catches what the tier below cannot. Tier 0 proves the verbs work and how fast they
are. Tier 1 proves that an agent with a perfect plan reaches the right capability through the
shipped tool surface. Tier 2 shows how a real model actually behaves with that surface:
spills, retries, first-try patches and wall clock. Tier 3 shows whether that holds on every
provider and model.

## Layout

```text
evals/
  README.md                      this file
  suites/                        what each suite runs, its budget and its pass rule
    pr-fast.yaml                 Tier 0 + Tier 1, $0, < 60 s
    workspace-coding.yaml        Tier 2 coding, audit and context-efficiency tasks
    release-matrix.yaml          Tier 3 provider × model × surface, 3 trials, max $15
  fixtures/ts-desk-app/          public, zero-dependency TypeScript fixture (node --test)
  tasks/                         declarative task packs: task.yaml + prompt.md + grade.sh
    coding/multi-file-refactor/  unify cues and toolbar across six desks, add tests
    coding/patch-verify-loop/    fix three bugs through workspace.patch.v1 + verify
    audit/state-machine-audit/   read-only audit graded against gold-findings.yaml
    context-efficiency/noisy-suite-triage/  one fix behind 200 lines of noisy stderr
    private/                     local-only overlays for proprietary replays (ignored by Git)
  harnesses/                     adapters that run one agent on one task (see its README)
  scripts/
    tier0-workspace-bench.sh     Tier 0
    run-suite.sh                 Tier 0 + Tier 1, with the cloud-sandbox leak check
    run-task.sh                  one Tier 2/3 trial: seed, agent, read back, grade, scorecard row
    lib/                         prepare-task.sh, grade-task.sh and grade.mjs (shared graders)
  results/                       local output (ignored by Git)
```

See the [harness adapters](harnesses/README.md), [TypeScript desk fixture](fixtures/ts-desk-app/README.md), and [two-branch fixture](fixtures/gwr-two-branch/README.md).

## Run it

Tier 0 and Tier 1 against a running local machine:

```bash
make eval-quick                      # builds target/debug/swd-harness for Tier 1
evals/scripts/run-suite.sh --tier all --machine firecracker/int-9327
evals/scripts/run-suite.sh --tier 0 --machine firecracker/int-9327 --dry-run   # print only
```

`run-suite.sh` writes `tier0.jsonl` and `tier1.jsonl` under `evals/results/<stamp>/`. It
fails when any probe fails, when any scripted task is not correct, or when the suite leaves
more cloud sandboxes running than it found.

Tier 0 alone, against a fixture it seeds under `~/forge-eval/` and removes afterwards, or
read-only against an existing checkout (defaults to `--warmup 1 --repeat 3`, probes MCP
`server/discover` + `tools/list --profile coding`, records `p50_ms`/`p95_ms`/`min_ms`/`max_ms`
alongside `step_ms`, and appends to
`${XDG_STATE_HOME:-$HOME/.local/state}/somewhere/eval/tier0.jsonl` outside the repository):

```bash
evals/scripts/tier0-workspace-bench.sh --machine firecracker/int-9327
evals/scripts/tier0-workspace-bench.sh --machine firecracker/int-9327 --warmup 0 --repeat 1
evals/scripts/tier0-workspace-bench.sh --machine firecracker/int-9327 --repo frontends/frontend \
  --probe-file package.json --probe-pattern useScannerFocus
```

One live Tier 2 trial:

```bash
evals/scripts/run-task.sh --task evals/tasks/coding/patch-verify-loop \
  --adapter claude-mcp --machine firecracker/int-9327 --model claude-opus-5-5
evals/scripts/run-task.sh --task evals/tasks/coding/patch-verify-loop --adapter host-baseline
evals/scripts/run-task.sh --task evals/tasks/coding/patch-verify-loop \
  --adapter none --machine firecracker/int-9327      # $0 round trip: seed, read back, grade
```

Each trial appends one `forge-eval.live.v1` row to `evals/results/live.jsonl` and keeps its
prompt, transcript, answer, metrics and grade under `evals/results/runs/`.

`run-task.sh` and Tier 0 move the task's tree as one gzipped tar
(`scripts/lib/bulk-transfer.sh`): one `sw fs run` call seeds it and two calls read it back,
where one call per file took 6 to 7 s per direction on a remote sandbox. `--transfer-mode
auto` (the default) falls back to one call per file when the machine has no `tar` or the bulk
call fails, `bulk` fails instead, and `per-file` never sends a tar. The row's `transfer`
member records the path each direction took, its calls and the read-back time. A tree whose
base64 archive is over `EVAL_BULK_ARGV_MAX_BYTES` (40,960 by default, under Boat's command
limit) goes up through `sw fs write` and is unpacked with one more call.

## Compare

`sw-eval compare` reads two JSONL scorecards. Both kinds of row work: the metric lines
`sw-eval scorecard` appends, and the live rows Tier 0, 2 and 3 write. It aggregates the
trials of each `(task, environment, model)` group (median, minimum, maximum and pass rate) and
prints the candidate's deltas for `pass_rate`, `wall_ms`, `tool_exec_ms`, `verify_wall_ms`,
`items`, `spill_count`, `tool_errors` and `estimated_usd`.

```bash
cd tools
go run ./cmd/sw-eval compare --fail-on-regression --threshold-pct 20 base.jsonl candidate.jsonl
go run ./cmd/sw-eval compare -json base.jsonl candidate.jsonl
```

With `--fail-on-regression` it exits non-zero when the pass rate falls, spills or tool errors
rise, or `tool_exec_ms` or `verify_wall_ms` grows by more than `--threshold-pct` (default 20).
Wall clock and items are reported but never fail the comparison on their own: in Round 4 the
model's own generation was over 92% of wall time, so they vary more than the surface does.
`--round` (or `--baseline-round` and `--candidate-round`) picks rows by round, so one file can
hold a history of rounds.

To score stored Tier 1 runs again under a changed oracle, use `sw-eval rescore --state
<dir>`; `compare` then compares the new scorecard with the old one.

## Scorecard rows

A live row is one trial:

```json
{"schema":"forge-eval.live.v1","suite":"workspace-coding","task":"patch-verify-loop",
 "environment":"firecracker","model":"claude-opus-5-5","surface":"mcp","round":"r5","trial":1,
 "passed":true,"wall_ms":412000,"items":31,"tests_passed":19,"tests_total":19,
 "workspace":{"sandbox_setup_ms":4400,"tool_exec_ms":2100,"verify_wall_ms":900,
   "spill_to_disk_count":0,"jq_unpack_count":0,"tool_error_count":1,
   "patch_attempts":2,"patch_first_try_count":1,"patch_first_try_rate":0.5,
   "tokens_in":5200,"tokens_cached":91000,"tokens_out":7100,"estimated_usd":0.61}}
```

`workspace` is `eval.WorkspaceMetrics` (`cli/internal/eval/workspace.go`). The same struct is
optional on `sw-eval`'s `record.json` and on a model hook's `hook-report.json`, so a Tier 1
model run can report it as well; `sw-eval scorecard` then adds `eval.workspace.*` means.
Every member is optional, and nothing is estimated from bytes: a harness reports what it can
see.

## Add a task pack

1. Make a directory under `tasks/<category>/<name>/` with:
   - `task.yaml`: `schema: forge-eval.task-pack.v1`, `name`, `tier`, `category`, `fixture`
     (a directory relative to the repository root), optional `overlay` (files copied over the
     fixture, relative to the task), `prompt`, `grader`, `read_only`, `timeout_minutes`,
     `max_usd`, `verify`, `capabilities`, `protected` and `metrics`.
   - `prompt.md`: exactly what the agent is told. Say how to verify; never hint at the answer.
   - `grade.sh`: takes `--work <tree>` (and `--answer <file>` for a read-only task), prints
     one JSON object with at least `passed`, `tests_passed`, `tests_total` and
     `files_changed`, and exits 0 only when it passes. The public packs call
     `scripts/lib/grade-task.sh` with a grader kind from `scripts/lib/grade.mjs`; add a kind
     there for a new kind of check.
2. Check it both ways before committing it:
   - the unsolved tree must fail: `run-task.sh --task <dir> --adapter none` (add `--machine` to
     also prove the round trip through `sw fs`);
   - a solved tree must pass: prepare it with `scripts/lib/prepare-task.sh <dir> <tmp>`, solve
     it by hand and run `grade.sh --work <tmp>`. Do not commit the solution.
3. Add it to the suites that should run it.

Keep graders deterministic: no model judges, no network and only Node built-ins, so a grade
is the same on every machine.

## Guardrails

**Cost.** Tiers 0 and 1 are free. Tier 2 and 3 tasks each carry `max_usd`, and each suite has
a `budget.max_usd`; the release matrix stops starting cells at $15. Before creating non-local
compute, read `sw provider list` or `sw placement plan` and prefer `local_free` over
`included_pool` over `payg`. Respect `quota_exhausted` and `SW_BUDGET_EXCEEDED`.
`run-suite.sh` checks for leaked cloud sandboxes; after any Tier 3 run, confirm `0` with
`sw provider list --refresh` and stop strays with `sw fleet sleep` and
`sw machine destroy --yes --force`. No tier runs on a schedule.

**Leakage.**

- The agent sees only the task's tree on the machine and its prompt. Graders, gold findings
  and baselines stay on the host and are never seeded into the machine.
- The fixture's defects are deliberate and documented only in `gold-findings.yaml` and the
  graders. Do not add comments that point at them.
- Never commit a reference solution: a solved tree in the repository is one search away from
  the next agent.
- Private replays stay under `tasks/private/`, which Git ignores (see its README). Committed
  baseline rows carry measurements only, never code, prompts or transcripts.
- Results and transcripts go to `evals/results/`, which Git also ignores.

**Trust.** A pass is the grader's verdict alone. The friction and workspace metrics explain a
result; they never change it.

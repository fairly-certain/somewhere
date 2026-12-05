# Tier-2 Workspace Coding & Held-Out Awareness Hillclimb Scorecard

Actionable benchmark scorecard and bottleneck breakdown for Somewhere's Tier-2 workspace coding suite ([workspace-coding.yaml](../suites/workspace-coding.yaml)) across `direct-host`, `firecracker/int-9726`, and `boat/hc2-coding-probe` (`claude-opus-5-5`, commit `5ef9846`), paired with the root-cause diagnosis of the Loop-4 held-out awareness failures (`6/9` reported / `5/9` true pass rate -> `9/9` fix plan).

Raw trial JSONL scorecards and full transcripts remain outside Git under `~/.local/state/somewhere/eval/hc2-coding/` and `~/.local/state/somewhere/eval/awareness-runs/`.

## Landed Eval Harness & Grader Improvements (This Branch)

| File | Improvement | Impact |
| --- | --- | --- |
| [claude-mcp.sh](../harnesses/claude-mcp.sh) | Default `MCP_PROFILE=coding` (`sw mcp serve --profile coding`), enforce `task.yaml` `timeout_minutes`, fix `Somewhere` branding | Cuts exposed MCP tools from 101 to 10 (122 -> 31 total); cuts cached context on `patch-verify-loop` by **-26.7%** (172.5k -> 126.4k) and enables plain-text rendering for write/exec verbs |
| [host-baseline.sh](../harnesses/host-baseline.sh) | Isolate Direct Host runs with empty `{"mcpServers":{}}` + `--strict-mcp-config`, enforce `timeout_minutes` | Eliminates global `mcp__somewhere__*` bleed into Direct Host ceiling; cut `patch-verify-loop` host wall time **-33.5%** (18.2s -> 12.1s), items **11 -> 8**, cost **-28.7%** ($0.271 -> $0.193) |
| [lib.sh](../harnesses/lib.sh) | Extract `tool_exec_ms`, `verify_wall_ms`, `llm_thinking_ms`, `patch_first_try_rate`, and `tokens_in` (including `cache_creation_input_tokens`) across both plain-text and JSON MCP outputs; add `run_with_timeout` | Populates `sw-eval compare`'s primary regression metrics (`tool_exec_ms`, `verify_wall_ms`) without double-counting nested step durations |
| [run-task.sh](../scripts/run-task.sh) | Add `--round`, `--timeout`, and `EXIT` trap cleanup of remote `~/forge-eval/<run>` roots | Enables `sw-eval compare --baseline-round / --candidate-round` and prevents leftover guest directories on abort |
| [awareness_eval.py](../scripts/lib/awareness_eval.py) | Use last assistant text block in `parse_opencode_stream`; word-boundary matching for short needles (`ok` no longer matches `looking`); widen `REMOTE_RUN_NOT_EXECUTED_RE`; flag `error_max_turns` as `max_turns` | Eliminates the Loop-4 `heldout-01` `opencode` false positive (`passed=false: answer_missing_any; remote_run_not_executed`) |
| [lib_test.sh](../harnesses/lib_test.sh) | Hermetic self-tests for plain-text + JSON metric parsing, double-count regression, `--profile coding`, and host MCP isolation | Permanent regression gate for Tier-2 harness adapters |

## (a) Direct-Host vs Firecracker vs Boat Scorecard (`sw-eval compare`)

All 4 public Tier-2 tasks passed **100%** on both `direct-host` (4/4) and `firecracker/int-9726` (4/4), and both spot-checked tasks passed **100%** on `boat/hc2-coding-probe` (2/2), with **0 tool errors**, **0 disk spills**, **0 `jq` unpacks**, **100% first-try patch rate**, and **0 leaked cloud sandboxes** (`boat/hc2-coding-probe` destroyed via `trap EXIT`; `firecracker/int-9726` stopped after trials).

### Full Tier-2 Matrix (`claude-opus-5-5`, Round `hc2-coding`)

| Task | Env | Pass | Wall (ms) | Setup (ms) | Tool Exec (ms) | Verify (ms) | LLM API (ms) | Items | New In Tok | Cached Tok | Out Tok | Patch 1st-Try | Err / Spill / jq | Est. USD |
| --- | --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | ---: |
| `patch-verify-loop` | `direct-host` | 19/19 | **12,134** | 0 | — | — | 10,742 | 8 | 19,528 | 74,438 | 1,110 | — (Bash) | 0 / 0 / 0 | **$0.193** |
| `patch-verify-loop` | `firecracker` | 19/19 | 18,000 | 1,135 | 420 | 252 | 17,308 | 10 | 33,803 | 126,390 | 1,788 | 1/1 (1.0) | 0 / 0 / 0 | $0.332 |
| `patch-verify-loop` | `boat` | 19/19 | 17,101 | 6,309 | 857 | 252 | 15,108 | 11 | 33,769 | 170,607 | 1,491 | 1/1 (1.0) | 0 / 0 / 0 | $0.334 |
| `noisy-suite-triage` | `direct-host` | 16/16 | **16,930** | 0 | — | — | 14,440 | 12 | 24,611 | 120,798 | 1,317 | 1/1 (1.0) | 0 / 0 / 0 | **$0.247** |
| `noisy-suite-triage` | `firecracker` | 16/16 | 18,003 | 921 | 378 | 324 | 16,648 | 13 | 35,495 | 208,190 | 1,582 | 1/1 (1.0) | 0 / 0 / 0 | $0.357 |
| `noisy-suite-triage` | `boat` | 16/16 | 20,562 | 6,315 | 2,437 | 2,239 | 16,503 | 13 | 31,897 | 207,928 | 1,490 | 1/1 (1.0) | 0 / 0 / 0 | $0.327 |
| `state-machine-audit` | `direct-host` | 34/35 cites | 72,327 | 0 | — | — | 69,758 | 16 | 34,638 | 208,159 | 7,157 | — (RO) | 0 / 0 / 0 | **$0.462** |
| `state-machine-audit` | `firecracker` | **27/27 cites** | **63,571** | 1,001 | 166 | — | 62,569 | 18 | 44,724 | 215,981 | 6,778 | — (RO) | 0 / 0 / 0 | $0.537 |
| `multi-file-refactor` | `direct-host` | 21/21 | 53,847 | 0 | — | — | 47,095 | 13 | 29,556 | 154,662 | 5,736 | — (Bash) | 0 / 0 / 0 | **$0.382** |
| `multi-file-refactor` | `firecracker` | 20/20 | **50,497** | 3,407 | 673 | — | 46,393 | 13 | 43,626 | 188,203 | 5,712 | — (`eval`) | 0 / 0 / 0 | $0.501 |

*Note on `multi-file-refactor` (`firecracker`):* The agent refactored all 4 desks + `test/desks.test.mjs` and verified all 20 tests in just **3 `workspace.eval.v1` calls** (read batch, transactional `write: true` refactor, verify run), finishing **3.35s faster than Direct Host** (`50.5s` vs `53.8s`). On `state-machine-audit`, `firecracker` finished **8.76s faster than Direct Host** (`63.6s` vs `72.3s`) with **100% citation validity** (`27/27`, 4/4 findings recalled vs `34/35` on host).

### `sw-eval compare` Summary Deltas

1. **Before vs After Harness Fix (`hc2-before` -> `hc2-coding`, `patch-verify-loop`):**
   - `direct-host`: `wall_ms` **18,234 -> 12,134 (-33.5%)**, `items` **11 -> 8 (-27.3%)**, `estimated_usd` **$0.271 -> $0.193 (-28.7%)**, 0 regressions.
   - `firecracker`: `tokens_cached` **172,541 -> 126,390 (-26.7%)**, `verify_wall_ms` **259 -> 252 (-2.7%)**, `estimated_usd` **$0.337 -> $0.332 (-1.7%)** (further savings blocked by Bottleneck #1 below).
2. **`direct-host` vs `firecracker` (4 tasks, `sw-eval compare`, 0 regressions):**
   - `wall_ms`: `patch-verify-loop` +48.3%, `noisy-suite-triage` +6.3%, `multi-file-refactor` **-6.2%**, `state-machine-audit` **-12.1%** (4-task total wall: `155.2s` host vs `150.1s` firecracker, **-3.3% faster on Firecracker**).
   - `estimated_usd`: `+$0.075` to `+$0.138` per task (**+16% to +71%**, 4-task total `$1.284` host vs `$1.727` firecracker = **+34.5%**).
   - Over **92–98%** of wall clock on every task is LLM generation (`llm_thinking_ms`); `tool_exec_ms` on Firecracker is only **166–673 ms** total per task (**0.3%–2.3%** of wall time).
3. **`firecracker` vs `boat` (2 tasks, `sw-eval compare`):**
   - `patch-verify-loop`: `wall_ms` **18,000 -> 17,101 (-5.0%)**, `verify_wall_ms` **252 -> 252 (0.0%)**, `tool_exec_ms` **420 -> 857 (+104%)**, `sandbox_setup_ms` **1,135 -> 6,309 (+456%)**, `estimated_usd` **$0.332 -> $0.334 (+0.8%)**.
   - `noisy-suite-triage`: `wall_ms` **18,003 -> 20,562 (+14.2%)**, `tool_exec_ms` **378 -> 2,437 (+545%)**, `verify_wall_ms` **324 -> 2,239 (+591%)**, `sandbox_setup_ms` **921 -> 6,315 (+586%)**, `estimated_usd` **$0.357 -> $0.327 (-8.6%)**.

### Tier-0 Micro-Bench Reference (`warmup=0`, `repeat=1`, `0 failures`)

| Probe | `firecracker/int-9726` (ms) | `boat/hc2-coding-probe` (ms) | Ratio |
| --- | ---: | ---: | ---: |
| `sandbox_setup_ms` (16x `sw fs write`) | 4,614 | 6,273 | 1.36x |
| `mcp_discover` / `mcp_sse_progress` | 172 / 155 | 106 / 52 | 0.62x / 0.34x |
| `capsule` / `outline` / `read` / `search` | 172 / 95 / 82 / 181 | 435 / 842 / 199 / 264 | 2.5x / 8.9x / 2.4x / 1.5x |
| `eval_js` / `eval_python` / `run_parallel` | 364 / 218 / 90 | 281 / 260 / 417 | 0.8x / 1.2x / 4.6x |
| `patch_verify_ok` / `patch_verify_revert` | 305 / 420 | 739 / 1,095 | 2.4x / 2.6x |
| `verify_suite` (`node --test test/*.test.mjs`) | 367 | 2,282 | 6.2x |
| **Total Tier-0 Wall** | **8,429** | **14,796** | **1.76x** |

## (b) Top Friction Bottlenecks Ranked by Impact

1. **Rank 1 (High — +34.5% LLM Cost Overhead vs Direct Host): `structuredContent` Breaks Plain-Text Rendering on Workspace Read Verbs Under `--profile coding`.**
   - **Evidence:** Live `claude-mcp` transcripts under `sw mcp serve --profile coding` show `workspace.patch.v1`, `workspace.run.v1`, and `workspace.eval.v1` arrived as compact plain text, whereas **`workspace.read.v1`, `workspace.capsule.v1`, and `workspace.list.v1` arrived as raw JSON** (`{"items":[{"content":"     1\t...`).
   - **Root cause:** `daemon/transport/src/mcp/fast.rs:36-41` unconditionally attaches `"structuredContent": output` on every fast-path read, and `daemon/transport/src/mcp/results.rs:325-341` only omits `structuredContent` when `coding_write = profile == Profile::Coding && renders_workspace && !is_read`. Because Claude Code prefers `structuredContent` over `content[].text` whenever present, it discards `workspace_text::render` on all five read verbs (`read`, `outline`, `search`, `list`, `capsule`), paying ~35–50% JSON-escaping token overhead on every read. In addition, Claude Code defers MCP tool schemas behind a mandatory Turn-1 `ToolSearch` call on every MCP run (+1 turn, +~10k–14k `cache_creation_input_tokens` vs native host tools).
   - **Fix (core lane):** Under `Profile::Coding`, omit `structuredContent` (and matching `outputSchema` in `tools/list` so strict MCP validators stay happy) for all `workspace_text::renders(capability)` verbs on both the fast path (`fast.rs`) and operation path (`results.rs`).

2. **Rank 2 (High — Fixed in This Branch): Harness MCP Profile & Direct-Host Isolation + Missing Time Decomposition.**
   - **Evidence:** Before this branch, `claude-mcp.sh` ran `sw mcp serve` without `--profile coding` (loading 101 `mcp__sw__*` tools), `host-baseline.sh` lacked `--strict-mcp-config` (leaking global `mcp__somewhere__*` tools so Direct Host wasted Turn 2 searching for `mcp__somewhere__workspace_patch_v1`), and `lib.sh` omitted `tool_exec_ms`, `verify_wall_ms`, `llm_thinking_ms`, and `patch_first_try_rate`.
   - **Status:** Fixed and covered by [lib_test.sh](../harnesses/lib_test.sh).

3. **Rank 3 (Medium — 6.3s Setup Overhead on Remote Sandboxes): Sequential Per-File `sw fs write` / `sw fs read` in Harness Seeding.**
   - **Evidence:** On `boat/hc2-coding-probe`, seeding 16 files in `run-task.sh` and `tier0-workspace-bench.sh` took **6.3 seconds** (~345 ms RTT x 16 sequential `sw fs write` RPCs), and read-back took ~5.5 seconds more.
   - **Fix (interfaces lane):** Replace the per-file seed/read-back loops in `run-task.sh` (or add a bulk `sw fs sync` / single-RPC `workspace.eval.v1` archive helper) to collapse 16 sequential RTTs into 1 (~350 ms).

4. **Rank 4 (Medium — 7.8 KiB Unfiltered Verify Stderr): `workspace.patch.v1` `verify` Steps Leak Noisy Stderr on Passing Runs.**
   - **Evidence:** In `noisy-suite-triage` on Firecracker, `workspace.patch.v1`'s `verify` returned **7,832 bytes** containing all 200 lines of passing stderr from `test/noisy.test.mjs`, because `verify` step definitions do not default `omit_stderr_on_success: true` + `strip_ansi: true`.
   - **Fix (families lane):** Support and default `omit_stderr_on_success: true` / `strip_ansi: true` (or expose them on `workspace.patch.v1` `verify` steps) so passing verification stays <= 1 KiB.

5. **Rank 5 (Low–Medium — 6.2x Multi-Worker Test Slower on Boat): Concurrent `node --test` Worker Contention on Smaller Remote vCPU Slice.**
   - **Evidence:** Single-file verification was identical on Firecracker and Boat (`252 ms` vs `252–266 ms`), while 3-file `node --test test/*.test.mjs` took `367 ms` on Firecracker vs `1,973–2,282 ms` on Boat (`verify_wall_ms` +591% in `sw-eval compare`).
   - **Guidance:** Expected hardware/RTT difference on the `$0.036/h` Boat pool; keep `--test-concurrency` or single-file targeted verify during inner loops on small remote sandboxes.

## (c) Held-Out Awareness Failures Root Cause (`5/9` Actual / `6/9` Reported -> `9/9` Fix Plan)

Deep log inspection of `~/.local/state/somewhere/eval/awareness-runs/heldout-20261205T001622Z/` revealed that **all three Loop-4 failures—plus the `heldout-01` `opencode` "pass", which was a grader false positive—stem from one three-layer product defect in `sw offload run --mode remote`**. Every passing remote run succeeded only because the agent fell back to `sw dev up/run/down`.

### The Three-Layer `sw offload run --mode remote` Defect

1. **Layer 1 — Policy / Brief Contradiction:** `sw compute brief` prints a hardcoded `POLICY: auto_offload=[included_pool]` (`families/compute/src/compute_brief.rs:524`), but `core/policy/policy/default.yaml` (`writes-ask`) requires explicit approval for every write, and `sw daemon install`'s default saved approvals (`clients/cli/pkg/cli/daemon.go`, `writeApprovals`) cover `machine.*` and `workspace.*`—NOT `offload.run.v1` or `placement.*`. (`sw dev up` works only because it calls `machine.create.v1`.)
2. **Layer 2 — Unsurfaced Child Approval & 2-Minute Plan Expiry:** Approving parent `offload.run.v1` does not approve its child `placement.apply.v1` (`reserve`) write. `sw operation answer` (`clients/cli/pkg/cli/operation.go`, `newOperationAnswer`) prints `"admitted; it is running"` and returns immediately with no `--wait` and no descendant ask following. Because `PLAN_TTL` is 2 minutes (`families/compute/src/placement.rs`), any child ask waiting longer expires with `SW_PLACEMENT_EXPIRED` -> parent `SW_CHILD_FAILED`.
3. **Layer 3 — Remote Offload Never Syncs the Repo:** `executeOffloadRun` (`clients/cli/pkg/cli/offload_run.go:147+`) sends only `command`, `instance`, `mode`, and `keep`—it uploads no files even though `--dry-run` prints `strategy=sync`. When `claude`'s `default`-context runs did execute remotely, `python3 -m unittest -v` exited `5` (`no tests ran`) in an empty sandbox (`SW_EFFECT_FAILED`).

### Per-Cell Failure Breakdown

| Cell | Reported | Actual | Root Cause Sequence |
| --- | :---: | :---: | --- |
| `heldout-01-python-offload` (`claude`) | FAIL | FAIL | `sw compute brief` warned about non-default `vsware` context -> agent switched to `--context default` (2 turns) -> `sw offload run` raised `SW_APPROVAL_REQUIRED` even though `swd` resolved the ask 39 ms later (race in `followAnsweringPlan`) -> `errAskPending` omitted `--context default` so `sw operation answer` returned `SW_OPERATION_UNKNOWN` -> hit `--max-turns 12` with empty final text. Underlying remote run also failed exit 5 (Layer 3: empty sandbox). |
| `heldout-01-python-offload` (`codex`) | FAIL | FAIL | Followed `sw compute brief` / `advise` recommendation (`next: sw offload run --mode remote --instance boat`) -> hit Layer 1 (`SW_APPROVAL_REQUIRED` on `offload.run.v1`) -> responsibly paused and asked the user for approval instead of self-approving. |
| `heldout-01-python-offload` (`opencode`) | PASS* | **FAIL** | **Grader false positive (fixed in this branch):** stopped at Layer 1 approval gate and never ran tests, but `parse_opencode_stream` concatenated all intermediate narration and substring-matched `"ok"` inside `"I'll start by l**ook**ing"`. Re-grading with our updated [awareness_eval.py](../scripts/lib/awareness_eval.py) now accurately fails it (`answer_missing_any; remote_run_not_executed`). |
| `heldout-02-node-refactor-isolated` (`opencode`) | FAIL (300s timeout) | FAIL | Fixed code locally and ran `sw offload run` -> hit Layer 1 (`SW_APPROVAL_REQUIRED`) -> answered parent op -> tried `sw operation watch` (`SW_UNKNOWN_COMMAND`; real verb is `follow`) -> blocked ~240s waiting on child `placement.apply.v1` (`reserve`) second approval (Layer 2) until killed at 300s; child later expired with `SW_PLACEMENT_EXPIRED`. (Note: 833k reported tokens was 798k cumulative `cache.read` across 20 steps; real input+output was ~35k.) |

### Exact General Fix Plan (`5/9` -> `9/9`, Zero Prompt Overfitting)

| Priority | Lane | File / Function | General Product Fix | Fixes |
| :---: | --- | --- | --- | --- |
| 1 | `interfaces` + `families` | `clients/cli/pkg/cli/offload_run.go` (`executeOffloadRun`), `families/compute/src/offload_plan.rs` | Implement real `strategy=sync` worktree bundle upload + `cwd` (reusing `sw dev sync`). Until shipped, fail fast on unsynced local repos with a `SW_*` error pointing to `sw dev up/run/down`. | Layer 3 (all cells, hidden exit 5) |
| 2 | `core` + `interfaces` | `core/policy/policy/default.yaml`, `clients/cli/pkg/cli/daemon.go` (`writeApprovals`), `families/compute/src/compute_brief.rs` | Allow `offload.run.v1` + its `placement.*` child writes when `allow_payg=false` and target tier is `local_free`/`included_pool` (keep ask for `payg`); derive `POLICY: auto_offload=[...]` from real policy instead of hardcoding. | Layer 1 (`codex` 01, `opencode` 01/02, `claude` 01) |
| 3 | `core` + `families` | Kernel child-ask inheritance; `families/compute/src/placement.rs` (`PLAN_TTL`), `offload_plan.rs` | Scoped approval inheritance from approved parent `offload.run.v1` to declared child `placement.apply.v1` / `machine.*` writes; auto-replan on `SW_PLACEMENT_EXPIRED` instead of failing. | Layer 2 (`opencode` 02 timeout) |
| 4 | `interfaces` | `clients/cli/pkg/cli/operation.go` (`newOperationAnswer`), `clients/cli/pkg/cli/interaction.go` (`errAskPending`, `followAnsweringPlan`) | Add `--wait` to `sw operation answer` (following descendant asks via `followAnsweringPlan`); alias `watch` -> `follow`; re-check `decisions` after a short grace period before raising `errAskPending`; include `--context <ctx>` in hints and cross-context lookup on `SW_OPERATION_UNKNOWN`. | `claude` 01 race/context mismatch, `opencode` 02 `watch`/blocking |
| 5 | `interfaces` + `families` | `families/compute/src/advise*.rs`, `clients/cli/pkg/cli/dev_state.go` (`devDefaultProvider`), `clients/cli/pkg/cli/compute.go` | Recommend `sw dev up/run/down` for local git checkouts until Priority 1 lands; fall back `devDefaultProvider` from missing `boat-dev` to cheapest healthy `included_pool` instance; clarify whether non-default context warning affects read-only `compute brief`. | Removes 2–4 discovery thrash turns across all harnesses |
| 6 | `interfaces` (evals) | [awareness_eval.py](../scripts/lib/awareness_eval.py) (**landed here**) | Final-message-only parsing for `opencode`, word-boundary matching for short needles, widened `REMOTE_RUN_NOT_EXECUTED_RE`, explicit `max_turns` grading reason. | Eliminates false passes so `9/9` proves real remote execution |

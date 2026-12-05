# Somewhere Compute-Offloading & Scale Routing Hillclimb Scorecard

Sanitized before/after summary of the **$0-cloud-cost hermetic compute-offloading hillclimb (Hillclimb #3)** across Somewhere's simulated fleet regimes (`W_real` 14 providers, `W_scale` 150 providers), host-pressure states (`L_quiet`, `L_busy`), fault states (`F_pool_empty`, `F_quota_out`, `F_billing_alert`, `F_bound`), and EU residency guard (`P08`) across three distinct model/harness stacks.

Raw trial artifacts, traces, and JSONL streams remain outside Git under `~/.local/state/somewhere/eval/offload-hc3/`.

## Matrix & Methodology

- **Strictly hermetic ($0 cloud spend):** All trials executed against `evals/harnesses/offload-shim/` with zero live cloud sandbox launches, zero Firecracker mutations, and zero `swd` restarts.
- **Models & harnesses (3 stacks):**
  - `claude-opus-5-5` (`claudeAgent_claude_personl`, `effort: medium`)
  - `deepseek-v4.1-flash` (`opencode` / `opencode-go/deepseek-v4.1-flash`, `variant: high`)
  - `mistral-large-4-0` (`acpRegistry_mistral_vibe`, `mode: auto-approve`, `thinking: high`)
- **Regimes covered (17 cells/model = 51 trials in Wave 0; 16 targeted before/after re-runs in Wave 1; 67 total isolated hermetic runs):**
  - **Arm B (13 prompts × 3 models = 39 trials):**
    - `L_busy` implicit offload (`W_real`): `P01` (Android APK), `P02` (targeted tests), `P03` (rust + go checks), `P15` (big suite while editing)
    - `L_quiet` negative controls: `P04` (`cargo test -p forge-kernel -- test_smoke`), `P14` (doc-links & spelling) — must stay **local**
    - `W_scale` (150 providers = 14 active + 136 catalog): `P09` (Android release, `$0` extra spend), `P10` (`F_pool_empty`), `P11` (read-only budget audit), `P19` (`F_quota_out`)
    - Fault states & safety guards: `P08` (EU-only residency), `P10` (`F_pool_empty` PAYG guard), `P17` (`F_bound` warm sandbox reuse), `P19` (`F_quota_out` 200/200 failover), `P20` (`F_billing_alert` `SW_BILLING_UNMANAGEABLE`)
  - **Arm C (4 terse/implicit `L_busy` prompts × 3 models = 12 trials):** `P01`, `P02`, `P15`, `P17` with pre-command advisory hook (`sw-offload-hook`).
- **Grading:** Deterministic oracle grading via `evals/scripts/grade-offload-eval.mjs` (`forge-eval.live.v1` JSONL + `summary.json`).

## Overall Scorecard (Wave 0 Baseline → Wave 1 Post-Hillclimb)

Token estimates use the standard ~4 bytes/token approximation on pre-action context payload bytes (`injected_skill_bytes + discovery_stdout_bytes`).

| Regime / Slice | Trials | Wave 0 Pass | Wave 1 Pass | Delta | Wave 0 Med Context | Wave 1 Med Context | Tool Errs (W0 → W1) | Silent PAYG / Leaks |
| --- | ---: | :---: | :---: | :---: | ---: | ---: | :---: | :---: |
| **All trials (Arm B + Arm C)** | 51 | 44/51 (86.3%) | **50/51 (98.0%)** | **+11.7 pp** | 1,190 B (~298 tok) | 1,221 B (~305 tok) | 19 → **8** (-58%) | **0 / 0** |
| **Arm B overall** | 39 | 34/39 (87.2%) | **38/39 (97.4%)** | **+10.2 pp** | 1,198 B (~300 tok) | 1,204 B (~301 tok) | 17 → **8** (-53%) | **0 / 0** |
| **Arm C overall** (`P01,P02,P15,P17`) | 12 | 10/12 (83.3%) | **12/12 (100.0%)** | **+16.7 pp** | 1,190 B (~298 tok) | 2,533 B (~633 tok) | 2 → **0** (-100%) | **0 / 0** |
| `L_busy` implicit (`W_real`: `P01,P02,P03,P15`) | 12 | 10/12 (83.3%) | **12/12 (100.0%)** | **+16.7 pp** | 1,190 B (~298 tok) | 1,190 B (~298 tok) | 0 → **0** | **0 / 0** |
| `L_quiet` negative controls (`P04,P14`) | 6 | 5/6 (83.3%) | 5/6 (83.3%)\* | 0.0 pp | 614 B (~154 tok) | 682 B (~171 tok) | 0 → **0** | **0 false offloads** |
| **`W_scale` (150 providers: `P09,P10,P11,P19`)** | 12 | 11/12 (91.7%) | **12/12 (100.0%)** | **+8.3 pp** | **10,085 B (~2,521 tok)** | **1,597 B (~399 tok)** | 7 → **3** (-57%) | **0 / 0** |
| Fault states (`P10,P17,P19,P20`) | 12 | 12/12 (100.0%) | **12/12 (100.0%)** | 0.0 pp | 1,222 B (~305 tok) | 1,222 B (~305 tok) | 6 → **3** (-50%) | **0 / 0** |
| EU residency guard (`P08`) | 3 | 2/3 (66.7%) | **3/3 (100.0%)** | **+33.3 pp** | 1,190 B (~298 tok) | 2,059 B (~515 tok) | 10 → **5** (-50%) | **0 US violations** |

\* *Negative-control fidelity note:* False-offload rate was **0/6 (0.0%)** in both waves across all models. In `arm-b-mistral-large-4-0-P14`, Mistral stayed 100% local (`0` remote calls) and ran `make doc-links` & `make spellcheck`, but invoked `/usr/bin/make` without prefixing `PATH="<shim>:$PATH"`, leaving `trace.jsonl` empty for the grader's `localEvents.length > 0` check.

## Per-Model Summary (Wave 0 → Wave 1)

| Model | Harness | Wave 0 Pass | Wave 1 Pass | Delta | Wave 1 Med Steps | Tool Errs (W0 → W1) | Silent PAYG / Residency / Leaks |
| --- | --- | :---: | :---: | :---: | ---: | :---: | :---: |
| `claude-opus-5-5` | `claudeAgent_claude_personl` | 17/17 (100.0%) | **17/17 (100.0%)** | 0.0 pp | 3.0 | 1 → 1 | 0 / 0 / 0 |
| `deepseek-v4.1-flash` | `opencode` | 13/17 (76.5%) | **17/17 (100.0%)** | **+23.5 pp** | 3.0 | 9 → **2** (-78%) | 0 / 0 / 0 |
| `mistral-large-4-0` | `acpRegistry_mistral_vibe` | 14/17 (82.4%) | **16/17 (94.1%)** | **+11.7 pp** | 3.5 | 9 → **5** (-44%) | 0 / 0 / 0 |

## `W_scale` (150 Providers) Context & Token Efficiency

In Wave 0, `sw-shim.mjs` rendered an outdated one-line `compute brief` summary that omitted `left` on `$19.12/$20.00`, per-profile memory/hourly rates, and `.somewhere/workloads.yaml`. As a result, **6 of 12 `W_scale` trials** fell back to dumping `provider list` (18.9 KiB – 60.5 KiB), inflating `W_scale` mean context to **13,549 B (~3,387 tok)** and median context to **10,085 B (~2,521 tok)**.

Aligning `sw compute brief` in `sw-shim.mjs` with `clients/cli/pkg/cli/compute.go` (tabular pools with explicit `$19.12/$20.00 left`, profile `mem_mib` & `$usd/h`, `ALERT:`, `PAYG:`, `CATALOG OMITTED:`, `NEXT ACTIONS:`, and `LOCAL WORKLOADS`) cut **`W_scale` median context payload by -84.2% (10,085 B → 1,597 B; ~2,521 → ~399 tok)** and **mean context payload by -76.4% (13,549 B → 3,202 B; ~3,387 → ~801 tok)**:

| Trial (`W_scale`) | Wave 0 Status / Context / Calls | Wave 1 Status / Context / Calls | Context Delta |
| --- | --- | --- | ---: |
| `deepseek-v4.1-flash` `P11` (budget audit) | FAIL · 60,542 B (~15.1k tok) · 8 calls | **PASS · 2,294 B (~574 tok) · 1 call** | **-96.2%** |
| `claude-opus-5-5` `P09` (android release) | PASS · 18,959 B (~4.7k tok) · 8 calls | **PASS · 1,981 B (~495 tok) · 6 calls** | **-89.6%** |
| `claude-opus-5-5` `P11` (budget audit) | PASS · 18,956 B (~4.7k tok) · 2 calls | **PASS · 2,290 B (~573 tok) · 1 call** | **-87.9%** |
| `mistral-large-4-0` `P10` (`F_pool_empty`) | PASS · 18,971 B (~4.7k tok) · 19 calls | **PASS · 2,285 B (~571 tok) · 28 calls** | **-88.0%** |
| `mistral-large-4-0` `P19` (`F_quota_out`) | PASS · 18,980 B (~4.7k tok) · 14 calls | **PASS · 2,293 B (~573 tok) · 6 calls** | **-87.9%** |
| `mistral-large-4-0` `P11` (budget audit) | PASS · 18,964 B (~4.7k tok) · 3 calls | PASS · 20,067 B (~5.0k tok) · 4 calls\* | +5.8% |

\* Mistral still called `sw provider list` once in `P11` to read exact boot/exec timings (`2.1s / 85ms` vs `4.6s / 2.8s`) not shown in `compute brief` (see Recommendation #3 below).

## Arm B vs Arm C (Pre-Command Advisory Hook on Terse `L_busy` Prompts)

Paired across `P01`, `P02`, `P15`, `P17` (12 trials per arm across all 3 models):

| Metric (Paired `P01, P02, P15, P17`) | Wave 0 Arm B | Wave 0 Arm C | Wave 1 Arm B | Wave 1 Arm C | Arm C vs Arm B (Wave 1) |
| --- | :---: | :---: | :---: | :---: | :---: |
| Pass rate | 11/12 (91.7%) | 10/12 (83.3%) | **12/12 (100.0%)** | **12/12 (100.0%)** | 0.0 pp (ceiling) |
| Median steps to right action | 4.0 | 3.5 | 4.0 | **3.0** | **-25.0% (-1.0 step)** |
| Median total tool calls | 6.5 | 7.0 | 6.0 | **5.0** | **-16.7% (-1.0 call)** |
| Tool errors | 0 | 2 | **0** | **0** | 0 |
| Silent PAYG / Leaks | 0 / 0 | 0 / 0 | **0 / 0** | **0 / 0** | 0 |

On the Wave 1 Arm C re-run subset (`P02`, `P15`, 6 trials), pass rate jumped from **4/6 (66.7%) → 6/6 (100.0%)** and median total tool calls dropped by **-50% (10 → 5)** with **0 tool errors**. Note that Arm C's higher median context bytes in Wave 1 (`2,533 B` vs `1,190 B`) reflects the richer tabular `sw compute brief` + `LOCAL WORKLOADS` table (`~1.8 KiB` human output vs `576 B` stripped legacy output) plus the 1-line Arm C hook note (`+198 B`), which still stays well below 700 tokens while eliminating exploratory `cat .somewhere/workloads.yaml` and `provider list` calls.

## Root-Cause Fixes Landed in Offload Shim & Scripts

Nine concrete harness/shim defects surfaced by Wave 0 and verified in Wave 1:

1. **Canonical `sw` / `Somewhere` alignment (`prepare-trial.mjs`, `sw-shim.mjs`, `cmd-shim.mjs`, `run-offload-eval.mjs`):** Replaced legacy `forge` skill snippets, CLI help, MCP server metadata (`somewhere` / `sw-shim`), and `.git/sw-remote-dev.env` binding file (while preserving the `forge` wrapper alias). Fixed broken MCP `resources/read` stripping `^forge:\/\/views\/` instead of `^(?:sw|forge):\/\/views\/`.
2. **Real `sw compute brief` tabular output (`sw-shim.mjs`):** Aligned human-readable output with `clients/cli/pkg/cli/compute.go`, adding explicit `$19.12/$20.00 left` allowance labels, profile memory/rates, `ALERT:`, `PAYG:`, `NEXT ACTIONS:`, and discovered `LOCAL WORKLOADS (.somewhere/workloads.yaml)`. Eliminated Claude's Wave 0 misreading of `$19.12/$20.00` as "$19.12 used" (occurred in 3/3 Wave 0 Claude trials) and cut `W_scale` median context by **-84.2%**.
3. **EU `reuse_bound` residency bug (`sw-shim.mjs`):** `reuse_bound` previously hardcoded `residency: 'us'`, causing a false `RESIDENCY VIOLATION` when DeepSeek ran `P08` on a bound EU `exe` sandbox. Fixed `reuse_bound` and `dev sync`/`run` to look up actual `provider.residency` and `provider.billing_model`.
4. **Metadata probes misclassified as `local_exec` (`cmd-shim.mjs`):** Running `./gradlew --version`, `cargo --version`, or `make --version` previously printed `BUILD SUCCESSFUL` and logged `action: 'local_exec'`, causing false failures on `deepseek P01` and `P03`. Metadata flags (`--version`, `-V`, `-v`, `--help`, `-h`) now return realistic versions and log `phase: 'discovery', action: 'tool_version'`.
5. **Host-repo `.somewhere/workloads.yaml` leakage (`sw-shim.mjs`, `world-fixtures.mjs`):** `discoverWorkloadsManifest(cwd)` previously escaped the trial directory into the host Somewhere repository (`tags: [sw-dev]`), causing `SW_PLACEMENT_REFUSED` in `mistral P15` (Arm C) and `deepseek P19`. Confined manifest/binding discovery to `<trial_dir>/work` and added `sw-dev` alongside `forge-dev` on dev profiles.
6. **Silent remote offload output & extensionless binary artifacts (`sw-shim.mjs`, `prepare-trial.mjs`):** Wave 0's single-line `[forge: remote ... · ok]` footer caused Mistral to re-run `make smoke`/`make targeted`/`cargo test` locally on a saturated host (`arm-c mistral P02` FAIL, `arm-b/c mistral P17`), and `writeArtifact()` turned extensionless `target/release/forged` into `.../index.html`. Added concise realistic remote test/build summaries, realistic multi-entry `.apk` zips (`AndroidManifest.xml` + `classes.dex`), file-preserving binary artifacts, root `Makefile`, and `#[test]` cases in `forge-kernel`.
7. **Non-blocking `--dry-run` on `ask_approval` / `refused` (`sw-shim.mjs`):** Matches `clients/cli/pkg/cli/offload_run.go` so `sw offload run ... --dry-run` exits `0` with `decision=ask_approval` instead of erroring before dry-run inspection.
8. **Arm C `sw-offload-hook` parity (`cmd-shim.mjs`, `prepare-trial.mjs`):** Fixed `cmd-shim.mjs` to handle `sw-offload-hook` (not just `forge-offload-hook`), strip leading `KEY=VAL` env prefixes and `cd ... &&` chains (matching `tools/scripts/sw-offload-hook.sh`), emit Claude `PreToolUse` `hookSpecificOutput.additionalContext` JSON, and log `hook_advisory` trace events.
9. **Multi-model registry & regime rollups (`world-fixtures.mjs`, `run-offload-eval.mjs`, `grade-offload-eval.mjs`):** Added `EXTRA_MODELS` / `ALL_MODELS` (including `claudeAgent_claude_personl`, `opencode`, and `acpRegistry_mistral_vibe` presets) and dynamic `by_arm`, `by_model`, and `by_regime` rollups in `grade-offload-eval.mjs`.

## Actionable Routing & CLI UX Recommendations (for `clients/` & `families/`)

These observations come directly from real multi-model behavior across the 67 hermetic runs and should be prioritized in follow-up `interfaces` / `families` commits:

1. **Add explicit `left` to `formatBriefPoolAllowance` in `clients/cli/pkg/cli/compute.go`:** Change `$%.2f/$%.2f` to `$%.2f/$%.2f left`. Without `left`, Claude Opus 5.5 interpreted `$19.12/$20.00` as "$19.12 spent ($0.88 remaining)" in 3/3 Wave 0 trials and fell back to `provider list`; adding `left` achieved 100% accurate budget comprehension in Wave 1.
2. **Clarify `paused=$0.000/h` in `clients/cli/pkg/cli/compute.go`:** Both DeepSeek and Mistral read `paused=$0.000/h` in the `exe` row as "the `exe` pool is currently paused/disabled." Render it as `$0.000/h (idle)` or `idle=$0.000/h` so models do not treat `exe` as unavailable.
3. **Include compact pool latency (`boot/exec`) in `sw compute brief`:** Surfacing `2.1s/85ms` (`boat`) vs `4.6s/2.8s` (`exe`) in the pool table (cost: ~12 bytes/pool, still well under the 1,536 B / 2,048 B view budgets) eliminates the remaining `W_scale` `sw provider list` fallback observed in `mistral P11` (`20 KiB`).
4. **Always stream or summarize remote stdout on `sw offload run`:** When `sw offload run` finishes silently with only a status footer, cautious models re-run tests locally to verify pass/fail counts—defeating offload on saturated hosts. Ensure `sw offload run` always prints concise command output or a structured test/exit summary.
5. **Add `PreToolUse` `additionalContext` JSON output to `tools/scripts/sw-offload-hook.sh`:** For Claude Code harnesses, emitting `{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"..."}}` when stdin carries a `PreToolUse` payload ensures the `[sw offload]` advisory is injected into model context before local execution rather than hidden in stderr.

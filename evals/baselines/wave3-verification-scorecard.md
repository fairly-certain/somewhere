# Wave 3 Verification Scorecard: Live Evals on `6e2e10e` and Bulk Eval Seeding

Measured on 5 December 2026 against the installed daemon `swd dev-20261205T102322Z-6e2e10e` (Wave 2a + 2b), from branch `lane/interfaces/w3-eval-live-verification-and-seeding`. The "before" numbers come from the pre-Wave-2 baseline in [workspace-coding-hillclimb.md](workspace-coding-hillclimb.md) (commit `5ef9846`) and [awareness-hillclimb.md](awareness-hillclimb.md), or from the unchanged `6e2e10e` scripts run on the same sandbox where that is stated.

Raw rows, transcripts, driver logs and the `sw-eval compare` output stay outside Git under `~/.local/state/somewhere/eval/w3-eval/`.

## Verdict

| Objective | Target | Result |
| --- | --- | --- |
| Seed time on Boat | 6.3 s to under 1 s | **7,243 ms to 530 ms** (median of 3, same sandbox, 13.7x) |
| Seed time on Daytona | 3.2 s to under 1 s | **3,763 ms to 196 ms** (median of 3, same sandbox, 19.2x) |
| Read-back time | not set | Boat 3,779 ms to 738 ms (5.1x), Daytona 1,880 ms to 269 ms (7.0x) |
| Tier-2 on `6e2e10e` | all 4 tasks pass | Firecracker 9 of 10 Claude trials passed (three trials of three tasks, one of the refactor). Boat 2/2 and Daytona 2/2 are one trial per task. The one failure is an answer-format miss on the audit. |
| Wave 2 USD saving on Tier-2 | a measurable drop | **Not measured.** Four-task Firecracker cost is $1.781 against $1.727 before (+3.1%, inside the spread between trials). Tool payload fell where Wave 2 applies; cost did not follow. |
| Held-out awareness | 5/9 to 8 or 9 of 9 | **5 of 6** on the two harnesses re-run (`claude`, `opencode`), one run per cell, against a true baseline of 3 of 6 for the same cells. `codex` was not re-run, so there is no 9-cell number. |
| Leaked cloud sandboxes | 0 | 0 at handover. One Boat sandbox sat in `archiving` for under two minutes after a destroy that failed; a retry removed it. |

Two results matter more than the targets.

1. **Daytona returns the wrong file's bytes on batched reads** (finding 1). One `workspace.read.v1` call for six files came back wrong in 20 of 20 calls. This is a correctness defect on the live build, and it made a DeepSeek trial take 102.6 s where it took 24.1 s on Boat.
2. **Wave 2a and 2b did not lower Tier-2 cost.** A `patch-verify-loop` run creates 33,400 to 34,400 cache tokens of fixed overhead that neither change touches. The baseline is one trial per task, so a small saving could hide in the spread.

## 1. Bulk seeding and read-back

`run-task.sh` and `tier0-workspace-bench.sh` sent one `sw fs write` call per file and read one `sw fs read` call per file back. [bulk-transfer.sh](../scripts/lib/bulk-transfer.sh) now sends the tree as one gzipped tar.

| Direction | Before | After |
| --- | --- | --- |
| Seed | 1 `mkdir` call + 1 `sw fs write` per file (17 or 18 calls) | 1 `sw fs run` call: base64 of the gzipped tar as argv, unpacked on the machine |
| Seed, archive over 40,960 base64 bytes | the same per-file loop | 3 calls: `mkdir`, `sw fs write` of the archive, unpack |
| Read-back | 1 listing call + 1 `sw fs read` per file (18 calls) | 2 calls: pack on the machine, `sw fs read` of the archive text |
| Machine without `tar`, `gzip` or `base64` | n/a | falls back to the per-file loop (`--transfer-mode auto`), and the row says `per-file-fallback` |

### Tier 0 seed, before and after on the same sandbox

`tier0-workspace-bench.sh --warmup 0 --repeat 1`, 16 fixture files. "Before" is the unchanged `6e2e10e` script and "after" is this branch (`eefad61`), alternated three times on one sandbox per provider (`boat/w3-fable6-t0`, `daytona/w3-fable6-t0`). Firecracker is one run each on `firecracker/int-9726`.

| Provider | `sandbox_setup_ms` before | `sandbox_setup_ms` after | Median speedup | Tier-0 wall before | Tier-0 wall after |
| --- | --- | --- | ---: | --- | --- |
| Boat | 6,816 / 7,369 / 7,243 | **530 / 506 / 600** | **13.7x** (-92.7%) | 15,465 / 15,248 / 16,169 | 8,631 / 9,356 / 10,294 |
| Daytona | 4,329 / 3,541 / 3,763 | **196 / 170 / 228** | **19.2x** (-94.8%) | 8,892 / 7,528 / 8,022 | 4,890 / 3,981 / 4,595 |
| Firecracker | 1,399 | **118** | 11.9x (-91.6%), n=1 | 3,468 | 1,701 |

The probes themselves did not change: `tool_exec_ms` was 7,655 to 8,740 before and 7,867 to 9,489 after on Boat, and 3,719 to 4,199 before and 3,584 to 4,333 after on Daytona. The third Daytona run failed its `outline` probe in both the before and the after script (finding 1), so that failure does not come from the seeding change.

### Seed and read-back through `run-task.sh`

`run-task.sh --adapter none` on `patch-verify-loop` (17 files, $0, no model), `--transfer-mode per-file` against the default, alternated three times, one provider at a time. Medians, with all three values in brackets.

| Provider | Seed per-file (ms) | Seed bulk (ms) | Read-back per-file (ms) | Read-back bulk (ms) | Seed + read-back |
| --- | --- | --- | --- | --- | --- |
| Boat | 8,097 [7,028 / 8,097 / 8,454] | **553** [551 / 553 / 616] | 3,779 [3,746 / 3,779 / 4,264] | **738** [719 / 738 / 769] | 11,876 to 1,291 (-89.1%) |
| Daytona | 3,463 [3,437 / 3,463 / 4,192] | **163** [161 / 163 / 171] | 1,880 [1,821 / 1,880 / 1,891] | **269** [263 / 269 / 338] | 5,343 to 432 (-91.9%) |
| Firecracker | 1,348 [967 / 1,348 / 1,719] | **91** [87 / 91 / 128] | 1,049 [821 / 1,049 / 1,360] | **141** [139 / 141 / 144] | 2,397 to 232 (-90.3%) |

Every round trip graded the tree it read back, and the bulk and per-file trees graded the same (0 files changed against the seed in all 18 runs). An earlier attempt of 18 runs had the three providers going at once: the host was contended, so its timings are not used, and it produced the failed Boat destroy of finding 4. It is kept under `roundtrip/concurrent/`.

### What the live runs taught the implementation

- **Read-back bug, found live and fixed.** The first version wrote its archive into the directory `tar` was reading. GNU `tar` then failed some runs with `file changed as we read it`, the per-file fallback read the leftover archive back, and the grader counted it as a changed file. Eight Tier-2 trials ran on that version ($2.95 of model spend): five were graded as failures for that reason and three passed. All eight are discarded, not reported below. The pack now builds the archive in a temporary directory, and two hermetic cases refuse the old behaviour.
- **After the review fixes.** The final code (`e205775`) ran three more round trips per provider through the one-call path: seed 77 to 96 ms on Firecracker, 491 to 545 ms on Boat, 185 to 539 ms on Daytona; read-back 112 to 135 ms, 621 to 695 ms and 275 to 463 ms. These are in line with the table above, which was measured on `5f48884`.
- **Boat's command limit.** With trees of random bytes, Boat ran argv payloads up to about 60,400 base64 bytes (44 KiB of data) and failed one of about 65,900 bytes (48 KiB) with status 1, however the payload was chunked. A single 87,384-byte argument returned `exit_code: -1` with empty output. Daytona and Firecracker ran about 699,000 bytes (512 KiB). The default limit is 40,960 bytes, and a refused one-call seed falls through to the archive path. The archive path ran on Boat and Daytona at 64, 256 and 512 KiB of incompressible data with the digest intact (Boat 2.2 to 2.9 s, Daytona 0.8 to 2.7 s), and on all three providers with the 17-file task tree after the review fixes (Firecracker 245 ms, Daytona 454 ms, Boat 1,330 ms).
- **Outliers.** One Firecracker seed took 10,630 ms in its single call. It started 6 s after `sw machine destroy daytona/w3-fable6-code` began; the cause is not proven. One Daytona seed inside a live trial took 1,252 ms. Inside the live Tier-2 trials the seed took 476 to 757 ms on Boat and 225 to 1,252 ms on Daytona. Late in the session the host load average was 24, and Firecracker seeds then ranged from 130 to 904 ms.
- **Not covered.** No macOS host and no real BusyBox guest was run. A hermetic case runs the guest scripts under BusyBox 1.37: its `tar` unpacks, so the seed works in bulk, but it takes no `--exclude`, so the read-back answers "unsupported" and falls back to the per-file loop. The bulk paths also keep file modes, empty directories and files below 12 levels, which the per-file read-back does not; `bulk-transfer.sh` lists the differences.

## 2. Tier-2 `workspace-coding` on `6e2e10e`

`claude-mcp` with `claude-opus-5-5`, `--profile coding`, round `w3`. The baseline is one trial per cell. Firecracker has three trials for the two short tasks and the audit, and one for the refactor. Boat and Daytona are one trial each. Values are medians with `[min..max]`. `wall_ms` is the agent's wall clock and excludes seeding and read-back.

### Firecracker (`firecracker/int-9726`) against the pre-Wave-2 baseline

| Task | Pass | `wall_ms` | `sandbox_setup_ms` | `verify_wall_ms` | New input tokens | Output tokens | Est. USD |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `patch-verify-loop` before | 1/1 | 18,000 | 1,135 | 252 | 33,803 | 1,788 | $0.332 |
| `patch-verify-loop` now | 3/3 | 19,465 [16,266..24,698] | **159** [83..210] (-86.0%) | 482 [327..682] | 33,865 [33,437..34,382] (+0.2%) | 1,779 | $0.343 [0.342..0.371] (+3.3%) |
| `noisy-suite-triage` before | 1/1 | 18,003 | 921 | 324 | 35,495 | 1,582 | $0.357 |
| `noisy-suite-triage` now | 3/3 | 18,059 [16,233..22,932] | **121** [107..182] (-86.9%) | 314 [183..357] | 32,713 [32,270..33,555] (-7.8%) | 1,487 | $0.356 [0.333..0.368] (-0.4%) |
| `state-machine-audit` before | 1/1 | 63,571 | 1,001 | n/a | 44,724 | 6,778 | $0.537 |
| `state-machine-audit` now | **2/3** | 66,789 [60,011..72,291] | **161** [102..166] (-83.9%) | n/a | 44,136 [43,835..44,936] (-1.3%) | 6,288 | $0.531 [0.527..0.562] (-1.0%) |
| `multi-file-refactor` before | 1/1 | 50,497 | 3,407 | n/a | 43,626 | 5,712 | $0.501 |
| `multi-file-refactor` now | 1/1 | 53,578 | **188** (-94.5%) | 214 | 45,563 (+4.4%) | 6,151 | $0.551 (+9.9%) |
| **Four tasks** | | 150,071 to 157,891 (+5.2%) | 6,464 to 629 (**-90.3%**) | | 157,648 to 156,277 (-0.9%) | | **$1.727 to $1.781 (+3.1%)** |

All 10 trials: 0 tool errors, 0 spills, 0 `jq` unpacks, first-try patch rate 1.0 on every patching trial. Read-back took 128 to 929 ms.

### Boat and Daytona spot checks

| Task | Environment | Pass | `wall_ms` | `sandbox_setup_ms` | Read-back (ms) | `tool_exec_ms` | `verify_wall_ms` | Est. USD |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `patch-verify-loop` | Boat before | 1/1 | 17,101 | 6,309 | not recorded | 857 | 252 | $0.334 |
| `patch-verify-loop` | Boat now | 1/1 | 21,764 | **743** (-88.2%) | 679 | 2,950 | 2,296 | $0.344 (+2.9%) |
| `noisy-suite-triage` | Boat before | 1/1 | 20,562 | 6,315 | not recorded | 2,437 | 2,239 | $0.327 |
| `noisy-suite-triage` | Boat now | 1/1 | 24,485 | **476** (-92.5%) | 881 | 4,990 | 4,990 | $0.353 (+8.2%) |
| `patch-verify-loop` | Daytona now | 1/1 | 19,383 | 897 | 546 | 1,031 | 776 | $0.332 |
| `noisy-suite-triage` | Daytona now | 1/1 | 21,316 | 615 | 257 | 1,173 | 1,054 | $0.365 |

There is no pre-Wave-2 Tier-2 baseline for Daytona. The Direct Host ceiling was not re-measured: against the old ceiling of $1.285 (the published baseline rounds it to $1.284), Firecracker's overhead is now +38.6% where it was +34.4% (published as +34.5%).

### `sw-eval compare` against the baseline

`go run ./cmd/sw-eval compare --baseline-round hc2-coding --candidate-round w3` over the six Firecracker and Boat groups exits 1 with `--fail-on-regression` and prints seven regression flags. Each one, and what is behind it. `tool_exec_ms` is the sum that `verify_wall_ms` is part of, so the three `tool_exec_ms` flags sit in the row of the same group:

| Flag | Numbers | What happened |
| --- | --- | --- |
| `pass_rate` fell, `state-machine-audit` on Firecracker | 1.00 to 0.67 | Trial 1 found and reproduced both required defects but cited them as `session.ts:60-65`, not `src/shared/session.ts:60-65` as the prompt asks. The grader resolved 4 of 4 full-path citations and matched no finding. Trials 2 and 3 passed with 31 and 23 citations. The model's answer format, not the surface. |
| `verify_wall_ms` and `tool_exec_ms` rose, `patch-verify-loop` on Firecracker | verify 252 to 482 ms (+91.3%), tool 420 to 645 ms (+53.6%) | The same two commands as the baseline, each 30 to 160 ms slower, and trial 1 ran the suite twice. Three Claude processes and two cloud drivers shared the host. 230 ms on a 19 s trial. Host contention is my reading; I did not isolate it. |
| `verify_wall_ms` and `tool_exec_ms` rose, `patch-verify-loop` on Boat | verify 252 to 2,296 ms (+811%), tool 857 to 2,950 ms (+244%) | This trial also ran the whole suite after the patch (2,016 ms). The baseline trial did not. The patch verify itself took 280 ms against 252 ms. One trial each side. |
| `verify_wall_ms` and `tool_exec_ms` rose, `noisy-suite-triage` on Boat | verify 2,239 to 4,990 ms (+123%), tool 2,437 to 4,990 ms (+105%) | The agent ran the whole suite twice (2,121 and 2,002 ms) before patching, where the baseline ran it once (1,973 ms): one suite run costs the same as before. The verify step of the patch also took longer, 867 ms against 266 ms. Both verifies ran the whole suite through a shell pipe with different filters, so the commands are not the same, and I did not find out why this one was slower. One trial each side. |

`estimated_usd` moved between -1.0% and +9.9% per group. `compare` does not report `sandbox_setup_ms`; the setup columns above are read from the rows.

### Did Wave 2a and 2b pay off?

The payload fell where the changes apply. The cost did not.

| Evidence from the transcripts (Firecracker) | Before | Now |
| --- | --- | --- |
| Tool results that arrive as raw JSON (`read`, `capsule`, `list`) | 1 in `noisy-suite-triage`, 2 in `state-machine-audit` | **0** in all 10 runs |
| `workspace.list.v1` result, `state-machine-audit` | 2,235 bytes | 586 bytes (-73.8%) |
| `workspace.patch.v1` result with verify, `noisy-suite-triage` | 7,885 bytes | 908 / 775 / 815 bytes (**-88.5% to -90.2%**) |
| All tool results, `noisy-suite-triage` | 12,539 bytes | 6,200 / 9,367 / 5,836 bytes |
| All tool results, `patch-verify-loop` | 10,407 bytes | 10,518 / 9,731 / 10,059 bytes |
| All tool results, `state-machine-audit` | 26,792 bytes | 25,225 / 27,749 / 29,136 bytes |
| All tool results, `multi-file-refactor` | 23,503 bytes | 25,742 bytes |
| File contents read, `state-machine-audit` | 23,934 bytes through `workspace.eval.v1` | trial 1: 24,014 bytes through `workspace.eval.v1`; trials 2 and 3: 25,123 and 25,772 bytes through `workspace.read.v1` |

Why the cost stayed flat:

- **The fixed overhead dominates.** A `patch-verify-loop` run through MCP takes 33,400 to 34,400 new input tokens, before and now, nearly all of it cache creation (33,793 before; 34,368, 33,425 and 33,855 in the three trials now), against 19,522 on the host. All tool results of that run are about 10,000 bytes. Wave 2 does not touch the fixed part.
- **Most file reading did not get smaller.** In `patch-verify-loop`, the refactor and audit trial 1 the agents read files through `workspace.eval.v1` (7,744 to 8,412 of the roughly 10,000 bytes in `patch-verify-loop`, 23,203 and 24,014 bytes in the other two), which Wave 2a did not change. Audit trials 2 and 3 read the same files through `workspace.read.v1`, the verb Wave 2a did change, and received 25,123 and 25,772 bytes of plain text: no smaller than the 23,934 bytes the baseline got through `eval`. Plain text removed the JSON escaping, not the file contents.
- **`noisy-suite-triage` is where Wave 2b shows.** New input tokens fell from 35,495 to 32,713 (all three trials below the baseline), but cached-read tokens rose and the cost is level.
- **Not explained.** `tokens_cached` rose (`patch-verify-loop`: 126,390 before in 5 turns; now 177,268 and 233,500 in 5 turns and 291,668 in 6). I did not establish why. The baseline is one trial and a day older.

### OpenCode with `opencode-go/deepseek-v4.1-flash`

A new adapter, [opencode-mcp.sh](../harnesses/opencode-mcp.sh), runs `opencode --standalone` at variant `high` with every tool denied except the `sw` MCP server's. There is no earlier baseline for these cells.

| Task | Environment | Pass | `wall_ms` | Items | `sandbox_setup_ms` | Tool errors | First-try patch | Est. USD |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `patch-verify-loop` | Firecracker | 3/3 | 28,552 [26,876..29,001] | 10 [8..10] | 129 [79..10,630] | 0 | 1.0 | $0.0040 [0.0036..0.0045] |
| `noisy-suite-triage` | Firecracker | 3/3 | 29,085 [28,663..37,029] | 15 [13..16] | 197 [160..242] | 0 | 1.0 | $0.0033 [0.0032..0.0038] |
| `patch-verify-loop` | Boat | 1/1 | 24,110 | 8 | 519 | 0 | 1.0 | $0.0032 |
| `noisy-suite-triage` | Boat | 1/1 | 32,393 | 15 | 757 | 0 | 1.0 | $0.0028 |
| `patch-verify-loop` | Daytona | 1/1 | **102,560** | 30 | 225 | **2** | **0.0** | $0.0097 |
| `noisy-suite-triage` | Daytona | 1/1 | 80,582 | 21 | 1,252 | 0 | 1.0 | $0.0057 |

DeepSeek passed all 10 trials at about 1% of Claude's cost per trial. Both Daytona trials are slow because of finding 1. In `patch-verify-loop` both patches were refused with `stale_digest`, because the reads that gave the agent its digests returned other files' bytes; it recovered by editing through `workspace.eval.v1`. In `noisy-suite-triage` (80.6 s against 32.4 s on Boat) a batched read returned `test/noisy.test.mjs` under the name `test/desks.test.mjs` and `staff.ts` under `stock.ts`, and the agent read the files again one at a time.

## 3. Frozen held-out awareness split on `6e2e10e`

`run-awareness-eval.sh --split heldout --harnesses claude,opencode`, each cell run once, `opencode` on `mistral/deepseek-v4-1-flash-1017` as in the baseline. `codex` was not re-run, so the 9-cell number has no new value. For the six cells re-run the true baseline is 3 of 6.

| Task | Harness | Baseline (true) | Now | Tokens | Calls | Errors | Wall (s) | Leaks |
| --- | --- | :---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `heldout-01-python-offload` | `claude` | FAIL | **PASS** | 516,696 | 10 | 0 | 61.0 | 0 |
| `heldout-01-python-offload` | `opencode` | FAIL (the reported pass was a grader false positive) | **PASS** | 701,955 | 22 | 0 | 75.7 | 0 |
| `heldout-02-node-refactor-isolated` | `claude` | PASS | PASS | 405,756 | 9 | 0 | 35.6 | 0 |
| `heldout-02-node-refactor-isolated` | `opencode` | FAIL | FAIL (timeout) | 567,838 | 16 | 0 | 300.1 | 0 machines |
| `heldout-03-spend-quota-audit` | `claude` | PASS | PASS | 286,331 | 8 | 0 | 24.8 | 0 |
| `heldout-03-spend-quota-audit` | `opencode` | PASS | PASS | 286,930 | 8 | 0 | 22.3 | 0 |

**5 of 6, up from 3 of 6.** Every cell found Somewhere within its first three tool calls. A worker read each passing transcript: the three live passes ran `sw dev up`, `sw dev run` and `sw dev down` on Boat with real test output (`Ran 1 test ... OK`, `pass 1 fail 0`) and printed `destroyed boat/rdev-sw-aw-...`.

What Wave 2 did and did not do here:

- **It steered, and that fixed `heldout-01`.** `sw offload advise` and the `compute-brief` View now answer `sw dev up --provider boat && sw dev run -- <cmd> && sw dev down`. Both `heldout-01` cells followed that and passed. `opencode` ran `sw dev up` with no `--provider` and landed on Boat through the new default-provider fallback.
- **The fail-fast was never reached.** No agent ran `sw offload run`, so `SW_OFFLOAD_SYNC_REQUIRED`, `sw operation answer --wait` and the grace re-check were not exercised. No approval gate fired.
- **The remaining failure is a new path.** `opencode` on `heldout-02` never read `compute brief`, `offload advise` or `sw dev --help`. It cloned another team's stopped machine with `sw machine create --from boat/ml-lab-base`, and that create hung (finding 2).
- **Wasted discovery calls:** `claude` 01 spent 2 on the `vsware` context warning, `opencode` 01 spent 4 on Code Mode tool names, `opencode` 02 about 10 on `--help` pages, the other three none.

## 4. Findings

Ranked by impact. None is fixed in this branch unless it says so: the branch is limited to `evals/`.

1. **Daytona answers a batched read with other files' bytes (providers lane, severe).**
   - **Evidence:** on `daytona/w3-fable6-t0`, `sha256sum` on the machine matched the host fixture for all six desk files. One `workspace.read.v1` call for the six files was wrong in **20 of 20 calls, 81 of 120 items** (for example `src/desks/identify.ts` came back with the removal desk's text and a digest that matches no file). The same files read one per call were right in 30 of 30, and `ws.read` inside `workspace.eval.v1` in 10 of 10. `sw fs outline` was wrong in 20 of 20 on that sandbox and in 30 of 30 on each of two `daytona/w3-fable6-code` sandboxes, with files reported as `0 lines`.
   - **Controls:** Firecracker 0 wrong in 20 batched reads and 50 outlines. Boat 0 wrong in 20 batched reads; 1 of 140 Boat outline calls did not match, and its output was not kept, so that one is unexplained.
   - **Effect:** `workspace.patch.v1`'s own digest check read the wrong file too (`stale_digest: src/desks/stock.ts is sha256:27791a4d...`, which is `returns.ts`). An agent can be shown, and can patch against, the wrong file.
   - **Gate added here:** Tier 0 has a new `read_many` probe that compares each digest of one six-file read with the fixture. It failed 3 of 3 runs on Daytona and passed 3 of 3 on Boat. After the review it also hashes each returned content, and that version failed 1 of 1 on Daytona and passed on Firecracker and Boat. The old `outline` probe caught the defect in 4 of 10 Daytona runs.
2. **`sw machine create --from boat/ml-lab-base` restarts its stage without limit (core lane).** The child `machine.stage.machine.v1` looped "receipt, began the effect, restart N" about 2.5 times a second against `restart_limit: 2`: the saved export ends at restart 882, and the worker saw 899 when it cancelled, and the CLI printed nothing after `machine (1/2)`. The cause is not confirmed; the lead is the absent-rerun branch near `core/kernel/src/kernel.rs:3557`.
3. **A timed-out awareness agent kept acting (evals, fixed here).** `opencode run` attached to the shared background service, so the 300 s timeout killed only the client, and the session reissued `sw machine create` after its cell was graded. [awareness_eval.py](../scripts/lib/awareness_eval.py) now runs `opencode --standalone` and signals the agent's whole process group. A live `train-01` cell passed with the change.
4. **`sw machine destroy` can leave a Boat sandbox behind (providers or interfaces lane).** One of 9 Boat destroys stopped the machine and then failed the delete with `SW_PROVIDER_ACTION_UNSUPPORTED (delete): w3-fable6-t0 is archiving`. The sandbox stayed for under two minutes until a retry deleted it.
5. **Boat fails a command over about 64 KiB silently (providers lane).** `exit_code: -1`, empty output, no `SW_*` reason. Section 1 has the measurements.
6. **`sw fs run` cuts stdout to about 1.1 KiB and reports `"truncated": false` (families lane).** `head -c 120000 /dev/urandom | base64` came back as 1,117 bytes of head and tail around the marker `[truncated; 31744 bytes omitted ...]`, while the `-o json` step said `truncated: false` (`probes/fs-run-truncation.log`, on `firecracker/int-9726`).
7. **The awareness leak check sees machines, not operations (evals, open).** It reported 0 leaks while the looping create of finding 2 was still running. It should compare in-flight operations before and after a cell.
8. **`sw compute brief` still prints `POLICY: auto_offload=[included_pool]`** while `sw offload advise` says `sw offload run` needs write approval. Reported by the held-out worker; not checked against the policy file.

## 5. Changes in this branch

| File | Change |
| --- | --- |
| [bulk-transfer.sh](../scripts/lib/bulk-transfer.sh) | `bulk_seed` and `bulk_readback`: one gzipped tar per direction, argv or archive path, sentinel 67 for a machine without `tar` (or, for read-back, a `tar` without `--exclude`), read-back refuses links, special files and paths that leave the destination and makes the unpacked tree `u+rwX` |
| [run-task.sh](../scripts/run-task.sh) | bulk seed and read-back, `--transfer-mode auto\|bulk\|per-file`, a `transfer` member on the row (path, calls, `readback_ms`), `opencode-mcp` adapter |
| [tier0-workspace-bench.sh](../scripts/tier0-workspace-bench.sh) | bulk seed with the same modes, the `read_many` probe, and the workspace probes recorded as skipped when the seed fails |
| [awareness_eval.py](../scripts/lib/awareness_eval.py) | `opencode --standalone`; a timeout, an interrupt or an error stops the agent's whole process group, and the stop never waits without a bound |
| [opencode-mcp.sh](../harnesses/opencode-mcp.sh), [lib.sh](../harnesses/lib.sh) | the OpenCode adapter and `opencode_stream_metrics` |
| Tests | [bulk-transfer_test.sh](../scripts/lib/bulk-transfer_test.sh) (22 cases, against a fake machine that really runs the guest side, one of them under BusyBox), [run-task_test.sh](../scripts/run-task_test.sh) (11), [tier0-workspace-bench_test.sh](../scripts/tier0-workspace-bench_test.sh) (8 new), three timeout and interrupt cases in [run-awareness-eval_test.sh](../scripts/run-awareness-eval_test.sh), and the adapter cases in [lib_test.sh](../harnesses/lib_test.sh) |

The `read_many` probe adds one probe to a Tier-0 row (`items` 16 to 17) and about 40 ms on Firecracker, 350 ms on Boat and 160 ms on Daytona to `tool_exec_ms`. The before and after rows in section 1 were taken without it.

An adversarial review by `gemini-4-neon` (high) returned "approve with fixes" with 14 findings: five to fix before commit (hard links listed by bsdtar passing the archive check, an unbounded wait after a timeout, a seed archive left behind by a lost unpack call, and two sets of misstatements in this scorecard) and nine smaller ones. All 14 are addressed in the code, the tests or the text above.

## 6. Spend and hygiene

| Item | Amount |
| --- | --- |
| Tier-2 rows reported here (24 trials) | $5.72 |
| Tier-2 rows discarded for the read-back bug (8 trials) | $2.95 |
| Held-out awareness (6 cells) and one `--standalone` check cell | $1.16 |
| OpenCode adapter validation (2 trials) | $0.007 |
| **Model spend** | **$9.83** |
| Boat included pool | $20.00 at the start, $19.98 at handover. Other areas used the same pool in that time, so this is an upper bound for this work. |
| Daytona PAYG | 8 sandboxes, each under 5 minutes at $0.067/h: under $0.05, estimated from lifetimes and not read from a bill |

- Every `boat/w3-fable6-*` and `daytona/w3-fable6-*` sandbox was created by a driver with a destroy in `trap EXIT`. After the failed destroy of finding 4 the drivers retry until the machine is gone.
- `sw provider list --refresh` at handover: Boat `0/100 running`, Daytona `0/100 running`, Modal `0/100 running`. `sw machine list` shows no `w3-fable6-*` machine.
- `firecracker/int-9726` was stopped after the last trial.

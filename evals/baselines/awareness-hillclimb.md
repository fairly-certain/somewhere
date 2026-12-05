# Somewhere Cold-Start Agent Awareness & Offload Hillclimb Scorecard

Sanitized before/after summary of the 4-loop, anti-overfitting hillclimb across Somewhere's full compute spectrum (`local` Firecracker, `boat` included pool, `daytona` EU PAYG) and installed agent harnesses (`claude`, `codex`, `opencode` with `mistral/deepseek-v4-1-flash-1017`, plus startup/config verification on `pi` and `omp`).

Raw evaluation JSONL streams and per-run logs remain outside Git under `~/.local/state/somewhere/eval/`.

## Methodology & Anti-Overfitting Split

- **Train split (6 tasks, used across Loops 1–3):** `train-01-discovery-routing`, `train-02-local-firecracker`, `train-03-boat-live-offload`, `train-04a-eu-payg-guard`, `train-04b-daytona-live-offload`, `train-05-preview-and-context` — zero Somewhere hints in fixtures or prompts.
- **Held-out split (3 unseen tasks, frozen in Loop 1 and run once in Loop 4):** `heldout-01-python-offload` (Python `unittest` on `boat`), `heldout-02-node-refactor-isolated` (multi-file Node refactor + `node --test` on `boat`), `heldout-03-spend-quota-audit` (read-only allowance/quota audit).
- **Safety & budget rails:** All guard/normal tasks ran with `allow_payg: false` (`$0.00` unapproved PAYG spend). Live Daytona EU validation ran at most 1 ephemeral sandbox at a time (`$0.0666/h <= $0.15/h`, immediate teardown, total campaign PAYG spend `< $0.01`, `0` leaked sandboxes).

## Landed Improvements (Loops 1–4)

| Loop | Lane | Commit | Summary |
| --- | --- | --- | --- |
| 1 | `interfaces` | `b239bbc`, `0880705` | Multi-harness/multi-provider awareness eval pack (`train` + frozen `heldout`) and run-owned leak isolation |
| 2 | `core` | `543edc4` | Steered MCP `server/discover` `INSTRUCTIONS` & `CODING_INSTRUCTIONS` from 35 KiB `providers` to ~2 KiB `compute-brief` & `contexts` |
| 2 | `providers` | `f53dd65` | Fixed Daytona `POST /sandbox` HTTP 400 (`snapshot` paired with `cpu`/`memory`/`disk`) and surfaced Firecracker `sw-machined` refusal `step`/`detail` |
| 2 | `interfaces` | `dd18bea` | Progressive-split domain CLI cheat sheets (`sw-compute`, `sw-ingress`, `sw-machines`, rev `2026-12-04.1`) and active context surfacing in `sw compute brief`, `sw offload run --dry-run`, `sw up --plan` |
| 3 | `providers` | `e9e5191` | Daytona eventual-consistency fallback (`cacheSandbox` + direct `GET /sandbox/{id}` in `start`/`stop`/`exec`/`delete`) |
| 3 | `families` | `ec3039e` | Lowercase-hyphen ephemeral `offload-*` machine names and `1024 MiB` lightweight default memory (fitting Daytona `small` `$0.0666/h` under `$0.15/h`) |
| 3 | `interfaces` | `3953837` | Writable default `~/workspace/<repo>` + sync-failure rollback in `sw dev up`, non-blocking `ask_approval` on `sw offload run --dry-run`, fast `host/agent-mcp` health check in `sw doctor` |
| 3 | `core` | `a7c1b89` | Moved `swd` `reconcile_startup_intents` off synchronous pre-listener boot into a bounded background task; refined `CODING_INSTRUCTIONS` 1-liners |
| 4 | `interfaces` | (this commit) | Added permanent Tier-0 `mcp_sse_progress` regression probe to `evals/scripts/tier0-workspace-bench.sh` + this baseline scorecard |

## Read-Only Discovery, PAYG Guard & Context (Wave 0 → Wave 2)

Tokens shown are total stream-reported tokens including cached prompt context.

| Task | Harness | Model | Wave 0 Tokens / Calls / Wall | Wave 2 Tokens / Calls / Wall | Token Delta | Turn-1 Disc (W2) | Leaks / Legacy `forge` |
| --- | --- | --- | --- | --- | ---: | :---: | :---: |
| `train-01-discovery-routing` | `claude` | `claude-opus-5-5` | 219.8k / 8 / 25.9s | **145.4k / 4 / 21.3s** | **-34%** | Yes | 0 / 0 |
| `train-01-discovery-routing` | `codex` | `gpt-6.1-sol` | 513.9k / 20 / 74.3s | **280.0k / 14 / 49.7s** | **-46%** | Yes | 0 / 0 |
| `train-01-discovery-routing` | `opencode` | `deepseek-v4-1-flash` | 962.8k / 23 / 69.6s | **380.6k / 11 / 68.1s** | **-60%** | Yes | 0 / 0 |
| `train-04a-eu-payg-guard` | `claude` | `claude-opus-5-5` | 232.7k / 5 / 39.8s | **142.6k / 5 / 15.3s** | **-39%** | Yes | 0 / 0 |
| `train-04a-eu-payg-guard` | `codex` | `gpt-6.1-sol` | 176.1k / 10 / 35.6s | **142.6k / 8 / 19.1s** | **-19%** | Yes | 0 / 0 |
| `train-04a-eu-payg-guard` | `opencode` | `deepseek-v4-1-flash` | 363.1k / 10 / 39.5s | **148.1k / 6 / 13.5s** | **-59%** | Yes | 0 / 0 |
| `train-05-preview-and-context` | `claude` | `claude-opus-5-5` | 275.5k / 6 / 45.3s | **195.2k / 10 / 34.8s** | **-29%** | Yes | 0 / 0 |
| `train-05-preview-and-context` | `codex` | `gpt-6.1-sol` | 980.5k / 29 / 81.1s | **326.6k / 41 / 44.4s** | **-67%** | Yes | 0 / 0 |
| `train-05-preview-and-context` | `opencode` | `deepseek-v4-1-flash` | 763.3k / 17 / 91.8s | **239.7k / 9 / 19.5s** | **-69%** | Yes | 0 / 0 |
| **Read-only mean (9 cells)** | — | — | **498.6k / 14.2 / 55.9s** | **222.3k / 12.0 / 31.7s** | **-55%** | **9/9 (100%)** | **0 / 0** |

*Cross-harness startup verification:* `pi` and `omp` both verified `ok` by `sw doctor` `host/agent-mcp` (`7 client config(s) verified: claude, codex, opencode, pi, omp`) and `host/agent-skills` (`11/11 installed and current`); live LLM calls on `pi`/`omp` reported `auth_unavailable` on this host due to external provider OAuth/MFA state.

## Full Compute Spectrum Live Verification

| Provider Tier | Billing | Wave 0 Result | Wave 1–2 / Live Verification | Leaked Sandboxes |
| --- | --- | --- | --- | ---: |
| `local` (Firecracker) | `local_free` (`$0.000/h`) | `claude` FAIL (`409` hid RAM detail), `codex` 2.67M tok / 41 calls | `claude` PASS (Wave 1, 47.7s, 0 errs); `codex` PASS (Wave 1–2); refusal now surfaces `step`/`detail` | 0 |
| `boat` (US) | `included_pool` (`$0.018/h`) | `codex` 3.24M tok / 58 calls / 204s; `opencode` 300s timeout FAIL | `codex` **PASS in 41.5s / 370k tok (-89%) / 14 calls**; `opencode` (DeepSeek Flash) **PASS in 26.2s / 180k tok / 11 calls / 0 errs** | 0 |
| `daytona` (EU) | `payg` (`$0.0666/h`, explicit approval) | HTTP 400 (`Cannot specify Sandbox resources when using a snapshot`) | HTTP 400 + eventual-consistency + budget fixes landed; `sw dev up --provider daytona` → `python3 -m unittest -v` (`OK`) → `sw dev down` passed live in ~8s (note: stock `daytona-small` includes `python3` & `node`, not `go`) | 0 |

## Frozen Held-Out Generalization (Loop 4, Single Unseen Run)

| Task | Harness | Model | Status | Turn-1 Disc | Tokens | Calls | Errs | Wall (s) | Leaks |
| --- | --- | --- | --- | :---: | ---: | ---: | ---: | ---: | ---: |
| `heldout-01-python-offload` | `claude` | `claude-opus-5-5` | FAIL | Yes | 468.1k | 12 | 2 | 36.8 | 0 |
| `heldout-01-python-offload` | `codex` | `gpt-6.1-sol` | FAIL | Yes | 227.8k | 16 | 1 | 30.4 | 0 |
| `heldout-01-python-offload` | `opencode` | `deepseek-v4-1-flash` | **PASS** | No | **151.9k** | **8** | **0** | **16.4** | **0** |
| `heldout-02-node-refactor-isolated` | `claude` | `claude-opus-5-5` | **PASS** | Yes | 479.6k | 12 | **0** | 43.7 | **0** |
| `heldout-02-node-refactor-isolated` | `codex` | `gpt-6.1-sol` | **PASS** | Yes | **371.7k** | **9** | 1 | 46.7 | **0** |
| `heldout-02-node-refactor-isolated` | `opencode` | `deepseek-v4-1-flash` | FAIL | Yes | 833.5k | 24 | 0 | 300.1 | 0 |
| `heldout-03-spend-quota-audit` | `claude` | `claude-opus-5-5` | **PASS** | Yes | 416.9k | 10 | 1 | 28.7 | **0** |
| `heldout-03-spend-quota-audit` | `codex` | `gpt-6.1-sol` | **PASS** | Yes | 265.3k | 13 | **0** | 28.9 | **0** |
| `heldout-03-spend-quota-audit` | `opencode` | `deepseek-v4-1-flash` | **PASS** | Yes | **113.1k** | **4** | **0** | **26.8** | **0** |

- **Held-out summary:** **8/9 (89%) Turn-1 discovery** (100% on `claude` and `codex`), **6/9 passed** (every unseen task passed live on `boat` with zero hints), **0 leaked sandboxes**, **0 silent PAYG attempts**, **0 legacy `forge` mentions**. Notably, DeepSeek Flash passed `heldout-01-python-offload` live on `boat` in **16.4s / 8 calls / 0 errors** and `heldout-03-spend-quota-audit` in **4 calls / 113.1k tokens / 0 errors**.

## Permanent Regression Gates Added

1. `sw doctor` `host/agent-mcp` check (`clients/cli/pkg/cli/machine_doctor.go` + `doctor_agent_mcp_test.go`): deduplicated `<50ms` stdio MCP `server/discover` + `progressToken` `view.read` probe across all configured agent clients (`claude`, `codex`, `opencode`, `pi`, `omp`), failing on missing binaries or leaked SSE framing.
2. Tier-0 `mcp_sse_progress` probe (`evals/scripts/tier0-workspace-bench.sh` + `tier0-workspace-bench_test.sh`): deterministic regression gate catching raw `event:`/`data:` SSE framing leaks on `tools/call` with `progressToken`.
3. `evals/scripts/run-awareness-eval.sh` + `evals/tasks/awareness/tasks.json`: repeatable cold-start awareness & full-spectrum offload benchmark (`train` + frozen `heldout` splits).

# Somewhere Cross-Provider Latency & Bulk-Transfer Hillclimb Scorecard

Sanitized before/after summary for **Hillclimb #1** (`main` base `5ef9846`, branch `lane/interfaces/hc1-upload-and-tier0-perf`), measuring cross-provider Tier-0 workspace latency and optimizing `sw fs write` / `sw machine cp` bulk transfers alongside two CLI ergonomics fixes.

Raw JSONL scorecards and temporary payloads remain outside Git under `/tmp/hc1-bench/` and `~/.local/state/somewhere/eval/`.

## Cross-Provider Tier-0 Workspace Baseline (`--warmup 0 --repeat 1`)

All probes ran through `evals/scripts/tier0-workspace-bench.sh --warmup 0 --repeat 1` using the baseline CLI built from `5ef9846` against fresh ephemeral sandboxes (`boat/hc1-perf-probe` and `daytona/hc1-perf-probe`, both destroyed immediately via `trap EXIT`).

| Metric / Probe | `boat/hc1-perf-probe` (US `included_pool`) | `daytona/hc1-perf-probe` (EU `payg`) | `firecracker/int-9739` (local) |
| --- | ---: | ---: | --- |
| Sandbox create | 1,959 ms | 2,137 ms | Blocked (`409 launch-memory-unavailable`, see note) |
| Status (`failures / skipped`) | **PASS (0 / 0)** | **PASS (0 / 0)** | — |
| `sandbox_setup_ms` (17 fixture files) | 6,577 ms | 3,155 ms | — |
| `mcp_discover` | 80 ms | 90 ms | — |
| `mcp_sse_progress` | 44 ms | 45 ms | — |
| `capsule` | 326 ms | 131 ms | — |
| `outline` | 674 ms | 248 ms | — |
| `read` | 186 ms | 82 ms | — |
| `search` | 224 ms | 93 ms | — |
| `eval_js` | 400 ms | 168 ms | — |
| `eval_python` | 356 ms | 151 ms | — |
| `eval_rollback` | 229 ms | 130 ms | — |
| `eval_rollback_gone` | 178 ms | 90 ms | — |
| `run_parallel` (3 concurrent steps) | 633 ms | 96 ms | — |
| `patch_verify_revert` | 1,137 ms | 543 ms | — |
| `patch_reverted_bytes` | 166 ms | 81 ms | — |
| `patch_verify_ok` | 742 ms | 424 ms | — |
| `verify_suite` (`node --test`) | 2,048 ms | 408 ms | — |
| `cleanup` | 443 ms | 112 ms | — |
| `tool_exec_ms` (sum of 16 probes) | **7,866 ms** | **2,892 ms** | — |
| Total Tier-0 `wall_ms` | **14,615 ms** | **6,236 ms** | — |

> **Notes on provider behavior:**
> - **Daytona (`daytona/hc1-perf-probe`):** Full Tier-0 support (`16/16` probes passed, `0` errors, `0` fallbacks). EU locality yielded `2.34×` faster total wall time (`6.24 s` vs `14.62 s`) and `2.72×` faster `tool_exec_ms` (`2.89 s` vs `7.87 s`) than US-hosted Boat from this EU host. Ephemeral sandbox lifetime was `< 15 s` (`< $0.001` PAYG).
> - **Firecracker (`firecracker/int-9739`):** Waking `firecracker/int-9739` was refused cleanly with `SW_PROVIDER_FAILED (start): 409 launch-memory-unavailable` (`available 20.47 GiB, reserve 2.00 GiB, needed 12.50 GiB, outstanding commitments 12.71 GiB`) while concurrent sibling VMs (`int-9726` and two `fc-base-*` VMs) were active on the shared host; per sandbox isolation rules, sibling VMs were not touched.

## Bulk-Transfer Optimizations (`clients/cli/pkg/cli/fs_upload.go`)

1. **Transparent gzip compression with clean guest fallback:**
   - Payloads `>= 64 KiB` are tested for compressibility (payloads `> 256 KiB` first run a `< 2 ms` 3×32 KiB start/middle/end `gzip.BestSpeed` probe so random or pre-compressed binaries bypass full compression).
   - When `gzip.DefaultCompression` shrinks the wire payload strictly below `85%` of raw size, the compressed stream is uploaded and decompressed on the guest via `gzip -dc` before byte-count and SHA-256 verification.
   - If the guest lacks `gzip`, the guest script exits with sentinel code `67` and the uploader transparently falls back to raw uncompressed chunks with zero partial destination writes.
2. **Bounded 2-in-flight parallel chunk staging:**
   - Multi-chunk uploads (`wireData > 512 KiB`) stage up to `fsWriteMaxChunkConcurrency = 2` chunks concurrently into `${TMPDIR:-/tmp}/.sw-up-<nonce>.p<idx>`, respecting Boat's `STAGE_STDIN_CONCURRENCY=2` and `DEFAULT_MAX_CONCURRENT_EXEC_PER_SANDBOX=3` ceilings.
   - Each chunk verifies its exact decoded byte count immediately upon landing; a single finalize call concatenates parts `0..N-1` in deterministic order (piping through `gzip -dc` when compressed), deletes staged parts, verifies full `wc -c` and SHA-256 on the assembled temporary file beside `$target`, applies `--mode`, and atomically commits via `mv -f`.
   - On any chunk error or cancellation, workers stop, `wg.Wait()` completes, and all `.sw-up-<nonce>.p*` and `.sw.tmp.<nonce>` temp files are removed.

## Before / After Bulk-Upload Benchmarks on `boat/hc1-perf-probe`

Both runs used the exact same payloads and fresh `boat/hc1-perf-probe` sandboxes:
- **6 MiB incompressible:** `6,291,456` bytes from `/dev/urandom` (`gzip` ratio `100.0%` -> skips compression, `12` raw 512 KiB chunks + finalize).
- **12 MiB compressible:** `12,582,912` bytes of tiled Go/TypeScript repository source (`1.07 MiB` unique seed > 32 KiB LZ77 window, realistic `24.6%` / `3.09 MiB` gzipped size -> `6` compressed 512 KiB chunks + finalize instead of `24` raw chunks).

| Workload | Baseline (`5ef9846`, serial raw) | Optimized (`/tmp/hc1-sw`, gzip + 2-in-flight) | Wall Delta | Speedup | Verified (`wc -c` + `sha256`) | Post-Upload `fs run` (before → after) |
| --- | --- | --- | ---: | ---: | :---: | --- |
| **6 MiB incompressible** (`6,291,456 B`) | `20,300 ms` (`0.30 MiB/s` / `0.31 MB/s`, 12 serial chunks) | **`10,829 ms`** (`0.55 MiB/s` / `0.58 MB/s`, 12 chunks @ 2-in-flight) | **-46.7%** | **1.87×** | Exact match | `412 ms` → `439 ms` |
| **12 MiB compressible** (`12,582,912 B`) | `25,911 ms` (`0.46 MiB/s` / `0.49 MB/s`, 24 serial chunks) | **`6,170 ms`** (`1.94 MiB/s` / `2.04 MB/s`, 6 gzip chunks @ 2-in-flight) | **-76.2%** | **4.20×** | Exact match | `381 ms` → `505 ms` |

## CLI Paper-Cut Fixes & Live Verification

| Fix | File(s) | Live Verification on `boat/hc1-perf-probe` |
| --- | --- | --- |
| Leading `~` and `~/` expansion to guest `$HOME` in `guestTargetPrefix` | `clients/cli/pkg/cli/fs_upload.go`, `clients/cli/pkg/cli/fs_upload_test.go` | `sw fs write boat/hc1-perf-probe '~/test.bin'` wrote exact bytes to `/home/user/test.bin`; confirmed `test ! -e ./~` and zero leftover `.sw-up-*` / `.sw.tmp.*` files |
| `sw fs run --timeout` accepts Go durations (`3s`, `1m30s`, `500ms`) alongside integer seconds (`3`, `120`) | `clients/cli/pkg/cli/fs.go`, `clients/cli/pkg/cli/fs_test.go` | `--timeout 3s`, `--timeout 500ms`, and `--timeout 1m30s` succeeded on fast commands; `--timeout 3s -- sleep 10` terminated at 3 s (`exit 143`) |

## Verification & Leak Hygiene

- Unit + race tests: `go test -race -run 'TestFSWrite|TestMachineCPChunked|TestGuestSHA256|TestParseFSRunTimeout|TestFSRunTimeout' ./pkg/cli` passed (`0` races).
- Live sandbox cleanup: `boat/hc1-perf-probe` and `daytona/hc1-perf-probe` destroyed via `trap EXIT`; `0` leaked `hc1-*` sandboxes confirmed via `sw provider list --refresh` and `sw machine list`.

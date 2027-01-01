# Provider qualification suite

`sw-qualify` is a repeatable, real-world qualification harness for any configured Somewhere
compute provider instance (`boat`, `daytona`, `modal`, `docker`, `apple`, `firecracker`, and so
on). It runs real `sw` CLI workflows, records a JSON + Markdown scorecard, and cleans up every
machine it created.

The implementation lives in `../somewhere-providers/tools/qualify/` and builds to
`../somewhere-providers/bin/sw-qualify`. Use it before adopting a new provider or after changing a
provider bundle, guest image, transfer path, exec framing, forwarding, or `sw dev` sync behaviour.

## Build and install

From this repository:

```bash
make -C ../somewhere-providers build-qualify
```

That writes `../somewhere-providers/bin/sw-qualify`. `make provider-qualify` finds the binary in
this order:

1. `SW_QUALIFY_BIN=/path/to/sw-qualify` if set.
2. `sw-qualify` on `PATH`.
3. `../somewhere-providers/bin/sw-qualify` if present, or built automatically with
   `make -C ../somewhere-providers build-qualify` when that checkout exists.
4. Otherwise the make target exits with a clear build/install message.

To make it available directly:

```bash
make -C ../somewhere-providers build-qualify
export PATH="$PWD/../somewhere-providers/bin:$PATH"
```

## Run it

```bash
# Tier 1 only: lifecycle and CLI contract
make provider-qualify PROVIDER=boat TIER=smoke

# Tiers 1-3: lifecycle, transfers and spill framing
make provider-qualify PROVIDER=daytona TIER=standard OUT=qualify

# Full qualification, including servers, forwarding and real project dev workflows
make provider-qualify PROVIDER=boat TIER=full OUT=qualify

# Compare a run against a previous JSON scorecard
make provider-qualify PROVIDER=boat TIER=smoke BASELINE=qualify/boat-smoke.json OUT=qualify

# Plug in a real project directory for project.custom_dir
make provider-qualify PROVIDER=boat TIER=full PROJECT_DIR=../belmullet OUT=qualify

# Optional scripted evaluation check (full tier only); EVAL_CMD must accept `run --mode scripted ...`
make provider-qualify PROVIDER=boat TIER=full EVAL_CMD=/path/to/eval-wrapper.sh OUT=qualify
```

`make provider-qualify` forwards `TIER`, `OUT`, `BASELINE`, `PROJECT_DIR`, `EVAL_CMD`,
`CHECK_TIMEOUT`, `PREFIX` and `DRY_RUN=1`.

The binary can also be called directly:

```bash
sw-qualify --provider boat --tier standard --out qualify
sw-qualify --provider boat --tier full --dry-run
sw-qualify --list-checks
```

### Options

| Option | Meaning |
| --- | --- |
| `--provider <instance>` | Provider instance to qualify. Required for a run or `--dry-run`. |
| `--tier <smoke\|standard\|full>` | Check tier, default `standard`. |
| `--out <dir>` | Directory for `<prefix>.json` and `<prefix>.md` scorecards. Without `--out`, Markdown is printed on stdout. |
| `--baseline <prev.json>` | Diff this run against a previous JSON scorecard. |
| `--project-dir <path>` | Real local project directory copied for `project.custom_dir`. |
| `--prefix <name>` | Machine name prefix, default `q<provider>-<ms>`. |
| `--check-timeout <secs>` | Hard per-check wall-clock timeout, default `120`. |
| `--eval-cmd <path>` | Optional command invoked as `<path> run --mode scripted ...`; adds `eval.scripted` in the `full` tier. |
| `--sw-bin <path>` | `sw` binary to invoke, default `SW_BIN` or `sw`. |
| `--dry-run` | Print the selected checks without calling `sw`. |
| `--list-checks` | Print every check id, tier and description. |

## Tiers and all 30 checks

### `smoke` — lifecycle and CLI contract (9 checks)

- `lifecycle.create` creates a machine with `--no-credentials --no-agent-credentials`.
- `lifecycle.list_inspect` checks `sw machine list --output json` and `sw machine inspect`.
- `lifecycle.exec` runs `echo` and `uname -s` through machine exec and checks exact stdout.
- `lifecycle.parallel_exec` runs five concurrent execs with distinct tokens and checks there is no
  `SW_STORE_LOCKED`.
- `lifecycle.nonzero_exit_table` propagates exit status 7 with table output and preserves stdout
  and stderr.
- `lifecycle.nonzero_exit_json` propagates exit status 7 with `--output json` and valid JSON
  containing `exit_code: 7`.
- `lifecycle.bad_input` refuses invalid machine names, a nonexistent machine, and a duplicate
  create.
- `lifecycle.stop_start` stops, verifies inspect reports stopped and exec is refused, starts,
  verifies running, and execs again.
- `lifecycle.destroy` destroys the machine (or a disposable machine when a later tier still needs
  the primary machine) and verifies it is no longer inspectable.

### `standard` — transfers and spill framing (14 checks)

- `transfer.size_0b`, `transfer.size_100k`, `transfer.size_5m` and `transfer.size_20m` upload and
  download binary files with SHA-256 verification on both ends and report upload/download MB/s.
- `transfer.replace_file` overwrites an existing remote path with different content and verifies
  the new hash.
- `transfer.unicode_paths` round-trips paths containing Unicode, spaces and nested directories.
- `transfer.concurrent_uploads` runs three concurrent uploads and verifies each SHA-256.
- `spill.boundary_2047`, `spill.boundary_2048` and `spill.boundary_2049` verify exact stdout at
  the spill boundary.
- `spill.large_512k` and `spill.large_2_5m` verify large single-stream stdout.
- `spill.stream_separation` verifies stdout and stderr markers never cross streams.
- `spill.binary_non_utf8` verifies raw non-UTF-8 bytes survive exec framing.

### `full` — servers and real project workflows (7 checks)

- `server.http_forward` starts a guest Python HTTP server, forwards it with `sw machine forward`,
  runs ten concurrent curls, and verifies the local port is released after cancel.
- `server.preview_url` resolves `sw machine url` for the running guest server and curls it live.
- `server.vite_dev` runs a Vite dev server when `node`/`npm` or `bun` exists on the guest
  (SKIP otherwise).
- `project.rust_dev_sync` creates a fresh Rust crate in a temporary Git worktree, runs `cargo
  test`, edits the test to fail and deletes a file, runs `sw dev sync`, and asserts `cargo test`
  recompiles and catches the failure.
- `project.web_dev_sync` runs `sw dev up`, installs dependencies, builds, and serves a web project
  with HTTP 200 (SKIP if the guest has no `node`).
- `project.dev_reuse_lifecycle` runs `sw dev down` to release the sandbox, `sw dev up` to reuse
  the same target, verifies exec still works, then runs `sw dev down --destroy` and verifies the
  machine is gone.
- `project.custom_dir` copies `--project-dir` (excluding `.git`, `node_modules`, `target`, `dist`,
  `build`) into a temporary Git repo, runs `sw dev up`, and verifies a sync marker in the guest.
  SKIPs when `--project-dir` is not supplied.

With `--eval-cmd`, the `full` tier also adds `eval.scripted`. The command is invoked as
`<eval-cmd> run --mode scripted ...` and must exit 0. `sw-eval` takes a subcommand first (`run`,
`report`, `rescore`, `scorecard`, `compare`, `clean`); `sw-eval run` requires `--harness <path>`
(or `HARNESS_ENV`) and `--task <name>` or `--all`, and defaults to `--mode scripted`. Point
`--eval-cmd` at a wrapper around the `sw-eval` binary built from `tools/crates/eval/`
(`cargo build -p sw-eval --release`) that supplies those flags.

## Baseline regression diffing

`--baseline <prev.json>` reads the `checks` array from an earlier scorecard and compares each
check's status and transfer throughput:

- A `PASS` to `FAIL` change is marked `REGRESSION`.
- A transfer check whose upload or download throughput drops below 80% of the baseline is marked
  `THROUGHPUT DROP`.
- Checks missing from the baseline are marked `NEW`.

The diff is stored in the scorecard under `baseline_diff` (`regressions`, `throughput_drops`,
`deltas`) and rendered as a `## Baseline Delta` table in Markdown. Regressions are highlighted on
stdout after the scorecard. A baseline diff is informational: the exit code still follows the
current run's verdict.

## Cleanup guarantee

- A machine is registered for cleanup only after `machine create` succeeds, so a failed create
  never destroys a pre-existing machine. A failed `lifecycle.create` aborts remaining checks
  immediately.
- Every tracked machine is destroyed with `sw machine destroy --yes --force`, retried up to three
  times.
- If any destroy still fails, the suite adds a failing `cleanup.leaked` check, records
  `"cleanup_ok": false`, sets the verdict to `FAIL`, and exits non-zero.
- Check failures do not skip cleanup; the suite still writes a scorecard and destroys tracked
  machines.

## Scorecard

`--out <dir>` writes `<dir>/<prefix>.json` and `<dir>/<prefix>.md`. JSON shape:

```json
{
  "provider": "boat",
  "tier": "smoke",
  "prefix": "qboat-1234",
  "verdict": "PASS",
  "passed": 9,
  "failed": 0,
  "skipped": 0,
  "duration_ms": 42317,
  "cleanup_ok": true,
  "checks": [
    {
      "id": "lifecycle.create",
      "status": "PASS",
      "duration_ms": 18420,
      "detail": "created boat/qboat-1234",
      "upload_mb_s": 0.0,
      "download_mb_s": 0.0
    }
  ],
  "baseline_diff": null
}
```

Markdown output includes a summary table and a per-check table with status (`PASS`/`FAIL`/`SKIP`),
check id, duration, throughput and failure detail. Transfer checks populate `upload_mb_s` and
`download_mb_s`. When `--baseline` is used, `baseline_diff` contains the regression deltas.

## Repeatable workflow

1. Confirm the provider instance appears healthy in `sw provider list`.
2. Run `--dry-run --tier full` to review the planned checks and machine name.
3. Run `--tier smoke` first; fix lifecycle or CLI contract failures before spending on transfers.
4. Run `--tier standard`, then `--tier full` with `--project-dir` and optionally `--eval-cmd`.
5. Keep the JSON scorecard with the provider change or qualification record, and pass it as
   `--baseline` on later runs to catch regressions.
6. If a run fails, inspect `detail` and the JSON `checks` array; cleanup has already destroyed
   tracked machines or reported the leak as `cleanup.leaked`.

## Tests and verification

`tools/scripts/test-provider-qualify.sh` runs the real compiled `sw-qualify` binary against a fake
`sw` shim and covers `--list-checks`, `--dry-run`, the happy smoke path with zero leaks,
`--baseline` regression diffing, failed-create collision safety, and cleanup-failure reporting:

```bash
bash -n tools/scripts/test-provider-qualify.sh
shellcheck -x -e SC1091 tools/scripts/test-provider-qualify.sh
tools/scripts/test-provider-qualify.sh
make -C /Users/micheal/Development/fairly-certain/somewhere -n provider-qualify PROVIDER=boat TIER=smoke DRY_RUN=1
```

`tools/scripts/provider-roundtrip.sh` remains the smaller multi-instance routing and round-trip
gate; it uses `sw provider list --output json` for auto-discovery and retries cleanup destroys up
to three times.

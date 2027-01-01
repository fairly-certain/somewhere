# Provider qualification suite

`tools/scripts/provider-qualify.sh` is a repeatable, real-world qualification harness for any
configured Somewhere compute provider instance (`boat`, `daytona`, `modal`, `docker`, `apple`,
`firecracker`, and so on). It runs real `sw` CLI workflows, records a JSON + Markdown scorecard,
and always cleans up every machine it created.

Use it before adopting a new provider or after changing a provider bundle, guest image, transfer
path, exec framing, forwarding, or `sw dev` sync behaviour.

## Run it

```bash
# Tier 1 only: lifecycle and CLI contract
make provider-qualify PROVIDER=boat TIER=smoke

# Tiers 1-3: lifecycle, transfers/spill, servers/forwarding/previews
make provider-qualify PROVIDER=daytona TIER=standard OUT=qualify/daytona.json

# Full qualification, including real Rust and web project dev workflows
make provider-qualify PROVIDER=boat TIER=full OUT=qualify/boat.json

# Plug in a real web project for the full-tier web workflow
make provider-qualify PROVIDER=boat TIER=full PROJECT_DIR=../belmullet OUT=qualify/boat-belmullet.json
```

The script can also be called directly:

```bash
tools/scripts/provider-qualify.sh --provider boat --tier standard --out /tmp/boat-qualify.json
tools/scripts/provider-qualify.sh --provider boat --tier full --dry-run
tools/scripts/provider-qualify.sh --list-checks
```

### Options

| Option | Meaning |
| --- | --- |
| `--provider <instance>` | Provider instance to qualify. Required for a run or `--dry-run`. |
| `--tier <smoke\|standard\|full>` | Check tier, default `smoke`. |
| `--out <path>` | Write JSON and Markdown scorecards. A `.json` path writes a sibling `.md`, a `.md` path writes a sibling `.json`, and a bare path writes `<path>.json` and `<path>.md`. `--out -` prints JSON on stdout and Markdown on stderr. Without `--out`, Markdown is printed on stdout. |
| `--project-dir <path>` | Real web/Node project directory used by `dev.web_project_http`. |
| `--prefix <name>` | Machine name prefix, default `qual-<pid>`. |
| `--timeout <seconds>` | Per-exec timeout, default `300`. |
| `--dry-run` | Print the selected checks without calling `sw`. |
| `--list-checks` | Print every check id, tier and description. |

## Tiers and checks

### `smoke` — lifecycle and CLI contract

- `lifecycle.create` creates a machine with `--no-credentials --no-agent-credentials`.
- `lifecycle.list_inspect` checks `sw machine list --output json` and `sw machine inspect`.
- `lifecycle.exec` runs a command and checks exact stdout.
- `lifecycle.parallel_exec` runs five concurrent execs with distinct tokens.
- `lifecycle.nonzero_exit_table` and `lifecycle.nonzero_exit_json` check exit status 7 propagation
  with both table and `--output json` output.
- `lifecycle.bad_input` refuses exec on a missing machine and refuses a duplicate create.
- `lifecycle.stop_start` stops, verifies exec refusal, starts, and execs again.
- `lifecycle.destroy` destroys the machine (or a disposable machine when a later tier still needs
  the primary machine) and verifies it is gone.

### `standard` — transfers, spill and servers

- `transfer.size_0b`, `transfer.size_100k`, `transfer.size_5m` (and `transfer.size_20m` in `full`)
  upload and download binary files with SHA-256 verification and MB/s throughput metrics.
- `transfer.replace_file` verifies `ReplaceFile` overwrite at the same remote path.
- `transfer.unicode_paths` round-trips a path containing Unicode, spaces and nested directories.
- `transfer.concurrent_uploads` runs three concurrent uploads and verifies each SHA-256.
- `spill.boundary_2047`, `spill.boundary_2048`, `spill.boundary_2049`, `spill.large_512k` and
  `spill.large_2_5m` verify exact stdout and stderr byte counts and content.
- `spill.stream_separation` verifies stdout and stderr markers never cross streams.
- `spill.binary_non_utf8` verifies raw non-UTF-8 bytes survive exec framing.
- `server.http_forward` starts a Python HTTP server in the guest, forwards it with
  `sw machine forward`, runs ten concurrent curls, then verifies the local port is released after
  the forward is cancelled.
- `server.preview_url` resolves `sw machine url` for the running guest server and curls it live.
- `server.vite_dev` installs and starts Vite when `node`/`npm` or `bun` is available on the guest
  (SKIP otherwise).

### `full` — real project workflows

- `dev.rust_sync_mtime` creates a fresh Rust crate in a temporary Git worktree, runs `cargo test`,
  edits the test to fail and deletes a file, runs `sw dev sync`, then asserts `cargo test`
  recompiles and catches the failure. This guards against the mtime=0 sync regression where Cargo
  silently reuses stale build artifacts.
- `dev.web_project_http` runs `sw dev up`, installs dependencies, builds, and serves the built site
  with HTTP 200. Without `--project-dir` it uses a small built-in Node fixture; with
  `--project-dir` it copies a real repository checkout (excluding `.git`, `node_modules`, `target`,
  `dist`, `build`) into the temporary worktree. SKIPs if the guest has no `node`.
- `dev.down_up_destroy` runs `sw dev down` to release the sandbox, `sw dev up` to reuse the same
  target, verifies exec still works, then runs `sw dev down --destroy` and verifies the machine is
  gone.

## Cleanup guarantee

The script installs `trap finalize EXIT INT TERM` before creating any machine.

- A machine is added to the cleanup list only after `machine create` succeeds, so a failed create
  never destroys a pre-existing machine.
- Background `sw machine forward` processes are tracked and terminated on exit.
- Every tracked machine is destroyed with `sw machine destroy --yes --force`, retried up to three
  times with a short delay.
- If any cleanup fails, the run exits non-zero and the scorecard records `"cleanup": {"ok": false}`.
- Check failures do not skip cleanup; the suite still writes a scorecard and destroys machines.

## Scorecard

JSON output shape:

```json
{
  "provider": "boat",
  "tier": "smoke",
  "prefix": "qual-1234",
  "started_at": "2025-01-01T12:00:00Z",
  "elapsed_seconds": 42.317,
  "result": "PASS",
  "summary": {"pass": 9, "fail": 0, "skip": 0, "total": 9},
  "cleanup": {"ok": true},
  "checks": [
    {
      "id": "lifecycle.create",
      "tier": "smoke",
      "status": "PASS",
      "elapsed_ms": 18420,
      "metrics": {},
      "detail": "created boat/qual-1234"
    }
  ]
}
```

Markdown output is a table with status (`PASS`/`FAIL`/`SKIP`), check id, tier, elapsed time,
metrics and failure diagnostics. Transfer checks include `size_bytes`, `upload_mb_per_s` and
`download_mb_per_s`.

## Repeatable workflow

1. Confirm the provider instance appears healthy in `sw provider list`.
2. Run `--dry-run --tier full` to review the planned checks and machine names.
3. Run `--tier smoke` first; fix lifecycle or CLI contract failures before spending on transfers.
4. Run `--tier standard`, then `--tier full` with `--project-dir` for a real web project when
   relevant.
5. Keep the JSON scorecard with the provider change or qualification record.
6. If a run fails, inspect `detail` and the JSON `checks` array; the cleanup trap has already
   destroyed tracked machines, or reported cleanup failure explicitly.

## Unit tests and verification

The harness has a fake `sw` shim test covering `--list-checks`, `--dry-run`, the happy smoke path,
failure-trap cleanup and cleanup-failure reporting:

```bash
bash -n tools/scripts/provider-roundtrip.sh tools/scripts/test-provider-roundtrip.sh \
  tools/scripts/provider-qualify.sh tools/scripts/test-provider-qualify.sh
tools/scripts/test-provider-roundtrip.sh
tools/scripts/test-provider-qualify.sh
```

`tools/scripts/provider-roundtrip.sh` remains the smaller multi-instance routing and round-trip
gate; it uses `sw provider list --output json` for auto-discovery and retries cleanup destroys up
to three times.

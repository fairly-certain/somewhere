# Somewhere agent guidance

This repository develops **Somewhere (`sw`)**, an org-neutral platform for running and managing isolated work environments for people and agents. Its Rust core (`swd`) records durable operations and exposes typed capabilities; compute providers run local and remote machines, while domain families supply generic workflows. Organisation-specific setups, provisioning bundles, QA integrations, and custom packs live out-of-tree in external Bundle Protocol 2 packs.
Read the relevant task in the [documentation index](docs/README.md). Use the [development reference](docs/somewhere-development-reference.md) for current commands and the [kernel reference](docs/proposals/forge/core-platform/kernel.md) for core design.

## Working rules

Preserve unrelated working-tree changes, dirty repositories and local data.
Run application builds, tests, installs and broad searches inside the target VM. Run Somewhere repository checks on the host or offloaded to a remote Somewhere dev sandbox as directed below.
Use the current host's machine provider unless the user explicitly selects another host or remote dev offloading is configured.

### Coding in guest machines (workspace MCP & CLI defaults)

When reading, searching, editing, or testing code inside a running machine, use the typed `workspace.*` tools (or `sw fs ...` / `somewhere fs ...`) rather than `sw exec`:
- **Orient & navigate:** start with `workspace.capsule.v1` (reads ecosystems, scripts, recommended commands, and `.somewhere/agent-hints.*`), then map symbols with `workspace.outline.v1` (`exclude_tests: true`, explicit `paths` on large directories) and locate call sites with `workspace.search.v1`.
- **Batch exploration & mechanical edits:** use `workspace.eval.v1` (`ws.readMany(paths, { includeLineNumbers: true })`, `ws.run(argv, { grep, tailLines })`, and transactional `write: true` for repetitive multi-file edits) to compress multi-turn sweeps into one round-trip while keeping returned data under 24 KiB.
- **Surgical edits & parallel checks:** edit with `workspace.patch.v1` (`expected_sha256`, `verify`, `revert_on_verify_failure`, `best_effort`), and run independent checks concurrently via `workspace.run.v1` (`parallel: true`, `omit_stderr_on_success`, plus `grep` + `context_lines` to extract failure hunks from noisy suites).
- **Guest repo hints:** put non-obvious target-repo quirks (such as formatter column-width mismatches, preferred typecheck/test commands, or known baseline flakes) in `.somewhere/agent-hints.md` so `workspace.capsule.v1` surfaces them automatically.

### Verb, schema & live daemon discipline

- Changing any Rust verb's arguments, output, or `describe()` requires `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p <family>` and `make skills` (or `make names skills` for a new capability). Annotate every `Option<T>` on wire outputs with `#[serde(skip_serializing_if = "Option::is_none")]`, keep inline `workspace.*` outputs bounded (`<= 38 KiB`), use `SW_*` wire error reason codes, and preserve full 64-hex `sha256:` digests in plain-text MCP rendering (`daemon/transport/src/mcp/workspace_text.rs`).
- Never run `make dev-install` while delegated subagents or live evals are actively using `swd` (restarting `swd` drops in-flight MCP calls).
- Prefix `TMPDIR=/tmp` when running `smoke`, `eval-quick`, or `swd-harness` from shells with deeply nested temp directories (Unix sockets cap at 103 bytes).

### Local Rust builds (Ohm)

Use `RUSTUP_TOOLCHAIN=ohm make ...` (or `cargo +ohm`) for local host Rust iteration (`check`, `clippy`, `fmt`, `test`, `build`). `Makefile` (for dev goals in `OHM_DEV_GOALS`) and `tools/scripts/git-hooks/pre-commit.sh` automatically export `CARGO_BUILD_BUILD_DIR` (`~/.cache/ohm-build-dir`) and clear `RUSTFLAGS=""` on Linux `x86_64` so Ohm uses its bundled `wild` linker without touching `.cargo/config.toml`. Direct `cargo +ohm` calls still need `CARGO_BUILD_BUILD_DIR="$HOME/.cache/ohm-build-dir"` and `RUSTFLAGS=""` on Linux `x86_64`. Do not set `RUSTC_WRAPPER` (`kache` has been dropped globally). `dist`, release, and `make land` / landqueue targets always isolate stock Rust (`1.100.0`, plain `cargo`) by unsetting `RUSTUP_TOOLCHAIN`, `RUSTFLAGS`, and `CARGO_BUILD_BUILD_DIR`.

- **CI Go-cache privacy:** Never enable `actions/setup-go` caching on any job that downloads the private `somewhere-net` module (`somewhere` is public, so base-branch caches are readable by PRs).
- **Sensitive uploads to sandboxes:** Never write secrets into `/etc/profile.d/*` or inline `sw fs write` intents; always use `sw fs write --mode 0600 --stream` with guest `EXIT` trap and host `finally` cleanup, unsetting inherited env before sourcing.
- **Remote `mbx` cache policy:** Remote `mbx` caches default to `read-only` outside CI unless `MBX_REMOTE_TRUST_WRITES=true` is explicitly opted in (verify via `mbx doctor`), and `MBX_REMOTE_S3_REGION=auto` is reserved for Cloudflare R2 endpoints (`*.r2.cloudflarestorage.com`).

### Remote compute offloading (dogfooding Somewhere on Somewhere)

Use remote Somewhere sandboxes by default for heavy Rust/Go compiles, release builds, `targeted` suites, 200x flake-stress runs and concurrent agent builds on a Linux development host. Run quick checks and checks that exercise the host itself on that host. See the [remote build workflow](docs/machines/dogfooding.md#route-a-build).
- **Choose an instance:** run `sw compute brief` and check `sw provider list` before heavy work. Prefer a healthy, warm remote instance with included allowance and enough resources for the build profile.
- **Reuse a warm checkout:** bind the worktree with `make worktree-add LANE=<lane> NAME=<name> REMOTE=<instance>` or `sw dev up --provider <instance>`. Once bound, `make check`, `make smoke` and `make targeted` sync and run remotely (`[exec: remote ...]`). `make worktree-remove` destroys the bound sandbox. Limit simultaneous full-repo `sw dev up` uploads to two per provider bundle.
- **Fan-out & matrix:** use `make remote-stress CMD='...'` (or `sw dev fanout`) for 200x flake-stress or sharded suites across N ephemeral sandboxes, and `make provider-matrix` (or `sw dev matrix`) for parallel multi-provider benchmarks/conformance.
- **Remote desktop UI QA:** use `uv run --no-project --python 3.14 tools/scripts/boat-desktop-qa.py smoke --app <somewhere-desktop|plugged-in-desktop> --instance <provider> --local-src <dir>` (works on any Debian/Ubuntu `sw` compute provider via `--instance`, default `boat`) to visually stress-test Rune desktop apps over Xvfb + openbox + lavapipe + MIT `cua-driver` without touching the host display or daemon; see [dogfooding.md](docs/machines/dogfooding.md).
- **Lifecycle & host dogfooding:** run `sw dev gc` to reap orphaned dev sandboxes, `sw dev snapshot refresh` to refresh warm golden snapshots, and `make dev-install DEV_PROFILE=gates` to progressively update host `somewhere`/`sw`/`swd` when dogfooding newly landed daemon/CLI fixes. Always confirm `0` leaked temporary cloud sandboxes via `sw provider list --refresh` before handover.
- **Require remote execution for heavy work:** use `sw offload run <workload> --mode remote` for a declared workload with a fitting instance. If a tag or profile prevents placement, try the [explicit sandbox workflow](docs/machines/dogfooding.md#route-a-build). If no remote route fits, report the blocker before starting a heavy local build or using pay-as-you-go compute.
Do not manage another host's VMs merely because the local provider is unavailable.
Keep generic kernel, compute, provider, CLI, and guest code free of organisation-specific assumptions. Put project-specific or organisation-specific workflows in external Bundle Protocol 2 packs. Follow the [workspace boundaries](docs/proposals/forge/core-platform/rust-workspace.md) when changing Rust components.

Separate workload components from provider bindings:
- Shared blueprints and workload components (`blueprints/*.env.ts`, `@somewhere/alchemy` helpers) take a `MachineRef` or default to `SOMEWHERE_PROVIDER ?? "auto"`; never branch on a provider kind or hardcode provider-specific snapshot IDs, image names or cloud API URLs inside them.
- Provider-specific base images, snapshots (`from`), regions, capacity caps and cost overrides belong in named `instances[]` profiles in `~/.config/somewhere/config.toml` (multiple instances of one kind are supported, e.g. `boat` and `boat-warm`), while committable project defaults live in `<repo>/somewhere.toml`.
- Thin project stacks (`somewhere.env.ts`) may explicitly select or mix providers by passing `Somewhere.Machine({ provider })` into provider-agnostic workload components.
- Build new external compute providers in `providers/compute/<name>/` and network providers in `providers/network/<name>/` on `@somewhere/provider-sdk` (`sdk/ts/provider-sdk/`, implementing `economics(cx)` and passing `sw provider conform`) without modifying Rust core; host-native runtime providers (Firecracker, Apple, Docker) live beside them in `providers/compute/` on `sw-sdk` (`sdk/rust/`), and conformance tooling and test fakes live in `testing/`.
- Before creating non-local compute, inspect `sw provider list`, `sw placement plan` or `sw env diff` (see [remote compute providers](docs/machines/remote-providers.md)): prefer `local_free` over `included_pool` over `payg` unless instructed otherwise, respect `quota_exhausted` and `SW_BUDGET_EXCEEDED`, use `sw machine url <target> [--open]` for preview links, and stop or delete temporary cloud sandboxes (`sw fleet sleep` + `sw machine destroy --yes --force`) before handover.

### Cross-lane wiring checklist

Strict lane boundaries (`tools/internal/lane/lanes.toml`) separate `interfaces` (`clients/`), `providers` (`providers/`), and `families` (`families/`). Whenever a change touches a cross-lane boundary, land the companion lane change rather than stopping at one side (enforced automatically in `make smoke` via `tools/internal/checktier/wiring_test.go` and `lint/ast-grep/`):
- **Docker socket discovery:** any fallback socket added in `clients/cli/pkg/cli/init_cmd.go` (`interfaces`) must also be added to `providers/compute/docker/src/socket.rs` (`providers`).
- **New compute providers:** every TS bundle under `providers/compute/<kind>/` must declare `bin`, `scripts.build`, and `scripts.test` in `package.json`; its kind must also be registered in `clients/cli/pkg/cli/machine.go` (`defaultMachineUsername`, plus `isLocalComputeProvider` for allocatable `residency: "local"` providers). Verify real upstream wire parameters against vendor docs before encoding them into mock fixtures.
- **CLI operation followers & guest paths:** follow daemon operations through `followAnsweringPlan` (not `followAnsweringEntries`) so descendant plan/preflight approval asks surface; validate guest `cwd` with `posix.normalize(cwd) === cwd` plus exact root or trailing-slash prefix (`cwd === "/root" || cwd.startsWith("/root/")`).

### Federation & replication invariants

Enforced via compile-time newtypes, `lint/ast-grep/` rules, baseline digest pins, and `daemon/federation/tests/replica_properties.rs`:
- **Separate live authority epoch from historical entry epoch:** `AuthorityEpoch` (`page.epoch`, `snapshot.epoch`) fences live authority restarts; `EntryEpoch` (`frame.epoch`, `cursor_epoch`) fences forward log order. Never compare `frame.epoch` against `authority_epoch` or set `cursor_epoch` from `page.epoch` (enforced by Rust newtypes and `no-replica-epoch-conflation`).
- **Preserve `swd.replicas.db` baseline digests:** Never edit `ORIGINS.body_schema` in `daemon/federation/src/store.rs`; add optional fields via `Catalogue::with_history` (`ADDITIONS`) so existing user replica caches migrate in place instead of being wiped by `open_rebuildable`.
- **Never block the peer scheduler on one peer:** Keep a persistent `JoinSet` multiplexed in `tokio::select!` alongside timers, wake nudges, and Tailscale IPN bus recovery (`no-blocking-joinset-drain`).
- **Surface structured peer failures honestly:** Distinguish syncing, replication-blocked, and transport-unreachable peers across `Heard`, `daemon` View, `issues/derive.rs`, CLI, and Desktop instead of hardcoding a Tailscale connectivity hint (`no-unconditional-tailscale-hint`).
- **Keep page admission and persistence atomic:** Preflight required artifacts before mutating replica state, and call `mark_save_failed()` if a SQLite `save_delta` fails so a later commit cannot advance a persisted cursor past an unpersisted fold.

Add a core finding with `make finding-new SECTION=<slug>` and an implementation-log entry with `make log-new SLICE=<slice>`. Never edit `findings.md` or `implementation-log.md`: they are generated ([the registers](docs/contributing/gates.md#the-registers)). Close a finding by deleting its file.
Commit completed, verified work regularly in small, focused commits before handover.
Stage only your changes. Do not push unless requested.
Keep credentials in private ignored files or 1Password. Never print them or commit them to documentation.

## Checks before committing

The checks have three tiers, plus a fast inner-loop `check`. Choose by the stage of the work.

0. **Check, while iterating (`make check`).** Compiles and runs unit/crate tests for only the changed crates or Go packages, with no linters, `ast-grep`, spelling or reverse dependants. Use while editing; run `smoke` before committing.
1. **Smoke, for every change.** Run `make smoke`. It compiles only the changed language (for Rust, `--all-targets` on changed crates and `--lib --bins` on their transitive reverse dependants; for Go, `go build ./...` only when Go changed), then formats, lints and tests only the crates, packages and scripts the change touches. It takes seconds to a couple of minutes.
2. **Targeted, at the end of a feature.** Run `make targeted` once. It adds the crash-sweep files, transitive Go importer tests, and subsystem-scoped `swd-rust` gates (`SOMEWHERE_HARNESS_PROFILE=dev` and `SOMEWHERE_GATES_RUN`) that the change reaches. It runs no live gate. It prints the live gate commands that the change reaches, such as `SOMEWHERE_DOCKER_KILL_ONLY=...`, for the owner to approve.
3. **Full gates, only at a milestone cut and only with the owner's explicit permission.** These are `make pre-push`, the whole kill gate (`make live-docker-kill`), the Mac gate and the live Firecracker gates. Run each one once. Resume a failed full gate. Do not restart it: fix the cause, then run only the part that failed. The kill gate does this itself when it runs again without `SOMEWHERE_DOCKER_KILL_FRESH`: it skips the scenarios that passed with the same binaries. Outside a cut, a passed fork and pool-fill run again at their next remainder, one boundary in eight. A resumed cut runs every boundary and carries over only the passes of the cut's own runs. A cut starts the kill gate with `SOMEWHERE_DOCKER_KILL_FRESH=1`. `pre-push` gates the shipped dist `swd`; lands gate the optimised `gates` build without link-time optimisation; `targeted` gates the debug `dev` build. To gate the shipped one alone, run `SOMEWHERE_HARNESS_PROFILE=dist make swd-rust`.

Both `smoke` and `targeted` (as well as `check`) print what they chose and why. Quote those lines in a handover.
Give subagents the same rules: smoke for each change, targeted only when the brief says that the feature is complete, and no full gate.

### Work fast: do not over-check

Development speed is a goal of this repository, equal to correctness. A check earns its time only by proving something that no shorter check proves. On 19 November 2026 an agent started CI (`somewhere-ci.yml`) seven times in a day, several times for a docs-only or test-only commit, and each run held the Mac for over two hours. The same day showed that every run built the shipped daemon twice with link-time optimisation, 46 minutes each time, to check a Debug app. Do not repeat either mistake.

Choose the shortest check that proves the change:

- A docs-only commit needs `make doc-links spellcheck` and nothing more. Do not start CI, a live gate or `targeted` for it.
- A test-only commit needs smoke, and that test run on each machine it must pass on.
- Never start the whole of Somewhere CI (`somewhere-ci.yml`) for a small push. Start it once, at the end of a batch of work, after the batch is pushed. A later small push rides on that run's result unless it changes shipped code.
- Do not run a check again when nothing it reads has changed. The kill gate carries its passes over; `lands.jsonl` shows what the queue already ran; a reviewer's run of a suite counts.
- Stress a new test 200 times once, when it is written. Do not repeat the stress run after each review round unless the test or its subject changed.
- Before a long check, say what it proves that a shorter one does not. If you cannot, run the shorter one.
- Tell the owner how long a check takes before starting one of 30 minutes or more.

Find a failure where it happened, not by running everything again:

- When a CI job fails, reproduce the failing step on the machine it ran on and fix it there. Then run that job's remaining steps by hand, so that one CI run confirms the fix. Do not use CI runs to find the next failure.
- When a check is slow, measure where its time goes before accepting it. Read the step times in the job's log. A build that proves the release belongs at a release, not in every run.

Keep the loop itself fast:

- Do not build with link-time optimisation, or the `dist` profile, in a check that does not ship the result. Use the `gates` profile or a debug build.
- Do not build what the check does not use.
- Run independent work at the same time: builders in their own worktrees, a reviewer while the next builder works. Do not wait idle on a long job when other work is open.
- When you add a check, record its time in the [gates reference](docs/contributing/gates.md) and say which tier runs it. A check of more than a few minutes does not belong in smoke.
- Review is not a reason to repeat checks. A reviewer reads the diff and tries to break it; it does not rerun the builder's whole tier.

Somewhere CI's release build of `swd` runs only for a release tag, or when a run is started with `release_build`.

Within the smoke tier, these checks apply by the kind of change:

- After Go changes, run `make lint`.
- After Rust changes, run the relevant `make rust` or crate-specific gate described in the [development reference](docs/somewhere-development-reference.md#rust-components).
- After shell changes, run `make shell-syntax shellcheck`.
- After documentation changes, run `make doc-links spellcheck`.
- `make pre-push` is the full local gate, a superset of CI's deterministic Linux checks. Run the checks appropriate to the change.

The index-based pre-commit hook and the pre-push hook must pass. Never bypass them with `--no-verify`.
Work in a worktree of your own, made with `make worktree-add LANE=<lane> NAME=<name>`, and land its branch with `make land BRANCH=<branch>`: the queue rebases it on the local `main`, runs smoke and fast-forwards `main`. A lane changes only its own paths ([landing queue guide](docs/contributing/gates.md)); ask before changing another lane's.
Catch a repeated defect with a static check. When a fix repairs a class of defect that a fix has repaired before, add the lint, type or structural test that refuses it in the same change, and name the earlier fix in the commit. The [landing queue guide](docs/contributing/gates.md) lists the classes found so far.
Fix findings rather than weakening the linter policy. A confirmed false positive needs a documented, reviewed exception.
Run `go mod tidy` in the affected Go module (`clients/cli`, `runtime`, or `tools`) after dependency changes. Preserve fuzz failure inputs under `testdata/fuzz/` as regression seeds.
See the [contributor guide](docs/contributing/README.md) for hook behaviour and the full check policy.

## Agent evaluation suite (4-tier eval pyramid)

Somewhere's agent evals live under `evals/` and extend `sw-eval` (`tools/cmd/sw-eval`, `tools/internal/eval`; see [evals/README.md](evals/README.md)). Choose the tier that matches the change:

0. **Tier 0 — Deterministic workspace micro-bench (`make eval-tier0 MACHINE=<target>`, ~10–30 s, `$0`).** Runs `evals/scripts/tier0-workspace-bench.sh` against a live machine (`capsule`, `outline`, `read`, `search`, `eval` JS/Python + rollback, `run --parallel` verifying distinct concurrent outputs, and `patch` + `verify` + `revert_on_verify_failure`). Run after workspace, transport, MCP, or compute-provider changes to catch latency regressions and cross-provider concurrency bugs immediately.
1. **Tier 1 — Scripted operational harness (`make eval-quick` or `evals/scripts/run-suite.sh --tier 1`, <1 min, `$0`).** Runs `sw-eval run --all --mode scripted` over `swd-harness` and the fake provider against `tools/internal/eval/tasks/*.yaml`.
2. **Tier 2 — Live-sandbox coding & audit evals (`evals/suites/workspace-coding.yaml`, 5–15 min, ~$0.20–$2).** Runs declarative task packs under `evals/tasks/{coding,audit,context-efficiency}/` (against the zero-install public fixture `evals/fixtures/ts-desk-app/` or gitignored private overlays under `evals/tasks/private/`). Prefer `somewhere mcp serve --profile coding` for coding agents to avoid full-catalogue discovery overhead.
3. **Tier 3 — Cross-provider × cross-model matrix (`evals/suites/release-matrix.yaml`, nightly / milestone cuts).** Runs `N=3` trials per cell across `{direct-host, firecracker, boat, exe}` × models × `{mcp, cli}` and compares against committed scorecards in `evals/baselines/` via `sw-eval compare <baseline.jsonl> <candidate.jsonl> --fail-on-regression`.

Always inspect time decomposition (`tool_exec_ms`, `verify_wall_ms`, `llm_thinking_ms`) and friction counters (`spill_to_disk_count`, `jq_unpack_count`, `patch_first_try_rate`, `tool_error_count`) rather than raw wall-clock alone, keep raw run artifacts out of Git (`~/.local/state/somewhere/eval/`), and verify `0` leaked cloud sandboxes via `sw provider list --refresh` after any live Tier 0/2/3 run.

## Host & guest workflow rules

| Task | Read before acting |
| --- | --- |
| Create, inspect, wake, or refresh machines | [Machine operations](docs/machines/operations.md) and the generated [sw-machines skill](clients/cli/pkg/assets/skills/sw-machines/SKILL.md) |
| Linux base refresh and host mirrors | [Base refresh](docs/machines/base-refresh.md), [host Git mirrors](docs/machines/git-mirror.md) |
| Local email capture | [Mailpit](docs/development/mailpit.md) |
| Change documentation or distribute guest guides | [Documentation maintenance](docs/contributing/documentation.md) |

If local Firecracker socket access fails, compare `id` with `getent group sw-admin`.
Configured membership missing from `id` means a stale login. Pause VM work and ask for a fresh login or agent session.
Do not bypass it with `sudo`, `newgrp`, `sg`, or another host unless explicitly instructed.

## File, directory & artifact transfers

All file copies, directory syncs, and Context-owned artifacts follow one streaming, generation-bound transfer contract across local and remote providers:

- **CLI surfaces:** Use `sw machine cp <src> <dst>` (supports `--resume`, `--no-network`, and cross-host `machine-a:/path` -> `machine-b:/path`), `sw fs sync <machine> <local-path>... <guest-dir> [--incremental] [--pull | --two-way] [--plan] [--conflict=fail|overwrite|keep_both]`, `sw transfer <ls|show|resume|cancel>`, and `sw artifacts <ls|get|publish|materialize|retire>`.
- **Provider contract:** Every `"run"`-capable compute provider must declare `describe.fileTransfer: true` and expose a `FileTransfer` adapter (`createBrokerStreamFileTransfer` over `setup.net` / `sw-broker` when the upstream API supports binary files, falling back to `createExecFallbackFileTransfer` for exec-only providers). Never claim `binary_stream: true` on an exec-fallback or buffered adapter. Enforced by `TestComputeProviderFileTransferContract` (`tools/internal/checktier/provider_ratchets_test.go`) and `Line::FileTransfer` in `sw provider conform`.
- **Streaming & isolation hygiene:** Never bypass `sw-broker` with raw `fetch(...)` in compute providers (`lint/ast-grep/no-raw-fetch-in-providers.yml`), never buffer whole file payloads with `os.ReadFile(...)` in streaming transfer CLI paths (`lint/ast-grep/no-readfile-in-transfer-cli.yml`), honour `SW_BROKER_BODY_LIMIT`, and never store file payload bytes in SQLite, event logs, or transcripts. Cross-host transfers route through `DaemonId` federation or private object-store rendezvous.

## Screen-Share & `plugged-in-seat` Wire Contract

`swd` relays Seat Wire Protocol v2 screen-share offers and viewer-preparation IPC requests for `plugged-in-seat` (`daemon/swd/src/serve/devices/sanitize*.rs` and `devices_screen/start.rs`). Keep these invariants aligned with `plugged-in`:

- Preserve optional `max_fps` across direct offers, viewer preparation IPC, and sanitized offers (`1..=240` inclusive, `None`/`null` = legacy 60 fps fallback; reject `0`, `> 240`, or non-integer values fail-closed).
- Never hard-clamp receiver `max_fps` to `60` in `swd` (low ceilings such as `15` and high refresh ceilings such as `120` must pass through intact).
- Keep the golden contract test `seat_v2_max_fps_wire_contract_matches_plugged_in_seat` passing whenever changing screen-share IPC or sanitization code.

## Maintenance

Before finishing Somewhere/environment work, check `~/.local/state/somewhere/maintenance/host-sweep.json`.
If missing or over seven days old, follow the [host sweep](docs/contributing/host-sweep.md).
Otherwise skip it and keep its checklist out of context. Maintenance state stays outside Git.

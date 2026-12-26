# Somewhere agent guidance

This repository develops **Somewhere (`sw`)**, an org-neutral platform for running and managing isolated work environments for people and agents. Its Rust core (`swd`) records durable operations and exposes typed capabilities; compute providers run local and remote machines, while domain families supply generic workflows. Organisation-specific setups, provisioning bundles, QA integrations, and custom packs live out-of-tree in external Bundle Protocol 2 packs.

Start in the [documentation index](docs/README.md). Use the [development reference](docs/somewhere-development-reference.md) for current commands, the [kernel reference](docs/proposals/forge/core-platform/kernel.md) for core design, and [workspace boundaries](docs/proposals/forge/core-platform/rust-workspace.md) for Rust component rules.

## Working rules

- Preserve unrelated working-tree changes, dirty repositories, and local data.
- Run application builds, tests, installs, and broad searches inside the target VM. Run Somewhere repository checks on the host or offloaded to a remote dev sandbox.
- Use the current host's machine provider unless another host or remote offloading is selected. Never manage another host's VMs merely because the local provider is unavailable.
- Keep generic kernel, compute, provider, CLI, and guest code free of organisation-specific assumptions.
- Keep credentials in private ignored files or 1Password; never print them or commit them to docs.
- Add findings with `make finding-new SECTION=<slug>` and log entries with `make log-new SLICE=<slice>`. Never edit generated `findings.md` or `implementation-log.md` ([registers](docs/contributing/gates.md#the-registers)). Close a finding by deleting its file.

### Coding in guest machines (workspace MCP & CLI defaults)

Inside a running machine, prefer typed `workspace.*` tools (or `sw fs ...`) over `sw exec`:
- **Orient:** `workspace.capsule.v1` (reads ecosystems, scripts, `.somewhere/agent-hints.*`), then `workspace.outline.v1` (`exclude_tests: true`) and `workspace.search.v1`.
- **Batch & edit:** `workspace.eval.v1` (`ws.readMany`, `ws.run`, transactional `write: true`, keep responses `< 24 KiB`), `workspace.patch.v1` (`expected_sha256`, `verify`, `revert_on_verify_failure`), and `workspace.run.v1` (`parallel: true`, `omit_stderr_on_success`, `grep` + `context_lines`).
- Record non-obvious target-repo quirks in `.somewhere/agent-hints.md` so `workspace.capsule.v1` surfaces them.

### Non-discoverable operational invariants

- **Verb & schema changes:** changing any Rust verb's arguments, output, or `describe()` requires `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p <family>` and `make skills` (or `make names skills` for a new capability). Annotate wire `Option<T>` fields with `#[serde(skip_serializing_if = "Option::is_none")]`, keep inline `workspace.*` outputs `<= 38 KiB`, use `SW_*` wire error reason codes, and preserve full 64-hex `sha256:` digests in `daemon/transport/src/mcp/workspace_text.rs`.
- **Live `swd` safety:** never run `make dev-install` while delegated subagents or live evals use `swd` (restarting `swd` drops in-flight MCP calls).
- **Unix socket path limit (103 bytes):** prefix `TMPDIR=/tmp` when running `smoke`, `eval-quick`, or `swd-harness` from shells with deeply nested temp directories.
- **Replica cache migrations:** never edit `ORIGINS.body_schema` in `daemon/federation/src/store.rs`; add optional fields via `Catalogue::with_history` (`ADDITIONS`) so user replica caches migrate in place instead of being wiped by `open_rebuildable`.
- **Transfers:** use `sw machine cp`, `sw fs sync`, `sw transfer`, and `sw artifacts`. Never store file payload bytes in SQLite, event logs, or transcripts.
- **Screen-share (`plugged-in-seat`):** preserve optional `max_fps` (`1..=240`, `None`/`null` = legacy 60 fps; reject `0`, `> 240`, non-integer fail-closed) without hard-clamping to `60`, and keep `seat_v2_max_fps_wire_contract_matches_plugged_in_seat` passing.
- **Local Firecracker stale-login check:** if Firecracker socket access fails, compare `id` with `getent group sw-admin`. Missing group in `id` means a stale login: pause and ask for a fresh session rather than bypassing with `sudo`, `newgrp`, or `sg`.
- **Exhaustive journal matches:** always use exhaustive `match` (avoid `matches!` wildcards) over `Body` and `Admitted` in compaction and replication paths so `clippy::wildcard_enum_match_arm` forces every new variant to declare its handling.
- **Rolling-deploy schema warning:** persisted journal entry structs (such as `RetainedBase`) carry `#[serde(deny_unknown_fields)]`; adding fields breaks older readers during rolling deploys unless handled with backward-compatible versioning.
- **Host install profile & macOS codesign:** use `DEV_PROFILE=dist` for long-running host installs (`gates` ships an un-LTO ~72 MB binary adding ~25 MiB `Pss_File` on Linux), and run `../plugged-in/scripts/check-macos-codesign-contract.py --verify-installed` on macOS.

### Local Rust builds (Ohm) & cache hygiene

- Use `RUSTUP_TOOLCHAIN=ohm make ...` (or `cargo +ohm`) for local host Rust iteration (`check`, `clippy`, `fmt`, `test`, `build`). `Makefile` (`OHM_DEV_GOALS`) and `tools/scripts/git-hooks/pre-commit.sh` auto-export `CARGO_BUILD_BUILD_DIR=~/.cache/ohm-build-dir` and `RUSTFLAGS=""` on Linux `x86_64` so Ohm uses its bundled `wild` linker. Direct `cargo +ohm` calls still need both env vars on Linux `x86_64`.
- Never set `RUSTC_WRAPPER` (`kache` is dropped globally). `dist`, release, and `make land` targets always isolate stock Rust (`1.100.0`, plain `cargo`) by unsetting `RUSTUP_TOOLCHAIN`, `RUSTFLAGS`, and `CARGO_BUILD_BUILD_DIR`.
- **CI Go-cache privacy:** never enable `actions/setup-go` caching on jobs that download private `somewhere-net` (`somewhere` is public, so base-branch caches are readable by PRs).
- **Sensitive sandbox uploads:** never write secrets into `/etc/profile.d/*` or inline `sw fs write` intents; use `sw fs write --mode 0600 --stream` with guest `EXIT` trap and host `finally` cleanup, unsetting inherited env before sourcing.
- **Remote `mbx` cache policy:** remote `mbx` caches default to `read-only` outside CI unless `MBX_REMOTE_TRUST_WRITES=true` is explicitly opted in (verify via `mbx doctor`); `MBX_REMOTE_S3_REGION=auto` is reserved for Cloudflare R2 (`*.r2.cloudflarestorage.com`).

### Remote compute offloading & desktop QA

Use remote sandboxes for heavy Rust/Go compiles, release builds, `targeted` suites, 200x flake-stress runs, and concurrent builds ([remote build workflow](docs/machines/dogfooding.md#route-a-build), [remote providers](docs/machines/remote-providers.md)):
- Check `sw compute brief` and `sw provider list` first. Prefer `local_free` > `included_pool` > `payg`, respect `quota_exhausted` / `SW_BUDGET_EXCEEDED`, and limit simultaneous full-repo `sw dev up` uploads to two per provider bundle.
- Bind warm checkouts with `make worktree-add LANE=<lane> NAME=<name> REMOTE=<instance>` or `sw dev up --provider <instance>`; use `sw offload run <workload> --mode remote` for declared workloads, `make remote-stress CMD='...'` for 200x flake-stress, and `make provider-matrix` for multi-provider conformance.
- **Remote desktop UI QA:** run `uv run --no-project --python 3.14 tools/scripts/boat-desktop-qa.py smoke --app <somewhere-desktop|plugged-in-desktop> --instance <provider> --local-src <dir>` (Xvfb + openbox + lavapipe + MIT `cua-driver`; host cache credentials stay isolated unless `--forward-cache-credentials` is passed).
- **Provider separation:** shared blueprints (`blueprints/*.env.ts`) take `MachineRef` or `SOMEWHERE_PROVIDER ?? "auto"`; provider-specific images, snapshots, regions, and caps live in `~/.config/somewhere/config.toml` (`instances[]`) or `<repo>/somewhere.toml`. External providers live in `providers/{compute,network}/<name>/` on `@somewhere/provider-sdk` (`sw provider conform`).
- **Cleanup:** run `sw dev gc`, stop/delete temporary sandboxes (`sw fleet sleep` + `sw machine destroy --yes --force`), and verify `0` leaked cloud sandboxes via `sw provider list --refresh` before handover.

## Checks before committing

- Commit completed, verified work in small atomic commits, staging only your changes. Push directly to `main` once the appropriate checks pass.
- Pre-commit and pre-push hooks (including red-main guards) must pass; never bypass them with `--no-verify`.
- Single-writer work commits and pushes directly to `main` without `make land`. For concurrent writers, isolate edits in worktrees (`make worktree-add LANE=<lane> NAME=<name>`, respecting lane paths in `tools/internal/lane/lanes.toml`) and optionally land via `make land BRANCH=<branch>`.
- Choose the shortest check tier that proves the change (quote `smoke`/`targeted` selection lines in handovers):
  0. **Iterating (`make check`):** compiles and tests only changed crates/packages.
  1. **Every code change (`make smoke`):** compiles changed language + reverse dependants, formats, lints (`ast-grep`, cross-lane wiring, shellcheck, Go/Rust lints), and tests touched scope.
  2. **End of a feature (`make targeted`):** adds crash-sweep, transitive Go importers, and subsystem `swd-rust` gates (`dev` profile); prints reachable live gates for owner approval.
  3. **Milestone cuts only (with owner approval):** `make pre-push`, `make live-docker-kill`, Mac/Firecracker live gates. Resume failed gates instead of restarting (`SOMEWHERE_DOCKER_KILL_FRESH=1` only for fresh cuts).
- **Keep the loop fast:** docs-only changes need only `make doc-links spellcheck`; never build `dist`/LTO in non-release checks (use `gates` or `dev`); trigger `somewhere-ci.yml` once at the end of a batch rather than per small push; stress a new test 200x once when written; tell the owner before starting any check taking 30+ minutes.
- **Structural rules & deterministic tests:** run `AST_GREP_VERSION=0.51.1 ./tools/scripts/ast-grep.sh` (and `./tools/scripts/ast-grep_test.sh` when editing rules or the script). `no-real-time-in-tests` and `no-real-timeout-in-tests` ban real wall-clock reads, sleeps, and timeouts in tests; use deterministic `Notify`/manual polling or `#[tokio::test(start_paused = true)]`.
- **Public API listings:** surface crate API changes require `cargo test -p sw-boundary --locked` (regenerate with `SOMEWHERE_API_BLESS=1 cargo test -p sw-boundary --test api` and review the `testing/boundary/api/*.txt` diff).
- Catch repeated defect classes with a static check (`ast-grep`, type, or structural test) in the same commit. Run `go mod tidy` after Go dependency changes and preserve fuzz seeds under `testdata/fuzz/`. See the [contributor guide](docs/contributing/README.md).

## Agent evaluation suite

Evals live under `evals/` (`sw-eval`; see [evals/README.md](evals/README.md)):
- **Tier 0 (`make eval-tier0 MACHINE=<target>`, ~10–30 s, `$0`):** workspace micro-bench against a live machine after workspace/MCP/provider changes.
- **Tier 1 (`make eval-quick`, <1 min, `$0`):** scripted operational harness over `swd-harness`.
- **Tier 2 (`evals/suites/workspace-coding.yaml`, 5–15 min, ~$0.20–$2):** live-sandbox coding/audit tasks (prefer `somewhere mcp serve --profile coding`).
- **Tier 3 (`evals/suites/release-matrix.yaml`, nightly/cuts):** cross-provider × cross-model matrix compared via `sw-eval compare --fail-on-regression`.

Inspect time decomposition and friction counters, keep raw run artifacts out of Git (`~/.local/state/somewhere/eval/`), and confirm `0` leaked cloud sandboxes after live runs.

## References & maintenance

| Task | Read before acting |
| --- | --- |
| Create, inspect, wake, or refresh machines | [Machine operations](docs/machines/operations.md), [sw-machines skill](clients/cli/pkg/assets/skills/sw-machines/SKILL.md) |
| Linux base refresh and host mirrors | [Base refresh](docs/machines/base-refresh.md), [host Git mirrors](docs/machines/git-mirror.md) |
| Local email capture | [Mailpit](docs/development/mailpit.md) |
| Change docs or distribute guest guides | [Documentation maintenance](docs/contributing/documentation.md) |

Before finishing Somewhere/environment work, check `~/.local/state/somewhere/maintenance/host-sweep.json`. If missing or over seven days old, follow the [host sweep](docs/contributing/host-sweep.md); otherwise skip it.

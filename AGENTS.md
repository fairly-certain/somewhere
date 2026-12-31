# Somewhere agent guidance

**Somewhere (`sw`)** is an org-neutral platform for isolated work environments. Its Rust core (`swd`) records durable operations and exposes typed capabilities; compute providers run local and remote machines, and domain families supply generic workflows. Organisation-specific packs (provisioning, QA, custom setups) live out-of-tree as Bundle Protocol 2 packs.

Start at the [documentation index](docs/README.md); [development reference](docs/somewhere-development-reference.md) for commands, [kernel reference](docs/proposals/forge/core-platform/kernel.md) for core design. Workspace rules (Ohm, offloading, CI caching, sandbox secrets) are in `../AGENTS.md`; banned-call homes in `clippy.toml`; error-triggered invariants in `.offcut/contracts.toml`.

## Working rules

- Keep generic kernel, compute, provider, CLI, and guest code free of organisation-specific assumptions.
- Run application builds, tests, installs, and broad searches inside the target VM; run repository checks on the host or a remote dev sandbox.
- Use the current host's machine provider unless another host or remote offloading is selected; never manage another host's VMs just because the local provider is unavailable.
- Keep credentials in private ignored files or 1Password; never print or commit them.
- Add findings with `make finding-new SECTION=<slug>` and logs with `make log-new SLICE=<slice>`. Never edit generated `findings.md` or `implementation-log.md` ([registers](docs/contributing/gates.md#the-registers)); close a finding by deleting its file.

### Coding in guest machines (workspace MCP & CLI defaults)

Prefer typed `workspace.*` tools (or `sw fs ...`) over `sw exec`: orient with `workspace.capsule.v1` (ecosystems, scripts, `.somewhere/agent-hints.*`), `workspace.outline.v1` (`exclude_tests: true`), `workspace.search.v1`; edit with `workspace.eval.v1` (`ws.readMany`, `ws.run`, transactional `write: true`, responses `< 24 KiB`), `workspace.patch.v1` (`expected_sha256`, `verify`), `workspace.run.v1` (`parallel: true`, `grep` + `context_lines`). Record target-repo quirks in `.somewhere/agent-hints.md` so `workspace.capsule.v1` surfaces them.

### Non-discoverable operational invariants

`TMPDIR=/tmp` for socket-bound runs and no `make dev-install` during live `swd` use are in `.offcut/contracts.toml`.

- **Verb & schema changes:** changing a Rust verb's arguments, output, or `describe()` needs `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p <family>` and `make skills` (`make names skills` for a new capability). Annotate wire `Option<T>` with `#[serde(skip_serializing_if = "Option::is_none")]`, keep inline `workspace.*` output `<= 38 KiB`, use `SW_*` reason codes, and keep full 64-hex `sha256:` digests in `daemon/transport/src/mcp/workspace_text.rs`.
- **Transfers:** use `sw machine cp`, `sw fs sync`, `sw transfer`, `sw artifacts`; never store payload bytes in SQLite, event logs, or transcripts.
- **Screen-share (`plugged-in-seat`):** preserve optional `max_fps` (`1..=240`, `None` = legacy 60; reject `0`, `> 240`, non-integer fail-closed) without clamping to `60`; keep `seat_v2_max_fps_wire_contract_matches_plugged_in_seat` green.
- **Local Firecracker stale-login check:** if Firecracker socket access fails, compare `id` with `getent group sw-admin`; a missing group means a stale login, so ask for a fresh session rather than using `sudo`, `newgrp`, or `sg`.
- **Exhaustive journal matches:** use exhaustive `match` (no `matches!`) over `Body` and `Admitted` in compaction and replication so `clippy::wildcard_enum_match_arm` forces every new variant to declare handling.
- **Rolling-deploy schema warning:** persisted journal structs (such as `RetainedBase`) carry `#[serde(deny_unknown_fields)]`; new fields break older readers mid-deploy unless versioned backward-compatibly.
- **Host install profile & macOS codesign:** `DEV_PROFILE=dist` for long-running host installs (`gates` ships an un-LTO ~72 MB binary, +~25 MiB `Pss_File` on Linux); on macOS run `../plugged-in/scripts/check-macos-codesign-contract.py --verify-installed`.
- **Remote compute:** placement, QA routing, and sandbox cleanup follow `../AGENTS.md`; before handover confirm `0` leaked sandboxes with `sw provider list --refresh`.

## Checks before committing

- Pre-commit and pre-push hooks (including red-main guards) must pass; never use `--no-verify`.
- Single-writer work commits and pushes to `main` without `make land`. Concurrent writers isolate edits in worktrees (`make worktree-add LANE=<lane> NAME=<name>`, respecting `tools/internal/lane/lanes.toml`) and may land via `make land BRANCH=<branch>`.
- Choose the shortest check tier that proves the change (quote `smoke`/`targeted` selection lines in handovers):
  0. **Iterating (`make check`):** compiles and tests only changed crates/packages.
  1. **Every code change (`make smoke`):** changed language + reverse dependants, formats, lints (`ast-grep`, cross-lane wiring, shellcheck, Go/Rust), touched scope.
  2. **End of a feature (`make targeted`):** adds crash-sweep, transitive Go importers, subsystem `swd-rust` gates (`dev` profile); prints live gates for owner approval.
  3. **Milestone cuts only (with owner approval):** `make pre-push`, `make live-docker-kill`, Mac/Firecracker live gates. Resume failed gates instead of restarting (`SOMEWHERE_DOCKER_KILL_FRESH=1` only for fresh cuts).
- **Keep the loop fast:** docs-only changes need only `make doc-links spellcheck`; never build `dist`/LTO outside release checks (use `gates` or `dev`); trigger `somewhere-ci.yml` once per batch; stress a new test 200x once; warn the owner before any check over 30 minutes.
- **Structural rules & deterministic tests:** `AST_GREP_VERSION=0.51.1 ./tools/scripts/ast-grep.sh` (plus `ast-grep_test.sh` when editing rules). `no-real-time-in-tests`/`no-real-timeout-in-tests` ban wall-clock reads, sleeps, and timeouts in tests; use `Notify`/manual polling or `#[tokio::test(start_paused = true)]`.
- **Public API listings:** surface crate API changes require `cargo test -p sw-boundary --locked` (regenerate with `SOMEWHERE_API_BLESS=1 cargo test -p sw-boundary --test api`, reviewing the `testing/boundary/api/*.txt` diff).
- Catch repeated defect classes with a static check in the same commit; `go mod tidy` after Go dependency changes; keep fuzz seeds under `testdata/fuzz/`. See the [contributor guide](docs/contributing/README.md).

## Agent evaluation suite

Evals (`sw-eval`) live under `evals/` ([README](evals/README.md)): **Tier 0** `make eval-tier0 MACHINE=<target>` (~10–30 s, after workspace/MCP/provider changes); **Tier 1** `make eval-quick` (<1 min, over `swd-harness`); **Tier 2** `evals/suites/workspace-coding.yaml` (live-sandbox coding, prefer `somewhere mcp serve --profile coding`); **Tier 3** `evals/suites/release-matrix.yaml` (nightly/cuts, via `sw-eval compare --fail-on-regression`).

Keep raw artifacts out of Git (`~/.local/state/somewhere/eval/`) and confirm `0` leaked sandboxes after live runs.

## References & maintenance

| Task | Read before acting |
| --- | --- |
| Create, wake, or refresh machines | [Machine operations](docs/machines/operations.md), [sw-machines skill](clients/assets/skills/sw-machines/SKILL.md) |
| Linux base refresh and host mirrors | [Base refresh](docs/machines/base-refresh.md), [host Git mirrors](docs/machines/git-mirror.md) |
| Change docs or distribute guest guides | [Documentation maintenance](docs/contributing/documentation.md) |

Before finishing, check `~/.local/state/somewhere/maintenance/host-sweep.json`; if missing or over seven days old, follow the [host sweep](docs/contributing/host-sweep.md), otherwise skip it.

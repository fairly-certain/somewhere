# Agent Hints: `somewhere`

- **Ownership:** Org-neutral platform (`sw`/`swd`); org-specific setups, QA, and packs live out-of-tree in Bundle Protocol 2 packs. Respect `tools/internal/lane/lanes.toml`.
- **Worktrees & landing:** Single-writer work commits and pushes directly to `main` without `make land`. For concurrent writers, use a worktree (`make worktree-add LANE=<lane> NAME=<name>`) and optionally land with `make land BRANCH=<branch>`. Never use `--no-verify`.
- **Check tiers:** `make check` while iterating, `make smoke` before committing, `make targeted` once per finished feature (no full gates without permission). Docs-only: `make doc-links spellcheck`.
- **TMPDIR:** Prefix `TMPDIR=/tmp` for `smoke`, `eval-quick`, or `swd-harness` from nested temp dirs (Unix socket limit: 103 bytes).
- **Desktop UI QA:** `uv run --no-project --python 3.14 tools/scripts/boat-desktop-qa.py smoke --app <somewhere-desktop|plugged-in-desktop> --instance <provider> --local-src <dir>` (default `boat`; cold builds take 3–5 min, run async).
- **Remote offload:** Check `sw compute brief` and `sw provider list` before heavy builds; bind with `sw dev up --provider <instance>` or `REMOTE=<instance>`. Verify `0` leaks via `sw provider list --refresh`.
- **Ohm builds:** `RUSTUP_TOOLCHAIN=ohm RUSTFLAGS=""` on Linux `x86_64` (`wild` linker, `~/.cache/ohm-build-dir`). Use stock `1.100.0` for `make land`, `dist`, CI. No `RUSTC_WRAPPER`.
- **Schemas & daemon:** Verb edits need `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p <family>`, `make skills`, and `#[serde(skip_serializing_if = "Option::is_none")]` on wire `Option<T>`. Never run `make dev-install` while subagents/evals use `swd`.

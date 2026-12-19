# Agent Hints: `somewhere`

- **Local Rust builds (Ohm):** Use `RUSTFLAGS="" cargo +ohm` on Linux `x86_64` (bundled `wild` linker + shared `~/.cache/ohm-build-dir`). Keep stock `cargo` (`1.100.0`) for `make land`, `dist`, and CI. Do not set `RUSTC_WRAPPER`.
- **Fast check tiers:** Run `make check` while iterating and `make smoke` before committing (`make targeted` once per finished feature; never run full gates without permission). Docs-only changes need only `make doc-links spellcheck`.
- **TMPDIR quirk:** Prefix `TMPDIR=/tmp` for `smoke`, `eval-quick`, or `swd-harness` from shells with deeply nested temp dirs (Unix sockets cap at 103 bytes).
- **Remote offload:** Check `sw compute brief` and `sw provider list` before heavy builds, `targeted`, or stress runs; bind a warm sandbox with `sw dev up --provider <instance>` or `make worktree-add LANE=<lane> NAME=<name> REMOTE=<instance>`. Confirm `0` leaked sandboxes via `sw provider list --refresh`.
- **Remote desktop UI QA:** `uv run --no-project --python 3.14 tools/scripts/boat-desktop-qa.py smoke --app <somewhere-desktop|plugged-in-desktop> --instance <provider> --local-src <dir>` (default `boat`).
- **Schema & verb edits:** Run `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p <family>` and `make skills` (or `make names skills` for a new capability). Annotate every `Option<T>` on wire outputs with `#[serde(skip_serializing_if = "Option::is_none")]`.
- **Live daemon safety:** Never run `make dev-install` while delegated subagents or live evals are actively using `swd`. Never bypass pre-commit/pre-push hooks with `--no-verify`.

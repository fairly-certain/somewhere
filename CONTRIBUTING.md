# Contributing to Somewhere

Thank you for contributing to **Somewhere (`sw`)**! See [docs/contributing/README.md](docs/contributing/README.md) for architecture boundaries, lane conventions, and gate tiers.

## Developer Certificate of Origin (DCO) & License

Contributions are accepted under the **Apache License, Version 2.0** ([LICENSE](LICENSE)) — inbound equals outbound.

Every commit must carry a Developer Certificate of Origin (`DCO 1.1`) sign-off (`git commit -s`):

```text
Signed-off-by: Your Name <you@example.com>
```

By adding `Signed-off-by`, you certify that you wrote the contribution or otherwise have the right to submit it under the Apache-2.0 license.

## Development Workflow

1. **Install git hooks:**
   ```bash
   make hooks
   ```
   Never bypass `pre-commit` or `pre-push` with `--no-verify`.

2. **Work in an isolated lane worktree:**
   ```bash
   make worktree-add LANE=<lane> NAME=<short-slug>
   ```

3. **Run the check tier matching your change:**
   - **Inner loop (`make check`):** fast compile + unit tests for touched crates/packages.
   - **Before every commit (`make smoke`):** formatting, lints (`clippy -D warnings`, `golangci-lint`, `ast-grep`, `typos`, `shellcheck`), and affected crate/package tests.
   - **Docs-only changes (`make doc-links spellcheck`):** link and spelling verification without rebuilding binaries.
   - **End of a feature (`make targeted`):** adds crash-sweep files, slow transitive Go importers, and subsystem-scoped `swd-rust` harness gates.

4. **Contract & capability changes:**
   - If you change a Rust verb's schema or `describe()`, bless its snapshot with `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p <crate>` and run `make contract names skills`.
   - Keep `clients/cli` a 100% pure UI consumer of `swd` (`make go-boundary`).
   - Keep core crates free of organisation-specific workflows; build external integrations as Bundle Protocol 2 packs or `@somewhere/provider-sdk` packages.

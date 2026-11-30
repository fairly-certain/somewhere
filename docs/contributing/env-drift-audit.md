# Environment drift audit

Keep the development-environment automation internally consistent through small, reviewable fixes.

## Host maintenance

For a weekly sweep or a request to remove old Somewhere pieces, read
[the host sweep](host-sweep.md). It covers installed versions and retired programs without
running the full repository audit. Load the repository procedure below only for a drift audit or when
the sweep needs repository changes.

## Audit

1. Work from the `somewhere` repository root and inspect the current worktree before editing. Preserve unrelated changes.
2. Run `tools/scripts/env-drift-audit/check-static.sh` while working inside the target checkout, or pass the checkout path as its sole argument. The script audits that checkout, not the one it was run from, and rejects unrelated repositories. Treat its failures as leads to investigate, not permission for broad cleanup. Missing optional host seed paths are notes: do not create application checkouts just to silence the audit.
3. Treat `clients/cli/pkg/assets/default-config.yaml`, the embedded provisioning bundle, and `sw --help` as runtime sources of truth. Compare them with compatibility wrappers, `README.md`, the canonical guest brief, and the generated skills, which `make skills-check` compares with the build. Look especially for stale counts, commands, tool names, paths, ports, defaults, and conflicting guidance.
4. Never read or print `.env`. Compare only variable names in `.env.example` with the deployment helper.
5. Identify the selected provider with `sw doctor`. On Firecracker, read
   `sw --backend firecracker doctor` and `sw-machined host runtime application-base --output json`.
   Report missing capabilities, unavailable observations or a missing publication. `base` is immutable metadata,
   not a guest. Never execute commands in it or use protected builders and recovery fixtures for this audit.
   Retained publication evidence does not prove native recovery or application health.
   For other providers, if a base machine is already running, run only a read-only check; never start one for the audit.
   If the matching base is absent or stopped, report that the runtime check was skipped. Do not start it merely to run the audit.

CI sets `SOMEWHERE_AUDIT_SKIP_GO_CHECKS=1` because its test job owns formatting,
race tests and vet. Ordinary audit invocations keep all Go checks enabled.

## Changes

- Fix deterministic documentation drift and narrowly scoped validation defects when the evidence is clear.
- Keep the result to one coherent maintenance patch. Report uncertain or operational findings instead of guessing.
- Do not provision, refresh, restart, create, clone, or delete machines.
- Follow the repository's commit rules. Do not deploy, alter application repositories, execute installer or release pipelines, update dependencies, push, or open a pull request unless the user separately requests it.
- Do not change pinned toolchain versions; those belong to the [toolchain drift audit](toolchain-drift-audit.md).

After edits, rerun `tools/scripts/env-drift-audit/check-static.sh` and any directly relevant focused check. If nothing actionable is found, make no changes and return a short clean report. Summarize fixes, remaining warnings, skipped runtime checks, and validation results.

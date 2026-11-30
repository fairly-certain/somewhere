# Somewhere CLI architecture

`somewhere` and `sw` are two entry points to the same Go CLI. The CLI presents
`swd`'s Views, submits Intents for Operations, and renders responses and progress
for people and scripts. See the [CLI guide](../../docs/cli/README.md) for user workflows.

## Development

From the repository root, build both entry points using the toolchain selected
in [go.mod](go.mod):

```sh
make build
./clients/cli/bin/somewhere version
```

Run `make cli-smoke` for the black-box CLI tests. See [contributor checks](../../docs/contributing/gates.md)
for the checks that apply to other changes. `make build-all` builds the platform
CLI and runtime tools under `dist/`, plus the daemon for the current host and
`sw-guestd` on Linux. See the [release guide](../../docs/contributing/releases.md)
for the published release inventory.

## Install and update

Follow the [project quickstart](../../README.md#quickstart) to install a release,
and the [CLI guide](../../docs/cli/README.md#configuration-and-host-updates) to
check for or apply updates. Use `make install-local` from a clean checkout to
install that revision. See the [development reference](../../docs/somewhere-development-reference.md)
for `make dev-install` and daemon refreshes. The host can copy the matching
companion into a guest with `sw machine sync-cli <machine>`.

## Architecture

| Path | Responsibility |
| --- | --- |
| [`cmd/somewhere`](cmd/somewhere) and [`cmd/sw`](cmd/sw) | Process entry points. Both use the same command tree. |
| [`pkg/cli`](pkg/cli) | Cobra commands, registry-driven CLI adapters, argument handling and display. |
| [`pkg/kernel`](pkg/kernel) and [`pkg/contract`](pkg/contract) | Daemon wire types and generated contract types. See the [API contract](../../contract/README.md). |
| [`internal/tui`](internal/tui) and [`internal/dashboard`](internal/dashboard) | Interactive pickers and dashboard presentation. |
| [`pkg/assets`](pkg/assets) and [`pkg/skills`](pkg/skills) | Embedded provisioning files, generated skills and their installation. See [documentation maintenance](../../docs/contributing/documentation.md). |
| [`pkg/runner`](pkg/runner) | Process I/O, cancellation and deadlines for CLI-side helpers. |

Provider and workflow execution lives in [`daemon/swd`](../../daemon/swd),
[`families`](../../families) and [`providers`](../../providers). The Linux host
runtime is a separate executable, [`sw-machined`](../../runtime/cmd/sw-machined).
Find its recipes, diagnostics, recovery and host operations in the
[Linux runtime guide](../../docs/runtime/README.md). The guest control service
and its protocol are documented in the [`sw-guestd` README](../../guest/sw-guestd/README.md).

# Somewhere (`sw`)

> [!NOTE]
> **Very early alpha software.** Somewhere is in active development and is heavily tailored to the author's own setup and workflows while being made more general. Expect rough edges, breaking changes, and parts that assume a specific environment. Feedback, questions, and issues are very welcome.

**Somewhere** (by FairlyCertain, `v0.1.0`, Apache-2.0 — `github.com/fairly-certain/somewhere`) runs durable, local-first and cloud-elastic isolated work environments for developers and coding agents.

Every environment is coordinated by **`swd`**, a single local Rust daemon built around six kernel nouns (`Operation`, `Intent`, `Generation`, `Lease`, `Decision`, `View`), durable SQLite WAL state, reactive Views, and typed capabilities shared across the Pure UI CLI (`somewhere` / `sw`), stdio MCP server (`somewhere mcp serve`), Web dashboard, and Desktop client. Compute providers supply local and remote machines (Apple container on Apple silicon, Firecracker on Linux, Docker, and external cloud sandboxes over `@somewhere/provider-sdk`); domain families and optional external Bundle Protocol 2 packs supply project workflows without baking organisation-specific assumptions into the platform.

Find your workflow in the [documentation index](docs/README.md). Agents working in this repository start with [AGENTS.md](AGENTS.md).

## Quickstart

Install Somewhere with zero `sudo`/root, zero `bun`, and zero cloud API keys required:

```sh
# Homebrew (macOS & Linux)
brew install fairly-certain/tap/somewhere

# Or verified release installer script
installer="$(mktemp)" &&
  curl -fsSL https://raw.githubusercontent.com/fairly-certain/somewhere/main/tools/scripts/install-somewhere.sh -o "$installer" &&
  sh "$installer" &&
  rm -f "$installer"
```

If the installer reports that the binaries are outside your PATH, run its printed `export PATH` command in the current shell.

Install and start the local `swd` user service once (which detects and bootstraps your local Apple container, Firecracker, or Docker runtime automatically):

```sh
sw daemon install
sw doctor
```

On Linux with Docker, ensure Bubblewrap (`bwrap`) confinement is available. See [local Docker setup](docs/machines/linux-host.md#local-docker).

Start an isolated environment from inside a repository:

```sh
sw init
sw up
sw sh
sw run test
```

Inspect, observe, open, and stop your environment:

```sh
sw status
sw logs
sw open
sw down
```

Supported local hosts are macOS on Apple silicon (Apple container) and Linux on x86-64 or ARM64 (Firecracker and Docker), plus remote cloud providers configured as named instances. Every release ships the host binaries and Linux guest companions; `sw machine sync-cli` installs the matching guest companion without giving guests network access to release registries.

Updates and rollback are built in:

```sh
sw update --check
sw update
sw rollback
```

## Binary, configuration, and wire contract

| Surface | Name / Path | Purpose |
| --- | --- | --- |
| Canonical CLI | `somewhere` | Unambiguous binary for scripts, CI, and MCP client configs (e.g. `somewhere mcp serve --profile coding`) |
| Interactive shim | `sw` | Ergonomic short CLI shim installed beside `somewhere` (if another tool shadows `sw` on `$PATH`, add `alias sw=somewhere` or call `somewhere`) |
| Host daemon | `swd` | Local Rust daemon serving the durable operation journal, Views, MCP export, and provider instances |
| Host settings | `~/.config/somewhere/config.toml` | Machine-local provider instances, defaults, and host preferences |
| Project settings | `<repo>/somewhere.toml` | Committable, org-neutral project workspace definition |
| Agent hints | `<repo>/.somewhere/agent-hints.md` | Committable repo-specific quirks surfaced automatically by `workspace.capsule.v1` |
| Offload manifest | `<repo>/.somewhere/workloads.yaml` | Declarative local/remote build and test offload profiles (`sw offload run <workload>`) |
| Environment overrides | `SOMEWHERE_*` | Runtime environment variable overrides (e.g. `SOMEWHERE_CONTEXT`, `SOMEWHERE_PROVIDER`, `SOMEWHERE_BACKEND`) |
| Wire error codes | `SW_*` | Stable structured reason codes returned on daemon and MCP wire responses (e.g. `SW_BUDGET_EXCEEDED`, `SW_BUDGET_EMPTY`) |

Run `sw --help` for installed commands and `sw config explain KEY` for a setting's source, scope, and application timing. Keep credentials in private ignored files or 1Password, never in `somewhere.toml` or `~/.config/somewhere/config.toml`.

## Agent & workspace surfaces

Coding agents connect over MCP (`somewhere mcp serve --profile coding`) or the CLI (`sw fs ...`) to read, outline, search, batch-evaluate, atomically patch+verify, and run parallel commands inside running machines via the typed `workspace.*` capabilities without shell quoting overhead.

Somewhere bundles 11 Agent Skills generated from `swd`'s Describe View: `sw-workspace`, `sw-machines`, `sw-claims`, `sw-work`, `sw-compute`, `sw-ingress`, `sw-secrets`, `sw-vpn`, `sw-accounts`, `sw-daemon`, and `sw-agent`. Run `sw skills list` to inspect them. Guest guidance ships inside the CLI (`clients/assets/provision/guest/guest-AGENTS.md`) and is synced into running guests with `sw machine sync-docs <machine>`.

## Documentation

The [documentation index](docs/README.md) covers the CLI, machine setup, and agent workflows. The [architecture index](docs/architecture/README.md) covers the kernel, client interfaces, and SDKs. Maintainers work on proposals, plans, and ideas in the private [Somewhere planning index](https://github.com/fairly-certain/fairly-certain-internal/tree/main/products/somewhere).

See the [contribution terms](CONTRIBUTING.md), [security policy](SECURITY.md), and [trademark guidance](TRADEMARKS.md).

## Repository development

The root Rust workspace holds the daemon (`daemon/swd`), kernel (`core/`), compute and network providers (`providers/`), domain families (`families/`), client core (`clients/core`), the multicall CLI (`clients/cli-*` with shared assets in `clients/assets/`), and static musl guest daemon (`guest/sw-guestd`). Go modules live in `runtime` and `tools`. The [Pi Roam plugin](clients/pi-roam/README.md) lives in `clients/pi-roam`.

```sh
make hooks
make check
make smoke
make doc-links spellcheck
```

Use `make smoke` for every change, `make targeted` at the end of a feature, and `make pre-push` for the full deterministic Linux CI gate at a milestone cut. To test an unreleased build locally, run `make install-local` (or `make dev-install`). See [contributing](docs/contributing/README.md) for commit policy, worktree lanes, and verification rules.

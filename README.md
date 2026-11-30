# Somewhere (`sw`)

**Somewhere** (by FairlyCertain, `v0.1.0`, Apache-2.0 — `github.com/fairly-certain/somewhere`) runs durable, local-first and cloud-elastic isolated work environments for developers and coding agents.

Every environment is coordinated by **`swd`**, a single local Rust daemon built around six kernel nouns (`Operation`, `Intent`, `Generation`, `Lease`, `Decision`, `View`), durable SQLite WAL state, reactive Views, and typed capabilities shared across the Pure UI CLI (`somewhere` / `sw`), stdio MCP server (`somewhere mcp serve`), Web dashboard, and Desktop client. Compute providers supply local and remote machines (Apple container on Apple silicon, Firecracker on Linux, Docker, and external cloud sandboxes over `@somewhere/provider-sdk`); domain families and optional external Bundle Protocol 2 packs supply project workflows without baking organisation-specific assumptions into the platform.

Read the [documentation index](docs/README.md) for task guides, the [development reference](docs/somewhere-development-reference.md) for recurring commands, [clients/cli/README.md](clients/cli/README.md) for CLI architecture, and [evals/README.md](evals/README.md) for the agent evaluation suite. Agents start with [AGENTS.md](AGENTS.md).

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

On Linux, Docker needs a configured instance, a digest-pinned workspace image and working Bubblewrap confinement. See [local Docker setup](docs/machines/linux-host.md#local-docker).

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

Somewhere bundles Agent Skills generated from `swd`'s Describe View: `sw-workspace`, `sw-machines`, `sw-claims`, `sw-work`, `sw-compute`, `sw-vpn`, `sw-accounts`, `sw-daemon`, and `sw-agent`. Run `sw skills list` to inspect them. Guest guidance ships inside the CLI (`clients/cli/pkg/assets/provision/guest/guest-AGENTS.md`) and is synced into running guests with `sw machine sync-docs <machine>`.

## Choose a guide

| Task | Guide |
| --- | --- |
| Full documentation index | [Documentation index](docs/README.md) |
| Short answers & check tiers | [Development reference](docs/somewhere-development-reference.md) |
| Providers, base disks, and machine access | [Apple container](docs/machines/apple-container.md), [Linux host](docs/machines/linux-host.md), [Firecracker](docs/machines/somewhere-firecracker-backend.md), [Remote providers](docs/machines/remote-providers.md) |
| Execution, guest files, and scripts | [CLI overview](docs/cli/README.md), [exec & `sw fs`](docs/cli/exec.md), [run](docs/cli/run.md), [open](docs/cli/open.md), [config](docs/cli/config.md) |
| Fleet, dashboard, and operations | [Dashboard](docs/cli/dashboard.md), [host operations](docs/machines/operations.md) |
| Work VPN and local email capture | [VPN gateway](docs/vpn/work-vpn-gateway.md), [Mailpit](docs/development/mailpit.md) |
| Repository architecture and checks | [CLI architecture](clients/cli/README.md), [contributing](docs/contributing/README.md), [gates](docs/contributing/gates.md) |
| Agent evaluation suite | [Eval suite](evals/README.md) |
| Core architecture | [Kernel](docs/proposals/forge/core-platform/kernel.md) |
| Clients and shared API | [Client core](clients/core/README.md), [contract](contract/README.md) |

## Repository development

The root Rust workspace holds the daemon (`daemon/swd`), kernel (`core/`), compute and network providers (`providers/`), domain families (`families/`), client core (`clients/core`), and static musl guest daemon (`guest/sw-guestd`). Go modules live in `clients/cli`, `runtime`, and `tools`.

```sh
make hooks
make check
make smoke
make doc-links spellcheck
```

Use `make smoke` for every change, `make targeted` at the end of a feature, and `make pre-push` for the full deterministic Linux CI gate at a milestone cut. To test an unreleased build locally, run `make install-local` (or `make dev-install`). See [contributing](docs/contributing/README.md) for commit policy, worktree lanes, and verification rules.

# Somewhere CLI

`somewhere` (and its ergonomic interactive shim `sw`) is a thin Go client over `swd`'s Views and Intents (`clients/cli/cmd/somewhere`, `clients/cli/cmd/sw`; see [CLI architecture](../../clients/cli/README.md)). Read the guide matching your task, or return to the [documentation index](../README.md).

## Guest execution, files and workspaces

- [Command execution and guest filesystem (`sw exec`, `sw fs`, `sw machine cp`)](exec.md)
- [Package-script runner (`sw run`)](run.md)
- [Repository launcher (`sw open`)](open.md)

## Fleet, blueprints and providers

- [Fleet summary and TUI dashboard (`sw fleet`, `sw dashboard`)](dashboard.md)
- [Remote providers, URLs, port forwarding and benchmarks (`sw provider`, `sw env`, `sw machine url|forward|wait`)](../machines/remote-providers.md)
- Declarative TypeScript blueprints (`somewhere.env.ts`, `blueprints/starter.env.ts`, `blueprints/starter-vite.env.ts`, `blueprints/somewhere-dev.env.ts`): run `sw env diff [blueprint]`, `sw env up [blueprint]` and `sw env down [blueprint]` (`--provider`, `--machine`).

## Configuration and host updates

- [Somewhere configuration (`sw config show|explain`)](config.md)
- Host release updates (`sw update`):
  - Check or apply verified releases over HTTPS (no `gh` CLI required): `sw update --check [--channel stable|beta|canary]`, `sw update [--channel canary] [--apply-daemon]`.
  - Background staging and drain-safe apply: `sw update --stage-only`, `--wait-for-drain` (auto-resumes when `SW_GENERATION_PINNED` Operations settle), `--if-idle` (defers while an interactive session or VPN sign-in is active). `--expect-manifest-digest sha256:<hex>` refuses any release whose canonical manifest digest differs before anything changes, and `--staged <releases/dir>` activates a release already committed there without downloading it again (what `swd`'s live convergence runs after its step returns).
  - Local dev install: `make dev-install` (stages `dist/` and runs `sw update --from dist --apply-daemon`).
  - Privileged helpers: skipped automatically when `binary_sha256` is unchanged; run `sudo sw update finalize-privileged` when prompted.

## Daemon Views, MCP and VPN

- [Agent tools, MCP export and facts/diagnosis (`somewhere mcp`, `sw skills`, `sw machine facts|diagnose`)](../agents/agent-tools.md)
- [Work VPN, multi-VPN profiles and synthetic address pool (`sw vpn`)](../vpn/work-vpn-gateway.md)

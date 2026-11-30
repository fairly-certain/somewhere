# Somewhere documentation

Read the guide for your task. [AGENTS.md](../AGENTS.md) holds repository rules.
The [development reference](somewhere-development-reference.md) gives short answers and routes to authoritative procedures.

## Current workflows

| Task | Start here |
| --- | --- |
| Install Somewhere and start a machine | [README](../README.md), [host operations](machines/operations.md) |
| Mac machine lifecycle | [Apple container](machines/apple-container.md) |
| Linux hosts and providers | [Host setup](machines/linux-host.md), [Linux workbench](machines/linux-dev-experience.md), [Firecracker](machines/somewhere-firecracker-backend.md), [Remote providers](machines/remote-providers.md) |
| Declarative blueprints and provider SDKs | [CLI & `sw env`](cli/README.md), [TypeScript provider SDK](../sdk/ts/provider-sdk/GUIDE.md), [Rust provider SDK](../sdk/rust/GUIDE.md) |
| Repository launcher, guest files and execution | [Open](cli/open.md), [exec & `sw fs`](cli/exec.md), [run](cli/run.md) |
| Configuration and updates | [Settings and discovery](cli/config.md), [CLI & release channels (`sw update`)](cli/README.md#configuration-and-host-updates) |
| Guest work and browser checks | [Guest brief](../clients/cli/pkg/assets/provision/guest/guest-AGENTS.md), [task guides](guest) |
| Local email capture | [Mailpit](development/mailpit.md) |
| Work VPN and multi-VPN | [Gateway operations](vpn/work-vpn-gateway.md), [VPN index](vpn/README.md) |
| Fleet, processes and resources | [Dashboard](cli/dashboard.md), [host operations](machines/operations.md) |
| Linux base code, data age and rollback | [Base refresh](machines/base-refresh.md), [host Git mirrors](machines/git-mirror.md), [host artefact cache](machines/artifact-cache.md) |
| Guest provisioning phases, toolchain pins and the host slice cache | [Provisioning](machines/provisioning.md) |
| Agent tools and authentication | [Tools](agents/agent-tools.md), [authentication](agents/agent-auth.md) |
| Somewhere development | [Architecture](../clients/cli/README.md), [contributing](contributing/README.md), [gates](contributing/gates.md), [runners](contributing/github-actions-runner.md), [releases](contributing/releases.md) |
| Clients and API | [Somewhere Desktop (Rune)](https://github.com/fairly-certain/somewhere-desktop), [Client core](../clients/core/README.md), [contract](../contract/README.md) |

## Architecture and verification

- [Runtime capability map](runtime/README.md) groups Linux runtime workflows.
- [Core architecture](proposals/forge/core-platform/kernel.md) describes the kernel.
- [Contract](../contract/README.md) documents the public interfaces and fixtures.
- [Checks and gates](contributing/gates.md) describes verification for contributors.

## Maintaining the docs

This index covers the public product, its current workflows, and its engineering reference.
Maintainers use the private [Somewhere planning repository](https://github.com/fairly-certain/somewhere-internal)
for proposals, plans, ideas, and internal verification evidence.
See [documentation maintenance](contributing/documentation.md) for where to make an edit.

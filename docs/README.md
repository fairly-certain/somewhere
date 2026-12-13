# Somewhere documentation

Start with the [quickstart](../README.md#quickstart) to install Somewhere and run a test in your first workspace. Use these guides for the current product and its source tree.

## Use Somewhere

| Task | Guide |
| --- | --- |
| Run commands, work with files, or open a checkout | [CLI guide](cli/README.md) |
| Configure a project or host, or update your installation | [Configuration](cli/config.md), [updates](cli/README.md#configuration-and-host-updates) |
| Set up MCP, agent logins, or a worker in a guest | [Coding agents](agents/README.md) |
| Work inside a guest | [Installed guest brief](../clients/cli/pkg/assets/provision/guest/guest-AGENTS.md), [guest task guides](guest) |
| Capture development email | [Mailpit](development/mailpit.md) |

## Operate machines and providers

| Task | Guide |
| --- | --- |
| Choose a provider and set up a host | [Machines and providers](machines/README.md) |
| Diagnose stuck processes or inspect the fleet | [Host operations](machines/operations.md), [fleet and dashboard](cli/dashboard.md) |
| Configure a remote provider or share a preview | [Remote providers](machines/remote-providers.md) |
| Refresh a base or troubleshoot provisioning | [Base refresh](machines/base-refresh.md), [provisioning](machines/provisioning.md) |
| Inspect Firecracker storage, networking, or recovery | [Linux runtime reference](runtime/README.md) |
| Set up or operate the work VPN | [Work VPN](vpn/README.md) |

## Build and contribute

- [Contributing](contributing/README.md) covers local development, worktrees, and checks. The [development reference](somewhere-development-reference.md) gives short answers for common tasks.
- [Architecture and interfaces](architecture/README.md) covers the kernel, runtime, CLI, clients, and SDKs.
- [Verification](contributing/gates.md), [agent evaluations](../evals/README.md), and [releases](contributing/releases.md) cover how we test and ship Somewhere.
- [Documentation maintenance](contributing/documentation.md) explains where to edit guides, generated material, and shipped assets. [AGENTS.md](../AGENTS.md) holds repository rules.

## Proposals, plans and ideas

Maintainers edit these in the private [Somewhere planning index](https://github.com/fairly-certain/fairly-certain-internal/tree/main/products/somewhere), which also holds internal reviews and qualification evidence.

# Architecture and interfaces

Start with the subsystem you need to understand. For commands and host procedures, see the [documentation index](../README.md).

| Area | Reference |
| --- | --- |
| Daemon state and operations | [Kernel](../proposals/forge/core-platform/kernel.md), [Rust workspace and boundaries](../proposals/forge/core-platform/rust-workspace.md) |
| Capabilities, placement and extensions | [Capability extensions](../proposals/forge/core-platform/capabilities.md), [facts and offers](../proposals/forge/core-platform/facts-and-offers.md), [Views, tickets and the workbench](../proposals/forge/core-platform/edges.md) |
| Machine state and recovery | [Checkpoints, grants and pools](../proposals/forge/core-platform/checkpoints-grants-pools.md), [Linux runtime](../runtime/README.md), [runtime manager](../../runtime/internal/machined/README.md), [guest daemon](../../guest/sw-guestd/README.md) |
| CLI, clients and wire interfaces | [CLI](../../clients/cli/README.md), [client core](../../clients/core/README.md), [contract](../../contract/README.md), [Desktop](https://github.com/fairly-certain/somewhere-desktop) |
| Provider development | [TypeScript SDK](../../sdk/ts/provider-sdk/GUIDE.md), [Rust SDK](../../sdk/rust/GUIDE.md), [external provider kinds](../proposals/forge/core-platform/provider-kinds-k3.md), [signed bundles and confinement](../proposals/forge/core-platform/provider-kinds-k4.md) |
| Verification and outstanding findings | [Checks and gates](../contributing/gates.md), [state models](../../spec/README.md), [scenarios](../proposals/forge/core-platform/scenarios.md), [findings](../proposals/forge/core-platform/findings.md) |

Several public design records and verification inputs retain their original paths under `docs/proposals/forge/core-platform`. The private [planning index](https://github.com/fairly-certain/somewhere-internal) is the place to edit future proposals, delivery plans, and ideas.

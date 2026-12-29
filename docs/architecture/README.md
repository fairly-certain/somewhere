# Architecture and interfaces

Start with the subsystem you need to understand. For commands and host procedures, see the [documentation index](../README.md).

| Area | Reference |
| --- | --- |
| Daemon state and operations | [Kernel](../proposals/forge/core-platform/kernel.md), [Rust workspace and boundaries](../proposals/forge/core-platform/rust-workspace.md) |
| Capabilities, placement and extensions | [Capability extensions](../proposals/forge/core-platform/capabilities.md), [facts and offers](../proposals/forge/core-platform/facts-and-offers.md), [Views, tickets and the workbench](../proposals/forge/core-platform/edges.md) |
| Durable state and test evidence | [Store history](../proposals/forge/core-platform/durability/store-history.md), [ownership and reconciliation](../proposals/forge/core-platform/durability/ownership-and-reconciliation.md), [Docker implementation record](../proposals/forge/core-platform/durability/docker-kind.md) |
| Machine state and recovery | [Checkpoints, grants and pools](../proposals/forge/core-platform/checkpoints-grants-pools.md), [Linux runtime](../runtime/README.md), [runtime manager](../../runtime/crates/machined/src/main.rs), [guest daemon](../../guest/sw-guestd/README.md) |
| CLI, clients and wire interfaces | [CLI](../../clients/cli-bin/src/main.rs), [client core](../../clients/core/README.md), [contract](../../contract/README.md), [Desktop](https://github.com/fairly-certain/somewhere-desktop) |
| Provider development | [TypeScript SDK](../../sdk/ts/provider-sdk/GUIDE.md), [Rust SDK](../../sdk/rust/GUIDE.md), [bundle execution](../proposals/forge/core-platform/provider-kinds-k2.md), [provider conformance](../proposals/forge/core-platform/provider-kinds-k3.md), [signed bundles and confinement](../proposals/forge/core-platform/provider-kinds-k4.md) |
| Provider evaluation | [Rust provider evaluation task](../../sdk/rust/eval/prompt.md), [test-cloud API](../../tools/cmd/sw-testcloud/API.md) |
| Experimental provider | [Browser unkernel](../../providers/compute/browser-unkernel/README.md) |
| Verification and outstanding findings | [Checks and gates](../contributing/gates.md), [state models](../../spec/README.md), [structural lint](../../lint/ast-grep/README.md), [scenarios](../proposals/forge/core-platform/scenarios.md), [findings](../proposals/forge/core-platform/findings.md) |

Several public design records and verification inputs retain their original paths under `docs/proposals/forge/core-platform`. The private [planning index](https://github.com/fairly-certain/fairly-certain-internal/tree/main/products/somewhere) is the place to edit future proposals, delivery plans, and ideas.

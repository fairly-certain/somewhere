# Somewhere API contract

[`openapi.yaml`](openapi.yaml) defines the HTTP paths, payloads, errors, and version for Somewhere clients. Use it when writing a client or changing a wire type. See the [CLI guide](../docs/cli/README.md) for user commands and the [architecture index](../docs/architecture/README.md) for the components behind the API.

## Where requests go

| Interface | Owner |
| --- | --- |
| Kernel Intents, Operations, journal, Views, schemas and placement | [`swd` transport](../daemon/transport/src/server.rs), with [routes generated from OpenAPI](../daemon/transport/src/routes.rs) |
| Daemon-to-daemon replication | [Federation](../daemon/federation), using the `peers` paths in the schema and the enrolled peer identity |
| Work VPN status and connect or disconnect requests | [Work VPN gateway](../docs/vpn/work-vpn-gateway.md), which serves paired devices over HTTPS |
| Native app session, local receipts and reconnects | [Client core](../clients/core/README.md), which uses the daemon API |

## Kernel operations

The local socket uses the [peer-credential guard](../daemon/transport/src/guard.rs). A local request needs `X-Sw-API: 1` and no `Origin` header. The daemon derives local caller identity from the operating system. Follow the [kernel reference](../docs/proposals/forge/core-platform/kernel.md) for how Intents, Operations and Views fit together.

Use a durable Intent key when submitting work. Look up the key or Operation to reconcile a lost reply. Follow an Operation's journal or the feed using its cursor. When a subscriber falls behind, the [transport](../daemon/transport/src/stream.rs) can send a `resnapshot` event carrying a View, cursor and budget. Use that information to obtain a fresh snapshot and resume.

For VPN connect requests, pass the code in the request body or via CLI stdin. An attempt ID binds an answer to the corresponding code request. See the [VPN runbook](../docs/vpn/work-vpn-gateway.md) for device pairing and controller operations.

## Changing the contract

1. Update `openapi.yaml`. Keep OpenAPI 3.0 and use `format: int64` for counters that require the full range. Quote YAML keys such as `on`, `off`, `yes`, and `no`.
2. Run `make contract` to regenerate the [Go types and VPN server](../clients/cli/pkg/contract) and update the [JSON samples](samples). Run `cargo run --locked -p sw-contract-gen` to regenerate the [Rust wire types](../core/contract/src/generated.rs) and daemon routes.
3. Run `make contract-check rust-contract-check compat-check`. Review the generated diff, fixtures, and compatibility cases. The [kernel design fixtures](../docs/proposals/forge/core-platform/fixtures/README.md) and [version-skew fixtures](compat) cover different parts of the contract.

Adding an optional field can preserve compatibility. Changes to path or field semantics and new enum cases require a version review and coordinated updates to the schema, generators, and tests. The compatibility fixtures show what existing readers can decode. Check the relevant client and daemon negotiation when changing which versions can talk to each other.

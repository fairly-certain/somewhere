# Rust workspace reference

The root [Cargo workspace](../../../../Cargo.toml) lists the current crates and shared dependencies. The [toolchain file](../../../../rust-toolchain.toml) selects the Rust version. Use the [architecture index](../../../architecture/README.md) to find a component's responsibilities and interfaces.

## The rules the boundary check enforces

[`boundary.toml`](../../../../boundary.toml) lists the permitted workspace dependencies and the crates that must stay runtime-free. Providers sit below the daemon and families. Families use the shared composition interfaces and capability names to collaborate without taking dependencies on one another. The [boundary suite](../../../../testing/boundary) enforces these rules and any additional constraints documented in the configuration.

## The public API listings

The boundary suite checks the [recorded public APIs](../../../../testing/boundary/api). For a planned interface change, review the signature diff against the crate's consumers. The [HTTP contract](../../../../contract/README.md) separately covers generated wire types, routes, and version compatibility.

## How the types carry the kernel’s rules

The [kernel](kernel.md) owns Operation records, Intent admission, and the durable state machine. [`core/kernel-types`](../../../../core/kernel-types) holds shared vocabulary and declarations. [`core/driver`](../../../../core/driver) runs kernel work and coordinates effects. [`core/store`](../../../../core/store) owns durable storage. The composition root in [`daemon/swd`](../../../../daemon/swd) wires families, providers, and transports together.

## The gates

Use `make rust-boundary` for workspace edges and API listings. Run the relevant [Rust checks](../../../somewhere-development-reference.md#rust-components) for changes to a crate. The [gates guide](../../../contributing/gates.md) explains when to run the broader kernel and daemon verification.

The completed [R1 implementation design](https://github.com/fairly-certain/somewhere/blob/d693574ca9d0dca63acd3b2e4bf5850e908a5bbd/docs/proposals/forge/core-platform/rust-workspace.md) is in Git history.

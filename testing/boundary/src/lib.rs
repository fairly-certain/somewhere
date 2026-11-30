//! The workspace dependency check (rust-workspace.md, "The rules the boundary check
//! enforces"). The check is the test in `tests/boundary.rs`: it reads `cargo metadata`, the
//! member manifests and `boundary.toml` at the repository root, and fails on any rule broken.
//! The crate links into nothing, so it has no library code and no normal dependencies.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

//! Forge guest control protocol (provisioning-on-verbs.md, decision 1): one definition
//! shared by the guest agent (`sw-guestd`) and the Firecracker provider kind
//! (`forge-provider-firecracker`).
//!
//! Version 1 is one request per connection: `ping`, or `exec` with its streams. Version 2
//! ([`v2`]) opens one persistent connection that multiplexes typed workspace calls
//! ([`wire`]: `fs.read`, `fs.patch`, `fs.search`, `fs.stat`, `fs.list`, `exec.warm`), and
//! [`mux`] is its host client.
//!
//! Pure standard library with zero external dependencies and no async runtime, so
//! `sw-guestd` stays a minimal static musl binary while `forge-provider-firecracker`
//! speaks the protocol directly over `sw-machined`'s Unix socket.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod b64;
#[cfg(unix)]
pub mod client;
pub mod frame;
#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz;
#[cfg(unix)]
pub mod interactive;
pub mod json;
pub mod jsonw;
#[cfg(unix)]
pub mod mux;
pub mod request;
pub mod sha256;
pub mod v2;
pub mod wire;

/// Guest control protocol version 1.
pub const PROTOCOL_VERSION: i64 = 1;
/// Guest control protocol version 2: multiplexed workspace calls over one connection.
pub const PROTOCOL_VERSION_V2: i64 = 2;

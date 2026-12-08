//! Opt-in sovereign `iroh 1.6.0` carrier for `swd` (`W4-03`, Track E).
//!
//! Constructed strictly from `iroh::endpoint::Builder::empty()` (never `presets::N0`),
//! preferring hybrid PQ `X25519MLKEM768` key exchange (`aws-lc-rs`, zero `ring`), rejecting
//! TLS 1.2 and 0-RTT early data, and splitting ALPNs cleanly across `sw-hello/1`,
//! `sw-peers/1`, and `sw-client/1`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

/// ALPN for unenrolled daemon discovery and `sw daemon enroll --peer` (`Standing::Revoked` refused).
pub const ALPN_SW_HELLO_V1: &[u8] = b"sw-hello/1";

/// ALPN for enrolled daemon-to-daemon federation and bounded QUIC peer tunnels (`MAX_INGRESS_HOPS = 1`).
pub const ALPN_SW_PEERS_V1: &[u8] = b"sw-peers/1";

/// ALPN for enrolled remote/mobile client devices (`ClientDeviceStore` -> `remote_client_app`).
pub const ALPN_SW_CLIENT_V1: &[u8] = b"sw-client/1";

//! Async sovereign `iroh 1.6.0` WAN bridge for `somewhere-mobile` (`W4-04`, Track F).
//!
//! Sits outside `[runtime_free]`, constructs endpoints strictly from `Builder::empty()` with
//! `X25519MLKEM768` preferred on `aws-lc-rs` (zero `ring`, zero `fast-apple-datapath` on
//! iOS/App Store), dials `ALPN = b"sw-client/1"`, and bridges into `sw-client-core`'s
//! synchronous [`sw_client_core::transport::StreamConnector`].
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

/// ALPN for enrolled remote/mobile client devices talking to `swd`.
pub const ALPN_SW_CLIENT_V1: &[u8] = b"sw-client/1";

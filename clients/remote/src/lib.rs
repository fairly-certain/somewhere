//! Async sovereign `iroh 1.6.0` WAN bridge for `somewhere-mobile` (`W4-04`, Track F).
//!
//! Sits outside `[runtime_free]`, constructs endpoints strictly from `Builder::empty()` with
//! `X25519MLKEM768` preferred on `aws-lc-rs` (zero `ring`, zero `fast-apple-datapath` on
//! iOS/App Store), dials `ALPN = b"sw-client/1"`, and bridges into `sw-client-core`'s
//! synchronous [`sw_client_core::transport::StreamConnector`].
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

// Compile-time App Store / iOS safety guard: `fast-apple-datapath` uses private Apple APIs
// (`sendmsg_x` / `recvmsg_x`) that must never be linked into iOS or App Store builds.
#[allow(unexpected_cfgs)]
mod app_store_guard {
    #[cfg(all(
        any(target_os = "ios", somewhere_app_store),
        feature = "fast-apple-datapath"
    ))]
    compile_error!(
        "sw-client-remote must never enable fast-apple-datapath on iOS or App Store builds"
    );
}

uniffi::setup_scaffolding!();

pub mod config;
pub mod connector;
pub(crate) mod dial;
pub mod direct;
pub mod endpoint;
pub mod failover;
pub mod ffi;
mod ffi_types;
pub mod hosts;
pub mod lifecycle;
pub mod tailnet_bind;
#[cfg(unix)]
pub mod unix_bridge;

use iroh::endpoint::VarInt;

pub use config::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_KEEP_ALIVE_INTERVAL, DEFAULT_MAX_CONCURRENT_BIDI_STREAMS,
    RemoteClientConfig, RemoteError, RemoteRelayPolicy, build_mobile_endpoint, is_public_n0_domain,
    pq_crypto_provider,
};
pub use connector::{IrohClientStream, IrohStreamConnector};
pub use direct::{DirectHttpsConfig, DirectHttpsConnector, DirectHttpsStream, DirectTcpConnector};
pub use endpoint::IrohClientBridge;
pub use ffi::{
    HardwareP256SignerFfi, RelayDescriptorFfi, RemoteFfiError, RemoteSomewhereController,
};
pub use iroh::{EndpointAddr, EndpointId, RelayUrl, SecretKey};
pub use lifecycle::{DEFAULT_NETWORK_CHANGE_DEBOUNCE, MobileLifecycleHandle, MobileNetworkEvent};
pub use tailnet_bind::TailnetBinding;
#[cfg(unix)]
pub use unix_bridge::UnixSocketRemoteBridge;

/// ALPN for enrolled remote/mobile client devices talking to `swd`.
pub const ALPN_SW_CLIENT_V1: &[u8] = b"sw-client/1";

/// Application error code for unauthorized client connections.
pub const APP_ERR_UNAUTHORIZED: VarInt = VarInt::from_u32(403);

/// Application error code for revoked mobile/remote client devices.
pub const APP_ERR_REVOKED: VarInt = VarInt::from_u32(4031);

/// Application error code for rejected 0-RTT early-data streams.
pub const APP_ERR_ZERO_RTT_REJECTED: VarInt = VarInt::from_u32(425);

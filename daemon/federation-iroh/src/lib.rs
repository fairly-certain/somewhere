//! Opt-in sovereign `iroh 1.6.0` carrier for `swd` (`W4-03`, Track E).
//!
//! Constructed strictly from `iroh::endpoint::Builder::empty()` (never `presets::N0`),
//! preferring hybrid PQ `X25519MLKEM768` key exchange (`aws-lc-rs`, zero `ring`), rejecting
//! TLS 1.2 and 0-RTT early data (`0-RTT disabled`), and splitting ALPNs cleanly across
//! `sw-hello/1`, `sw-peers/1`, and `sw-client/1`.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod auth;
pub mod carrier;
pub mod client;
pub mod endpoint;
mod io;
pub mod p256_client;
pub mod registry;
pub mod router;
pub mod transfer;
pub mod tunnel;

use iroh::EndpointId;
use iroh::endpoint::VarInt;

pub use auth::{
    AuthRefusal, CarrierAuthorizer, OWNER_GRANT_TAG_PREFIX, PeerOwnerGrants,
    SW_PEER_OWNER_GRANT_REQUIRED,
};
pub use carrier::{CarrierOptions, IrohCarrier};
pub use client::{ClientStreamError, QuicHttpStream, open_http_stream, send_http_request};
pub use endpoint::{
    DEFAULT_KEEP_ALIVE_INTERVAL, DEFAULT_MAX_CONCURRENT_BIDI_STREAMS, EndpointConfigError,
    IrohRelayPolicy, SovereignEndpointConfig, build_sovereign_endpoint, is_public_n0_domain,
    load_or_create_secret_key, pq_crypto_provider,
};
pub use io::QuicBiStream;
pub use iroh::SecretKey;
pub use p256_client::P256ClientMode;
pub use registry::{ConnectionRegistry, ConnectionSubject};
pub use router::IrohCarrierRouter;
pub use transfer::IrohPeerTransferTransport;
pub use tunnel::{
    DEFAULT_MAX_STREAMS_PER_PEER, MAX_TUNNEL_HEADER_BYTES, PeerStreamQuotas, QuicTunnelRequest,
    QuicTunnelResponse, TUNNEL_STREAM_MAGIC, TunnelClientError, open_quic_tunnel,
};

/// ALPN for unenrolled daemon discovery and `sw daemon enroll --peer` (`Standing::Revoked` refused).
pub const ALPN_SW_HELLO_V1: &[u8] = b"sw-hello/1";

/// ALPN for enrolled daemon-to-daemon federation and bounded QUIC peer tunnels (`MAX_INGRESS_HOPS = 1`).
pub const ALPN_SW_PEERS_V1: &[u8] = b"sw-peers/1";

/// ALPN for enrolled remote/mobile client devices (`ClientDeviceStore` -> `remote_client_app`).
pub const ALPN_SW_CLIENT_V1: &[u8] = b"sw-client/1";

/// All three Somewhere `iroh` carrier ALPNs.
pub const ALL_ALPNS: &[&[u8]] = &[ALPN_SW_HELLO_V1, ALPN_SW_PEERS_V1, ALPN_SW_CLIENT_V1];

/// Canonical carrier scheme identifier used in [`sw_federation::PeerEvidence::Carrier`] and
/// [`sw_transport::RemoteClientEvidence`].
pub const IROH_CARRIER: &str = "iroh";

/// Application error code for unauthorized peer or client connections.
pub const APP_ERR_UNAUTHORIZED: VarInt = VarInt::from_u32(403);

/// Application error code for revoked peer daemons or client devices.
pub const APP_ERR_REVOKED: VarInt = VarInt::from_u32(4031);

/// Application error code for rejected 0-RTT early-data streams.
pub const APP_ERR_ZERO_RTT_REJECTED: VarInt = VarInt::from_u32(425);

/// Application error code for per-peer concurrent stream quota exhaustion.
pub const APP_ERR_QUOTA_EXCEEDED: VarInt = VarInt::from_u32(429);

/// Application error code for malformed framing or unsupported ALPNs.
pub const APP_ERR_PROTOCOL: VarInt = VarInt::from_u32(400);

/// Formats `id` as the canonical namespaced `Peer.node` identifier (`iroh:<endpoint_id>`).
#[must_use]
pub fn iroh_node_id(id: EndpointId) -> String {
    format!("{IROH_CARRIER}:{id}")
}

/// Formats `id` as the canonical client device key (`iroh:<endpoint_id>`).
#[must_use]
pub fn iroh_device_key(id: EndpointId) -> String {
    format!("{IROH_CARRIER}:{id}")
}

/// Parses an [`EndpointId`] from either `iroh:<endpoint_id>` or a bare `<endpoint_id>` string.
#[must_use]
pub fn iroh_endpoint_from_key(raw: &str) -> Option<EndpointId> {
    let trimmed = raw.trim();
    let key = trimmed.strip_prefix("iroh:").unwrap_or(trimmed);
    key.parse().ok()
}

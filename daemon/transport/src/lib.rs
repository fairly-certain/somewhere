//! The contract's kernel routes over the Unix socket (rust-r2.md, "forge-transport").
//!
//! - [`routes`] is generated from `contract/openapi.yaml` by `forge-contract-gen`: one
//!   method of the [`Api`] trait per operation tagged `kernel`, with its typed path, query,
//!   headers, body and responses, and [`routes::router`]. A contract path with no handler
//!   does not compile, and `make rust-contract-check` fails when the file is stale.
//!   [`peer_routes`] is the same for the operations tagged `peers`, which the federation
//!   serves on the tailnet listener.
//! - [`guard`] reads the peer's credentials from the socket through `axum`'s connect-info
//!   and refuses a peer of another user, a missing `X-Sw-API` header or an `Origin`
//!   before any handler runs. The principal is the person the socket's owner is; nothing in
//!   a request names it.
//! - [`errors`] maps a refusal onto the contract's `ErrorResponse` and its HTTP status.
//! - [`mapping`] turns the kernel's records into the contract's types and back.
//! - [`stream`] serves the event streams as server-sent events from one ring of encoded
//!   frames, with a bucket per subscriber and resnapshots, and [`output`] the raw output
//!   channel as newline-delimited frames.
//! - [`Transport`] implements the routes over core's [`Daemon`](sw_core::Daemon), and
//!   [`serve`] runs them on a listener.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod acp;
pub mod client_devices;
pub mod context;
mod context_policy;
mod devices;
mod devices_auth;
mod devices_pifs;
mod devices_replace;
pub mod devices_seat;
mod emulators;
pub mod errors;
pub mod export;
pub mod extract;
mod fast;
#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz;
pub mod guard;
mod host_tailscale;
pub mod issues;
pub mod mapping;
pub mod mcp;
mod offload_artifacts;
pub mod output;
pub mod peer_routes;
mod preview;
pub mod remote_client;
pub mod routes;
pub mod schedule_readiness;
pub mod seat_crypto;
pub mod seat_wire;
mod server;
mod server_ops;
pub mod stream;
pub mod stream_metrics;
mod stream_remote;
pub mod terminal;
mod transfer_copy;
pub mod ui;
pub mod views;
mod views_args;
mod views_context;

pub use client_devices::{ClientDevices, EnrollClientDeviceRequest, EnrolledClientDevice};
pub use context::{AllowedContexts, CONTEXT_HEADER, ExplicitContext};
pub use devices::{
    DEVICES_STATUS_VIEW, DIAGNOSTIC_DELEGATION_CEILINGS, DeviceSeats, HEADER_DEVICE_SCOPE,
    SCOPE_DIAGNOSTICS_READ, ScreenPifsCapabilities, ScreenStartParams,
    ScreenVideoChromaCapabilities, SeatAttachment, is_diagnostic_delegation_ceiling,
    is_usable_link_local_v4, parse_viewer_link_local_ipv4,
};
pub use devices_replace::{SCREEN_REPLACE_PATH, ScreenReplaceParams};
pub use devices_seat::seat_redeem_app;
pub use emulators::ForwardBindings;
pub use fast::{FastAnswer, FastCall, FastReads};
pub use guard::{Caller, Connection, Owner, Peer, RemoteClient};
pub use host_tailscale::HostTailscale;
pub use preview::{PreviewUrlAnswer, PreviewUrls};
pub use remote_client::{
    RemoteClientEvidence, RemoteLocalAddr, remote_client_app, serve_remote_tcp,
};
pub use routes::{Api, ROUTES};
pub use server::{Fleet, Readiness, Transport, VIEWS, app, heartbeat_at, serve};
pub use stream::StreamConfig;
pub use stream_metrics::{LoadMetrics, MAX_LAG_BYTES, StreamMetrics};
pub use terminal::{TerminalHost, TerminalStream};
pub use transfer_copy::{TransferCopy, TransferCopyRequest, TransferCopyResponse};
pub use ui::{UI_TOKEN_HEADER, ui_app};
pub use views::{ContextBoundaryPolicy, ContextViewPolicy};

//! Axum Unix-socket daemon server, peer-credential guard, supervisor loop,
//! and all 42 v1 route groups for `sw-machined`.
#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests use host clock, temp files, and subprocesses directly"
    )
)]

pub mod error;
pub mod middleware;
pub mod routes;
pub mod service;
pub mod state;

pub use error::{ServerError, ServerResult};
pub use middleware::PeerUid;
pub use routes::build_router;
pub use service::{
    RuntimeServer, ServeOptions, check_host_mount_namespace, listen_runtime, serve,
    serve_with_drivers,
};
pub use state::AppState;

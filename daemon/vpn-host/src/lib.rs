//! In-process host crate for VPN profiles, gateway controller, and netd orchestration
//! (extracted from `swd` in A4).
//!
//! Keeps zero `sw-family-*` normal dependencies by sharing runtime-free vocabulary and
//! host-adapter traits through [`sw_vpn_types`].
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod io;
pub mod paths;
pub mod tailscale_client;
pub mod tailscale_helpers;
pub mod vpn_discover;
pub mod vpn_gateway;
pub mod vpn_gateway_dns;
pub mod vpn_gateway_netd;
pub mod vpn_gateway_probes;
pub mod vpn_keeper;
pub mod vpn_packs;
pub mod vpn_profiles;
pub mod vpn_profiles_helper;
pub mod vpn_profiles_io;
mod vpn_profiles_netd;
mod vpn_profiles_netd_sync;
pub mod vpn_trace;

pub use paths::{
    is_root_multi_helper_installed, is_root_netd_helper_installed, legacy_multi_socket,
    multi_socket, multi_state_dir, netd_socket, netd_state_dir, root_multi_socket,
    root_netd_socket, user_netd_socket,
};
pub use vpn_gateway::HostVpnGatewayController;
pub use vpn_keeper::Keeper;
pub use vpn_packs::HostVpnPackSource;
pub use vpn_profiles::HostVpnProfileStore;

/// Errors returned by `sw-vpn-host` helpers.
#[derive(Debug, thiserror::Error)]
pub enum VpnHostError {
    /// Invalid or unsupported configuration value.
    #[error("{reason}: {message}")]
    Config {
        reason: &'static str,
        message: String,
    },
    /// Operational failure.
    #[error("{0}")]
    Failed(String),
}

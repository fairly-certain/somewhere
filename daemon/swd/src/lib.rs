//! `forged`, the composition root (rust-r2.md, "forged"): the runtime, the socket and its
//! activation, configuration, the process runner, the log, the build stamp, the daemon's
//! lifetime and registration of every provider and family. `forged-harness` is the same
//! composition plus the fake kind with its fault points, an option for a manual clock and a
//! private control socket, behind the `harness` feature.
//!
//! The flags are the Go daemon's surface, because `sw daemon install` writes units with
//! them; `--print-registry` is new. A lifetime ends when the daemon gives way: through the
//! socket from the installer, or from SIGTERM or SIGINT, which become the daemon's own
//! give-way, as a stop by the init system is a clean exit with give-way semantics.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod access;
mod access_overrides;
mod access_sync;
pub mod accounts;
pub mod activation;
pub mod activity;
pub mod approvals;
pub mod artifacts;
pub mod bases;
pub mod bundle_registry;
pub mod config;
mod context_guards;
pub mod contexts;
pub mod convergence;
#[cfg(feature = "harness")]
pub mod death;
mod error;
pub mod flags;
pub mod forward;
pub mod gateway;
pub mod gcp_token;
#[cfg(any(test, feature = "harness"))]
pub mod gdocs;
#[cfg(feature = "harness")]
pub mod harness;
pub mod hints;
pub mod host_pressure;
pub mod host_services;
pub mod host_setup;
mod host_tailscale;
pub mod host_units;
pub mod http;
#[cfg(feature = "iroh")]
pub mod iroh_carrier;
pub mod limits;
pub mod listen;
pub mod log;
pub mod machine_host;
mod memory;
pub mod mirror;
pub mod mobile_session;
mod network_policy;
pub mod network_work;
pub mod notify;
pub mod output;
pub mod pipelines;
pub mod pools;
pub mod process;
pub mod readiness;
pub mod secrets;
pub mod serve;
mod signals;
pub mod space;
pub mod stamp;
mod tailscale_client;
pub mod terminal;
#[cfg(feature = "harness")]
pub mod test_bundles;
pub mod tickets;
pub mod updates;
mod variant_registration;
pub mod vpn;
pub mod vpn_discover;
mod vpn_keeper;
pub mod vpn_profiles;
pub(crate) mod vpn_trace;
pub mod web_proxy;

pub use activity::MachineActivityTracker;
pub use error::SwdError;
pub use host_pressure::HostPressureTracker;
pub use memory::configure_allocator;

/// Held by the tests that fork a process and by the test that drops a listening socket: a
/// child forked before its exec briefly holds every descriptor, which can keep a dropped
/// listener answering. Shared with extracted host crates via [`sw_forks`].
#[cfg(test)]
pub(crate) use sw_forks::FORKS;

/// Spawns `command` while holding [`sw_forks::FORKS`] under tests so no in-process test
/// observes a dropped listening socket kept briefly alive between `fork` and `exec`.
pub(crate) fn spawn_tokio(
    command: &mut tokio::process::Command,
) -> std::io::Result<tokio::process::Child> {
    sw_forks::spawn_tokio(command)
}

/// Runs `command` synchronously while holding [`sw_forks::FORKS`] under tests.
#[cfg(test)]
pub(crate) fn output_std(
    command: &mut std::process::Command,
) -> std::io::Result<std::process::Output> {
    sw_forks::output_std(command)
}

/// Resolves a sibling helper binary beside the current executable.
pub(crate) fn sibling_binary(name: &str) -> std::path::PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(name)))
        .unwrap_or_else(|| std::path::PathBuf::from(name))
}

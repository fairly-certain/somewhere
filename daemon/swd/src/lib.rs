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
mod tailscale_helpers;
pub mod terminal;
#[cfg(feature = "harness")]
pub mod test_bundles;
pub mod tickets;
pub mod updates;
mod variant_registration;
pub mod vpn;
pub mod vpn_discover;
mod vpn_gateway;
mod vpn_gateway_dns;
mod vpn_gateway_netd;
mod vpn_gateway_probes;
mod vpn_keeper;
mod vpn_packs;
pub mod vpn_profiles;
mod vpn_profiles_helper;
mod vpn_profiles_io;
mod vpn_profiles_netd;
mod vpn_profiles_netd_sync;
pub(crate) mod vpn_trace;
pub mod web_proxy;

pub use activity::MachineActivityTracker;
pub use error::SwdError;
pub use host_pressure::HostPressureTracker;
pub use memory::configure_allocator;

/// Held by the tests that fork a process and by the test that drops a listening socket: a
/// child forked before its exec briefly holds every descriptor, which can keep a dropped
/// listener answering.
#[cfg(test)]
pub(crate) static FORKS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Spawns `command` while holding [`FORKS`] under `#[cfg(test)]` so no in-process test
/// observes a dropped listening socket kept briefly alive between `fork` and `exec`.
pub(crate) fn spawn_tokio(
    command: &mut tokio::process::Command,
) -> std::io::Result<tokio::process::Child> {
    #[cfg(test)]
    let _forks = FORKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    command.spawn()
}

/// Runs `command` synchronously while holding [`FORKS`] under `#[cfg(test)]`.
#[cfg(test)]
pub(crate) fn output_std(
    command: &mut std::process::Command,
) -> std::io::Result<std::process::Output> {
    let _forks = FORKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    command.output()
}

/// Resolves a sibling helper binary beside the current executable.
pub(crate) fn sibling_binary(name: &str) -> std::path::PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(name)))
        .unwrap_or_else(|| std::path::PathBuf::from(name))
}

#[cfg(test)]
mod forks_ratchet_tests {
    use std::path::Path;

    fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read src dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn every_command_in_forged_spawns_through_the_forks_guard() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        collect_rs_files(&src, &mut files);
        for file in files {
            if file.file_name().and_then(|s| s.to_str()) == Some("lib.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&file).expect("read source");
            if !text.contains("Command::new(") {
                continue;
            }
            assert!(
                text.contains("crate::spawn_tokio(") || text.contains("crate::output_std("),
                "{} calls Command::new without routing through crate::spawn_tokio or crate::output_std (pre-exec FD inheritance race against listen::tests)",
                file.display()
            );
            assert!(
                !text.contains("command.spawn()") && !text.contains(".output()"),
                "{} spawns or runs Command directly instead of crate::spawn_tokio / crate::output_std",
                file.display()
            );
        }
    }
}

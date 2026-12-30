//! Crate-local error and host-runtime injection seams for `sw-updates`.

use std::sync::Arc;

use sw_compute::{HostPressureSource, ProcessRunner};

use crate::convergence::live::releases::ManifestVerifier;

/// Errors returned by `sw-updates` registration and configuration helpers.
#[derive(Debug, thiserror::Error)]
pub enum UpdatesError {
    #[error("{reason}: {message}")]
    Config {
        reason: &'static str,
        message: String,
    },
    #[error("SW_UPDATES_FAILED: {0}")]
    Failed(String),
}

/// Host-owned dependencies injected by the composition root (`swd`) into `sw-updates`.
#[derive(Clone)]
pub struct HostRuntime {
    pub current_version: String,
    pub daemon_api: u32,
    pub short_host_name: String,
    pub runner: Arc<dyn ProcessRunner>,
    pub manifest_verifier: Arc<dyn ManifestVerifier>,
    pub pressure_source: Arc<dyn HostPressureSource>,
}

impl std::fmt::Debug for HostRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostRuntime")
            .field("current_version", &self.current_version)
            .field("daemon_api", &self.daemon_api)
            .field("short_host_name", &self.short_host_name)
            .field("runner", &self.runner)
            .field("pressure_source", &self.pressure_source)
            .finish_non_exhaustive()
    }
}

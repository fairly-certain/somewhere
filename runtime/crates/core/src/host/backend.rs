//! Backend configuration, instance metadata, and error mapping (`runtime/internal/backend`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, RuntimeError, parse_runtime_error};

/// Backend identifier for native Linux Firecracker.
pub const FIRECRACKER_BACKEND: &str = "firecracker";

/// Operating system and CPU architecture of a guest (`backend.Platform`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.os, self.arch)
    }
}

/// Provider-neutral instance summary (`backend.Instance`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendInstance {
    pub id: String,
    pub name: String,
    pub state: String,
    #[serde(default)]
    pub distro: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub title: String,
}

/// Maps stderr output from a backend command into a [`CoreError`], preserving
/// structured [`RuntimeError`] refusals when present.
pub fn map_backend_error(stderr: &str, fallback_code: &str) -> CoreError {
    if let Some(rt) = parse_runtime_error(stderr) {
        return CoreError::Runtime(rt);
    }
    let msg = stderr.trim();
    if msg.is_empty() {
        CoreError::process(fallback_code, "backend command failed without output")
    } else {
        CoreError::process(fallback_code, msg)
    }
}

/// Returns true when a backend error represents a missing resource.
pub fn is_not_found(err: &CoreError) -> bool {
    match err {
        CoreError::Runtime(RuntimeError { status: 404, .. }) => true,
        CoreError::Runtime(RuntimeError { code, .. }) => {
            code.contains("not-found") || code.contains("missing")
        }
        _ => false,
    }
}

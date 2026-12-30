//! Wire-safe connection log entry type returned by the VPN engine.

use serde::{Deserialize, Serialize};

/// One line the VPN engine wrote, with credentials already removed by the engine's host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionLogLine {
    #[serde(default)]
    pub at: String,
    /// `info`, `warning` or `error`.
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub text: String,
}

//! Live host CPU, memory, and heavy-job telemetry for congestion-aware compute placement.

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Coarse local host load and memory pressure band used for offloading decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureBand {
    Quiet,
    Moderate,
    Saturated,
}

impl PressureBand {
    pub fn as_str(self) -> &'static str {
        match self {
            PressureBand::Quiet => "quiet",
            PressureBand::Moderate => "moderate",
            PressureBand::Saturated => "saturated",
        }
    }
}

impl fmt::Display for PressureBand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Live local host CPU, memory, and active heavy-job telemetry observed by the daemon.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostPressure {
    /// 1-minute load average divided by effective CPU count (clamped >= 0.0).
    pub cpu_load_ratio: f64,
    /// Real available RAM from `/proc/meminfo` `MemAvailable` (Linux) or `host_statistics64` (macOS).
    pub mem_available_mib: u64,
    pub mem_total_mib: u64,
    /// Count of active heavy Operations (`build.run.v1`, `test.run.v1`, `workspace.run.v1`,
    /// `machine.exec.v1`) observed via `ActivitySink` on this daemon.
    pub active_heavy_jobs: u32,
    pub band: PressureBand,
    pub observed_at: Timestamp,
}

/// Passive, non-blocking source of 5-second-cached [`HostPressure`] snapshots.
///
/// Sits in `forge-compute` so `families/compute` can read live host pressure without
/// cross-family or transport imports (Rule 5).
pub trait HostPressureSource: Send + Sync + fmt::Debug {
    fn pressure(&self) -> HostPressure;
}

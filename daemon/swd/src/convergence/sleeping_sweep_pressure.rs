//! Host pressure gate and reading types for sleeping VM sweeps.

use std::sync::Arc;

use serde::Serialize;
use sw_compute::{Clock, HostPressure, HostPressureSource, PressureBand};

use crate::host_pressure::{HostPressureThresholds, HostPressureTracker};

/// Snapshot of host pressure evaluated immediately before waking a sleeping VM.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PressureReading {
    pub band: PressureBand,
    pub mem_available_mib: u64,
    pub mem_total_mib: u64,
    pub cpu_load_ratio: f64,
    pub active_heavy_jobs: u32,
    pub min_available_mib: u64,
}

impl PressureReading {
    /// Converts a [`HostPressure`] snapshot and required RAM headroom into a reading.
    pub fn from_host_pressure(pressure: &HostPressure, min_available_mib: u64) -> Self {
        Self {
            band: pressure.band,
            mem_available_mib: pressure.mem_available_mib,
            mem_total_mib: pressure.mem_total_mib,
            cpu_load_ratio: pressure.cpu_load_ratio,
            active_heavy_jobs: pressure.active_heavy_jobs,
            min_available_mib,
        }
    }
}

/// Returns a fail-closed saturated reading for a peer host without fresh pressure telemetry.
pub fn unknown_peer_pressure(min_available_mib: u64) -> PressureReading {
    PressureReading {
        band: PressureBand::Saturated,
        mem_available_mib: 0,
        mem_total_mib: 0,
        cpu_load_ratio: 1.0,
        active_heavy_jobs: 0,
        min_available_mib,
    }
}

/// Evaluates whether host pressure allows waking another sleeping VM.
pub fn evaluate_pressure(
    pressure: &HostPressure,
    min_available_mib: u64,
) -> Result<PressureReading, PressureReading> {
    let reading = PressureReading::from_host_pressure(pressure, min_available_mib);
    if pressure.band == PressureBand::Saturated || pressure.mem_available_mib < min_available_mib {
        Err(reading)
    } else {
        Ok(reading)
    }
}

/// Admission gate queried before waking each sleeping VM.
pub trait PressureGate: Send + Sync + std::fmt::Debug {
    /// Returns `Ok(reading)` when safe to wake another VM, or `Err(reading)` to pause/defer.
    fn check(&self) -> Result<PressureReading, PressureReading>;

    /// Returns `Ok(reading)` when safe to wake another VM on `owner` (`None` = local host),
    /// or `Err(reading)` to defer that VM. Defaults to [`Self::check`] for local/unscoped gates.
    fn check_owner(&self, owner: Option<&str>) -> Result<PressureReading, PressureReading> {
        let _ = owner;
        self.check()
    }
}

/// Real [`PressureGate`] backed by a [`HostPressureSource`] (such as [`HostPressureTracker`]).
#[derive(Debug)]
pub struct HostPressureGate {
    source: Arc<dyn HostPressureSource>,
    min_available_mib: u64,
}

impl HostPressureGate {
    pub fn new(source: Arc<dyn HostPressureSource>, min_available_mib: u64) -> Self {
        Self {
            source,
            min_available_mib,
        }
    }

    /// Builds a gate backed by the OS [`HostPressureTracker`] with default thresholds.
    pub fn from_system(clock: Arc<dyn Clock>, min_available_mib: u64) -> Self {
        let tracker = Arc::new(HostPressureTracker::new(
            clock,
            HostPressureThresholds::default(),
        ));
        Self::new(tracker, min_available_mib)
    }
}

impl PressureGate for HostPressureGate {
    fn check(&self) -> Result<PressureReading, PressureReading> {
        evaluate_pressure(&self.source.pressure(), self.min_available_mib)
    }
}

/// Permissive gate used by simulated executors unless a custom gate is attached.
#[derive(Debug, Default)]
pub struct AllowAllPressureGate;

impl PressureGate for AllowAllPressureGate {
    fn check(&self) -> Result<PressureReading, PressureReading> {
        Ok(PressureReading {
            band: PressureBand::Quiet,
            mem_available_mib: u64::MAX,
            mem_total_mib: u64::MAX,
            cpu_load_ratio: 0.0,
            active_heavy_jobs: 0,
            min_available_mib: 0,
        })
    }
}

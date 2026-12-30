//! Peer-aware [`PressureGate`] built from `providers` and `peers` View telemetry.
//!
//! Local VMs (`owner == None` or `owner == local_daemon`) use the coordinator's local
//! [`PressureGate`]. Peer-owned VMs (`owner == Some(peer_daemon)`) NEVER use the
//! coordinator's own RAM headroom: they consult fresh `host_pressure` reported by the
//! owning peer in the `providers` or `peers` View and fail closed when telemetry is
//! missing, malformed, stale, saturated, or below `min_available_mib`.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use sw_compute::{Clock, HostPressure, PressureBand};

use super::LiveConvergenceExecutor;
use crate::convergence::sleeping_sweep::{
    DEFAULT_MIN_AVAILABLE_MIB, PressureGate, PressureReading, evaluate_pressure,
    unknown_peer_pressure,
};
use crate::convergence::{ConvergenceExecutor as _, StepContext};

/// Maximum age of peer `host_pressure.observed_at` before failing closed as stale.
pub(super) const MAX_PEER_PRESSURE_AGE: SignedDuration = SignedDuration::from_mins(5);

#[derive(Debug)]
pub(super) struct PeerAwarePressureGate {
    local: Arc<dyn PressureGate>,
    local_daemon: Option<String>,
    clock: Arc<dyn Clock>,
    peers: BTreeMap<String, Vec<HostPressure>>,
    min_available_mib: u64,
}

impl PeerAwarePressureGate {
    pub(super) fn new(
        local: Arc<dyn PressureGate>,
        local_daemon: Option<String>,
        clock: Arc<dyn Clock>,
        peers: BTreeMap<String, Vec<HostPressure>>,
        min_available_mib: u64,
    ) -> Self {
        Self {
            local,
            local_daemon,
            clock,
            peers,
            min_available_mib,
        }
    }
}

impl PressureGate for PeerAwarePressureGate {
    fn check(&self) -> Result<PressureReading, PressureReading> {
        self.local.check()
    }

    fn check_owner(&self, owner: Option<&str>) -> Result<PressureReading, PressureReading> {
        let Some(owner_id) = owner.map(str::trim).filter(|s| !s.is_empty()) else {
            return self.local.check();
        };
        if self.local_daemon.as_deref() == Some(owner_id) {
            return self.local.check();
        }
        let Some(samples) = self.peers.get(owner_id).filter(|s| !s.is_empty()) else {
            return Err(unknown_peer_pressure(self.min_available_mib));
        };
        let now = self.clock.now();
        let mut combined: Option<Result<PressureReading, PressureReading>> = None;
        for hp in samples {
            let res = evaluate_fresh_pressure(hp, now, self.min_available_mib);
            combined = Some(merge_conservative(combined, res));
        }
        combined.unwrap_or_else(|| Err(unknown_peer_pressure(self.min_available_mib)))
    }
}

fn parse_host_pressure(row: &Value) -> Option<HostPressure> {
    let raw = row.get("host_pressure").filter(|v| !v.is_null())?;
    serde_json::from_value(raw.clone()).ok()
}

fn evaluate_fresh_pressure(
    hp: &HostPressure,
    now: Timestamp,
    min_available_mib: u64,
) -> Result<PressureReading, PressureReading> {
    let age = now.duration_until(hp.observed_at);
    // Stale samples or future timestamps beyond skew ceiling fail closed.
    if now > hp.observed_at && age.abs() > MAX_PEER_PRESSURE_AGE {
        return Err(unknown_peer_pressure(min_available_mib));
    }
    if age > MAX_PEER_PRESSURE_AGE {
        return Err(unknown_peer_pressure(min_available_mib));
    }
    evaluate_pressure(hp, min_available_mib)
}

fn merge_conservative(
    existing: Option<Result<PressureReading, PressureReading>>,
    candidate: Result<PressureReading, PressureReading>,
) -> Result<PressureReading, PressureReading> {
    let Some(prev) = existing else {
        return candidate;
    };
    match (prev, candidate) {
        (Err(e), _) | (_, Err(e)) => Err(e),
        (Ok(a), Ok(b)) => {
            if a.band == PressureBand::Saturated || a.mem_available_mib <= b.mem_available_mib {
                Ok(a)
            } else {
                Ok(b)
            }
        }
    }
}

impl LiveConvergenceExecutor {
    pub(super) async fn pressure_gate_for_step(&self, ctx: &StepContext) -> Arc<dyn PressureGate> {
        let local = self.pressure_gate();
        let local_daemon = self.dispatch.local_daemon();
        let min_available_mib = DEFAULT_MIN_AVAILABLE_MIB;
        let mut peers: BTreeMap<String, Vec<HostPressure>> = BTreeMap::new();

        if let Ok(rows) = self.dispatch.view_rows("providers", &ctx.context).await {
            for row in &rows {
                let Some(owner) = row
                    .get("owner")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                if local_daemon.as_deref() == Some(owner) {
                    continue;
                }
                if let Some(hp) = parse_host_pressure(row) {
                    peers.entry(owner.to_owned()).or_default().push(hp);
                }
            }
        }

        if let Ok(rows) = self.dispatch.view_rows("peers", &ctx.context).await {
            for row in &rows {
                let peer = row
                    .pointer("/current/peer")
                    .or_else(|| row.get("peer"))
                    .or_else(|| row.get("current"))
                    .unwrap_or(row);
                let Some(daemon) = peer
                    .get("daemon")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                if local_daemon.as_deref() == Some(daemon) || peers.contains_key(daemon) {
                    continue;
                }
                if let Some(hp) = parse_host_pressure(peer) {
                    peers.entry(daemon.to_owned()).or_default().push(hp);
                }
            }
        }

        Arc::new(PeerAwarePressureGate::new(
            local,
            local_daemon,
            self.clock.clone(),
            peers,
            min_available_mib,
        ))
    }

    pub(super) async fn sandbox_owner_step(
        &self,
        ctx: &StepContext,
        sandbox: &str,
    ) -> Option<String> {
        let local_daemon = self.dispatch.local_daemon();
        match self.find_sandbox_row(ctx, sandbox).await {
            Ok(Some(row)) => {
                let owner = row
                    .get("owner")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                match owner {
                    Some(id) if local_daemon.as_deref() != Some(id) => Some(id.to_owned()),
                    _ => None,
                }
            }
            Ok(None) | Err(_) => Some("__unknown_owner__".to_owned()),
        }
    }
}

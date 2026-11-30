//! Billing, untracked-resource drift, and post-delete resurrection alerts for the machines
//! family (`families/machines`).
//!
//! Uses the Wave 1a kernel reason constants:
//! - [`SW_BILLING_UNMANAGEABLE`] — emitted immediately (zero hysteresis) when a provider
//!   inventory or lifecycle call fails with an authentication/authorization error (`401`/`403`
//!   or expired credentials) while `known_running > 0`, preserving cached running state.
//! - [`SW_UNTRACKED_CLOUD_RESOURCES`] — emitted after 2 consecutive observation cycles where
//!   provider-reported `used > known_running`.
//! - [`SW_DELETE_RESURRECTED`] — emitted when a deleted machine reappears in provider
//!   inventory after the eventual-consistency grace window elapses.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{
    InstanceId, Inventory, InventoryPage, InventoryQuery, MachineState, ProviderError,
    reason as compute_reason,
};
use sw_kernel_types::reason::{
    SW_BILLING_UNMANAGEABLE, SW_DELETE_RESURRECTED, SW_UNTRACKED_CLOUD_RESOURCES,
};
use sw_kernel_types::{Code, EffectError, EffectFuture, Reason};

use crate::idle::Now;

/// Consecutive observation cycles with `used > known_running` required before emitting
/// [`SW_UNTRACKED_CLOUD_RESOURCES`].
pub const UNTRACKED_HYSTERESIS_CYCLES: u32 = 2;

/// Default post-delete eventual-consistency grace window before emitting
/// [`SW_DELETE_RESURRECTED`].
pub const DEFAULT_DELETE_GRACE_WINDOW: SignedDuration = SignedDuration::from_secs(60);

/// Severity level of a structured [`MachineAlert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Warning,
    Critical,
}

/// One structured billing, drift, or resurrection alert emitted by the machines family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineAlert {
    pub reason: Reason,
    pub severity: AlertSeverity,
    pub provider_instance: InstanceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    pub summary: String,
    pub detail: Value,
    pub at: Timestamp,
    /// When true, callers must keep previously cached running rows rather than clearing them.
    pub preserve_cached_running: bool,
}

/// Sink receiving structured [`MachineAlert`] notifications as they fire.
pub trait AlertSink: Send + Sync + fmt::Debug {
    fn emit(&self, alert: MachineAlert);
}

/// Thread-safe in-memory [`AlertSink`] useful for daemon wiring, inspection, and tests.
#[derive(Debug, Default)]
pub struct AlertLog {
    alerts: Mutex<Vec<MachineAlert>>,
}

impl AlertLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of every recorded alert in emission order.
    pub fn snapshot(&self) -> Vec<MachineAlert> {
        self.alerts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the latest alert emitted for `instance`, if any.
    pub fn latest_for(&self, instance: &InstanceId) -> Option<MachineAlert> {
        self.alerts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .find(|a| &a.provider_instance == instance)
            .cloned()
    }
}

impl AlertSink for AlertLog {
    fn emit(&self, alert: MachineAlert) {
        self.alerts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(alert);
    }
}

fn contains_http_status(lower: &str, code: &str) -> bool {
    let bytes = lower.as_bytes();
    let needle = code.as_bytes();
    let mut start = 0;
    while let Some(pos) = lower[start..].find(code) {
        let abs = start + pos;
        let before_ok = abs == 0 || !bytes[abs - 1].is_ascii_digit();
        let after = abs + needle.len();
        let after_ok = after == bytes.len() || !bytes[after].is_ascii_digit();
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Returns true when a provider message indicates HTTP `401`, HTTP `403`, or expired/revoked
/// credentials.
pub fn is_auth_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    contains_http_status(&lower, "401")
        || contains_http_status(&lower, "403")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("credentials expired")
        || lower.contains("credential expired")
        || lower.contains("token expired")
        || lower.contains("invalid token")
        || lower.contains("authentication failed")
}

/// Returns true when `error` represents a `401`/`403`/credential-expired provider error.
pub fn is_auth_failure(error: &ProviderError) -> bool {
    error.reason() == compute_reason::SW_PROVIDER_CREDENTIALS_EXPIRED
        || error.code() == Code::AuthenticationFailed
        || is_auth_message(&error.to_string())
}

/// Returns true when `error` represents a `401`/`403`/credential-expired effect error.
pub fn is_auth_effect_error(error: &EffectError) -> bool {
    error.reason == compute_reason::SW_PROVIDER_CREDENTIALS_EXPIRED
        || error.code == Code::AuthenticationFailed
        || is_auth_message(&error.message)
}

/// Constructs a [`SW_BILLING_UNMANAGEABLE`] alert preserving cached running state.
pub fn billing_unmanageable(
    provider_instance: &InstanceId,
    known_running: usize,
    cause: impl Into<String>,
    at: Timestamp,
) -> MachineAlert {
    let cause = cause.into();
    MachineAlert {
        reason: SW_BILLING_UNMANAGEABLE,
        severity: AlertSeverity::Critical,
        provider_instance: provider_instance.clone(),
        machine: None,
        summary: format!(
            "{provider_instance} authentication failed while {known_running} running machine(s) are tracked; preserving cached running state: {cause}"
        ),
        detail: json!({
            "known_running": known_running,
            "cause": cause,
            "preserve_cached_running": true,
        }),
        at,
        preserve_cached_running: true,
    }
}

/// Immediately evaluates a [`ProviderError`] for [`SW_BILLING_UNMANAGEABLE`].
///
/// Fires with zero hysteresis whenever `known_running > 0` and `error` is an authentication or
/// authorization failure (`401`/`403`/credential-expired).
pub fn evaluate_billing_unmanageable(
    provider_instance: &InstanceId,
    error: &ProviderError,
    known_running: usize,
    at: Timestamp,
) -> Option<MachineAlert> {
    if known_running == 0 || !is_auth_failure(error) {
        return None;
    }
    Some(billing_unmanageable(
        provider_instance,
        known_running,
        error.to_string(),
        at,
    ))
}

/// Immediately evaluates an [`EffectError`] for [`SW_BILLING_UNMANAGEABLE`].
pub fn evaluate_billing_unmanageable_effect(
    provider_instance: &InstanceId,
    error: &EffectError,
    known_running: usize,
    at: Timestamp,
) -> Option<MachineAlert> {
    if known_running == 0 || !is_auth_effect_error(error) {
        return None;
    }
    Some(billing_unmanageable(
        provider_instance,
        known_running,
        &error.message,
        at,
    ))
}

/// Constructs a [`SW_UNTRACKED_CLOUD_RESOURCES`] alert.
pub fn untracked_cloud_resources(
    provider_instance: &InstanceId,
    used: u64,
    known_running: u64,
    consecutive_cycles: u32,
    at: Timestamp,
) -> MachineAlert {
    let untracked = used.saturating_sub(known_running);
    MachineAlert {
        reason: SW_UNTRACKED_CLOUD_RESOURCES,
        severity: AlertSeverity::Warning,
        provider_instance: provider_instance.clone(),
        machine: None,
        summary: format!(
            "{provider_instance} reports {used} active cloud resource(s) vs {known_running} tracked ({untracked} untracked) for {consecutive_cycles} consecutive cycles."
        ),
        detail: json!({
            "used": used,
            "known_running": known_running,
            "untracked": untracked,
            "consecutive_cycles": consecutive_cycles,
        }),
        at,
        preserve_cached_running: false,
    }
}

/// 2-consecutive-cycle hysteresis tracker for [`SW_UNTRACKED_CLOUD_RESOURCES`].
#[derive(Debug, Default)]
pub struct UntrackedResourceTracker {
    consecutive: BTreeMap<InstanceId, u32>,
}

impl UntrackedResourceTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one observation cycle for `provider_instance`.
    ///
    /// Returns `Some(alert)` once `used > known_running` holds for at least
    /// [`UNTRACKED_HYSTERESIS_CYCLES`] (2) consecutive cycles, and resets the counter to `0`
    /// whenever `used <= known_running`.
    pub fn observe(
        &mut self,
        provider_instance: &InstanceId,
        used: u64,
        known_running: u64,
        at: Timestamp,
    ) -> Option<MachineAlert> {
        if used > known_running {
            let count = self
                .consecutive
                .entry(provider_instance.clone())
                .or_insert(0);
            *count = count.saturating_add(1);
            if *count >= UNTRACKED_HYSTERESIS_CYCLES {
                return Some(untracked_cloud_resources(
                    provider_instance,
                    used,
                    known_running,
                    *count,
                    at,
                ));
            }
            None
        } else {
            self.consecutive.remove(provider_instance);
            None
        }
    }

    /// Current consecutive untracked-resource cycle count for `provider_instance`.
    pub fn consecutive_cycles(&self, provider_instance: &InstanceId) -> u32 {
        self.consecutive
            .get(provider_instance)
            .copied()
            .unwrap_or(0)
    }
}

/// Constructs a [`SW_DELETE_RESURRECTED`] alert.
pub fn delete_resurrected(
    provider_instance: &InstanceId,
    machine: &str,
    deleted_at: Timestamp,
    observed_at: Timestamp,
) -> MachineAlert {
    let elapsed_seconds = observed_at.duration_since(deleted_at).as_secs();
    MachineAlert {
        reason: SW_DELETE_RESURRECTED,
        severity: AlertSeverity::Critical,
        provider_instance: provider_instance.clone(),
        machine: Some(machine.to_owned()),
        summary: format!(
            "{machine} on {provider_instance} reappeared in inventory {elapsed_seconds}s after deletion at {deleted_at}."
        ),
        detail: json!({
            "machine": machine,
            "deleted_at": deleted_at.to_string(),
            "observed_at": observed_at.to_string(),
            "elapsed_seconds": elapsed_seconds,
        }),
        at: observed_at,
        preserve_cached_running: false,
    }
}

/// Evaluates whether a deleted `machine` reappearing at `observed_at` has passed `grace_window`
/// and should raise [`SW_DELETE_RESURRECTED`].
pub fn evaluate_delete_resurrected(
    provider_instance: &InstanceId,
    machine: &str,
    deleted_at: Timestamp,
    observed_at: Timestamp,
    grace_window: SignedDuration,
) -> Option<MachineAlert> {
    if observed_at.duration_since(deleted_at) > grace_window {
        Some(delete_resurrected(
            provider_instance,
            machine,
            deleted_at,
            observed_at,
        ))
    } else {
        None
    }
}

/// Wraps a provider [`Inventory`] to track `known_running` and emit [`SW_BILLING_UNMANAGEABLE`]
/// immediately on auth failures while leaving the cached View rows intact.
pub struct AlertingInventory {
    instance_id: InstanceId,
    inner: Arc<dyn Inventory>,
    alerts: Arc<dyn AlertSink>,
    now: Now,
    known_running: AtomicUsize,
}

impl fmt::Debug for AlertingInventory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertingInventory")
            .field("instance_id", &self.instance_id)
            .field("known_running", &self.known_running.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl AlertingInventory {
    pub(crate) fn new(
        instance_id: InstanceId,
        inner: Arc<dyn Inventory>,
        alerts: Arc<dyn AlertSink>,
        now: Now,
    ) -> Self {
        Self {
            instance_id,
            inner,
            alerts,
            now,
            known_running: AtomicUsize::new(0),
        }
    }

    /// Number of running machines observed in the most recent complete inventory page.
    pub fn known_running(&self) -> usize {
        self.known_running.load(Ordering::Acquire)
    }
}

impl Inventory for AlertingInventory {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let full_scan = query.names.is_empty();
        Box::pin(async move {
            match self.inner.observe(query).await {
                Ok(page) => {
                    if full_scan && page.complete() && !page.not_modified {
                        let running = page
                            .resources
                            .iter()
                            .filter(|r| r.state == MachineState::Running)
                            .count();
                        self.known_running.store(running, Ordering::Release);
                    }
                    Ok(page)
                }
                Err(err) => {
                    let known = self.known_running.load(Ordering::Acquire);
                    let at = (self.now)().unwrap_or(Timestamp::UNIX_EPOCH);
                    if let Some(alert) =
                        evaluate_billing_unmanageable(&self.instance_id, &err, known, at)
                    {
                        self.alerts.emit(alert);
                    }
                    Err(err)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use sw_compute::Action;

    use super::*;

    #[test]
    fn billing_unmanageable_fires_immediately_on_auth_error_when_running_nonzero() {
        let inst = InstanceId::new("boat").unwrap();
        let at: Timestamp = "2026-11-26T15:00:00Z".parse().unwrap();
        let expired = ProviderError::refused(
            compute_reason::SW_PROVIDER_CREDENTIALS_EXPIRED,
            Action::INVENTORY,
            "API key expired",
        );
        let http_401 = ProviderError::Failed {
            reason: compute_reason::SW_PROVIDER_READ_FAILED,
            message: "upstream returned HTTP 401 Unauthorized".into(),
        };
        let http_403 = ProviderError::Failed {
            reason: compute_reason::SW_PROVIDER_READ_FAILED,
            message: "HTTP 403 Forbidden".into(),
        };
        let transient_500 = ProviderError::Failed {
            reason: compute_reason::SW_PROVIDER_READ_FAILED,
            message: "HTTP 500 internal error (req 14010)".into(),
        };

        assert!(evaluate_billing_unmanageable(&inst, &expired, 0, at).is_none());
        assert!(evaluate_billing_unmanageable(&inst, &transient_500, 3, at).is_none());

        for err in [expired, http_401, http_403] {
            let alert = evaluate_billing_unmanageable(&inst, &err, 2, at).unwrap();
            assert_eq!(alert.reason, SW_BILLING_UNMANAGEABLE);
            assert_eq!(alert.severity, AlertSeverity::Critical);
            assert!(alert.preserve_cached_running);
            assert_eq!(alert.detail["known_running"], 2);
        }
    }

    #[test]
    fn untracked_cloud_resources_requires_two_consecutive_cycles_and_resets() {
        let inst = InstanceId::new("daytona").unwrap();
        let t1: Timestamp = "2026-11-26T15:00:00Z".parse().unwrap();
        let t2: Timestamp = "2026-11-26T15:05:00Z".parse().unwrap();
        let t3: Timestamp = "2026-11-26T15:10:00Z".parse().unwrap();
        let mut tracker = UntrackedResourceTracker::new();

        // Cycle 1: suppressed.
        assert!(tracker.observe(&inst, 3, 2, t1).is_none());
        assert_eq!(tracker.consecutive_cycles(&inst), 1);

        // Cycle 2: fires.
        let alert = tracker.observe(&inst, 3, 2, t2).unwrap();
        assert_eq!(alert.reason, SW_UNTRACKED_CLOUD_RESOURCES);
        assert_eq!(alert.detail["untracked"], 1);
        assert_eq!(alert.detail["consecutive_cycles"], 2);

        // Reconciliation clears drift: resets hysteresis.
        assert!(tracker.observe(&inst, 2, 2, t3).is_none());
        assert_eq!(tracker.consecutive_cycles(&inst), 0);
        // Single transient mismatch again stays suppressed.
        assert!(tracker.observe(&inst, 4, 2, t3).is_none());
    }

    #[test]
    fn delete_resurrected_respects_grace_window() {
        let inst = InstanceId::new("exe").unwrap();
        let deleted_at: Timestamp = "2026-11-26T15:00:00Z".parse().unwrap();
        let within: Timestamp = "2026-11-26T15:00:45Z".parse().unwrap();
        let at_edge: Timestamp = "2026-11-26T15:01:00Z".parse().unwrap();
        let after: Timestamp = "2026-11-26T15:01:01Z".parse().unwrap();

        assert!(
            evaluate_delete_resurrected(
                &inst,
                "exe/dev-1",
                deleted_at,
                within,
                DEFAULT_DELETE_GRACE_WINDOW,
            )
            .is_none()
        );
        assert!(
            evaluate_delete_resurrected(
                &inst,
                "exe/dev-1",
                deleted_at,
                at_edge,
                DEFAULT_DELETE_GRACE_WINDOW,
            )
            .is_none()
        );
        let alert = evaluate_delete_resurrected(
            &inst,
            "exe/dev-1",
            deleted_at,
            after,
            DEFAULT_DELETE_GRACE_WINDOW,
        )
        .unwrap();
        assert_eq!(alert.reason, SW_DELETE_RESURRECTED);
        assert_eq!(alert.machine.as_deref(), Some("exe/dev-1"));
        assert_eq!(alert.detail["elapsed_seconds"], 61);
    }
}

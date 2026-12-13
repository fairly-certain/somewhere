//! Wave 1b zero-churn canonical hashing, cached `known_running` preservation across auth
//! errors, untracked/auth alerting, and sample reconciliation for `providers.observe.v1`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::{ProviderEconomics, ProviderError, reason as provider_reason};
use sw_kernel_types::reason::{SW_BILLING_UNMANAGEABLE, SW_UNTRACKED_CLOUD_RESOURCES};
use sw_kernel_types::{Code, Reason};
use sw_verb::schemars::{JsonSchema, Schema, SchemaGenerator};

use crate::output::Observed;
use crate::providers::{Health, ProviderRow};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One quota divergence between `active_sandboxes.used` and locally tracked running machines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaMismatch {
    pub instance: String,
    pub scope: String,
    pub used: u64,
    pub known_running: u64,
}

/// One operator alert raised by `providers.observe.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAlert {
    pub instance: String,
    pub scope: String,
    pub reason: Reason,
    pub known_running: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<u64>,
    pub message: String,
}

/// Whether `lower` mentions HTTP status 401 or 403 in an HTTP/status context rather than an
/// incidental number such as `"403ms"`, `"port 8403"`, `"sandbox-403"`, or `"403 bytes"`.
fn has_http_auth_status(lower: &str) -> bool {
    const CODES: [&str; 2] = ["401", "403"];
    const CUES: [&str; 24] = [
        "http ",
        "http/1.0 ",
        "http/1.1 ",
        "http/2 ",
        "http/2.0 ",
        "http/3 ",
        "status ",
        "status: ",
        "status:",
        "status=",
        "status code ",
        "status_code ",
        "status_code: ",
        "status_code:",
        "status_code=",
        "code ",
        "code: ",
        "code:",
        "code=",
        "returned ",
        "responded ",
        "responded with ",
        "error ",
        "error: ",
    ];

    let bytes = lower.as_bytes();
    let ends_at_boundary = |end: usize| bytes.get(end).is_none_or(|b| !b.is_ascii_alphanumeric());

    for code in CODES {
        if let Some(rest) = lower.strip_prefix(code)
            && (rest.is_empty() || rest.starts_with(' ') || rest.starts_with(':'))
        {
            return true;
        }
        for cue in CUES {
            let mut offset = 0;
            while let Some(pos) = lower[offset..].find(cue) {
                let start = offset + pos + cue.len();
                if lower[start..].starts_with(code) && ends_at_boundary(start + code.len()) {
                    return true;
                }
                offset = offset + pos + 1;
            }
        }
    }
    false
}

/// Whether `err` represents an auth/credential error (`401`/`403`/expired credentials).
pub fn is_auth_error(err: &ProviderError) -> bool {
    if err.reason() == provider_reason::SW_PROVIDER_CREDENTIALS_EXPIRED
        || err.code() == Code::AuthenticationFailed
    {
        return true;
    }
    let message = match err {
        ProviderError::Refused(r) => r.message.as_str(),
        ProviderError::OutcomeUnknown { cause, .. } => cause.as_str(),
        ProviderError::Failed { message, .. } => message.as_str(),
    };
    let lower = message.trim().to_ascii_lowercase();
    if [
        "unauthorized",
        "forbidden",
        "credentials expired",
        "invalid api key",
        "invalid_token",
        "authentication failed",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        return true;
    }
    has_http_auth_status(&lower)
}

/// Deterministic canonical digest of `rows`, sorted by instance and excluding
/// `economics.observed_at` and `host_pressure.observed_at` so idle ticks skip duplicate writes.
pub fn canonical_providers_hash(rows: &[ProviderRow]) -> String {
    let mut sorted: Vec<&ProviderRow> = rows.iter().collect();
    sorted.sort_by(|a, b| a.instance.cmp(&b.instance));
    let mut values: Vec<Value> = sorted
        .into_iter()
        .filter_map(|row| serde_json::to_value(row).ok())
        .collect();
    for val in &mut values {
        if let Some(econ) = val.get_mut("economics").and_then(Value::as_object_mut) {
            econ.remove("observed_at");
        }
        if let Some(pressure) = val.get_mut("host_pressure").and_then(Value::as_object_mut) {
            pressure.remove("observed_at");
        }
    }
    let text = serde_json::to_string(&values).unwrap_or_default();
    sw_digest::digest::<sw_digest::Payload>(&text)
        .map(|d| d.to_string())
        .unwrap_or(text)
}

/// Cached per-instance `machines` View snapshot preserved across transient View read failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PriorMachinesSnapshot {
    pub(crate) health: Health,
    pub(crate) detail: Option<String>,
    pub(crate) resources: u64,
    pub(crate) observed_running: u64,
}

#[derive(Debug, Default)]
struct TrackerState {
    last_hash: Option<String>,
    last_known_running: BTreeMap<String, u64>,
    last_known_economics: BTreeMap<String, ProviderEconomics>,
    last_machines_snapshot: BTreeMap<String, PriorMachinesSnapshot>,
    consecutive_untracked: BTreeMap<String, u32>,
    last_alert_fingerprint: Option<String>,
    alerts: Vec<ProviderAlert>,
    active_alerts: Vec<ProviderAlert>,
}

/// Shared state across `providers.observe.v1` cycles for zero-churn hash skip, cached
/// `known_running` preservation across auth errors, consecutive untracked counting, and alerts.
#[derive(Debug, Default)]
pub struct ProviderFreshnessTracker {
    state: Mutex<TrackerState>,
}

impl ProviderFreshnessTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn known_running(&self, instance: &str) -> u64 {
        lock(&self.state)
            .last_known_running
            .get(instance)
            .copied()
            .unwrap_or(0)
    }

    pub fn cached_economics(&self, instance: &str) -> Option<ProviderEconomics> {
        lock(&self.state)
            .last_known_economics
            .get(instance)
            .cloned()
    }

    pub(crate) fn record_economics(&self, instance: &str, economics: ProviderEconomics) {
        lock(&self.state)
            .last_known_economics
            .insert(instance.to_owned(), economics);
    }

    pub(crate) fn cached_machines(&self, instance: &str) -> Option<PriorMachinesSnapshot> {
        lock(&self.state)
            .last_machines_snapshot
            .get(instance)
            .cloned()
    }

    pub(crate) fn record_machines(&self, instance: &str, snapshot: PriorMachinesSnapshot) {
        lock(&self.state)
            .last_machines_snapshot
            .insert(instance.to_owned(), snapshot);
    }

    pub fn consecutive_untracked(&self, scope: &str) -> u32 {
        lock(&self.state)
            .consecutive_untracked
            .get(scope)
            .copied()
            .unwrap_or(0)
    }

    pub fn alerts(&self) -> Vec<ProviderAlert> {
        lock(&self.state).alerts.clone()
    }

    pub fn active_alerts(&self) -> Vec<ProviderAlert> {
        lock(&self.state).active_alerts.clone()
    }

    pub fn active_billing_unmanageable(&self) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for alert in &lock(&self.state).active_alerts {
            if alert.reason == SW_BILLING_UNMANAGEABLE {
                set.insert(alert.instance.clone());
                if !alert.scope.is_empty() {
                    set.insert(alert.scope.clone());
                }
            }
        }
        set
    }
}

pub(crate) struct InstanceSample {
    pub(crate) id: String,
    pub(crate) row: ProviderRow,
    pub(crate) observed_running: u64,
    pub(crate) machines_checked: bool,
    pub(crate) auth_error: Option<String>,
    pub(crate) economics_stale: bool,
}

/// Output of `providers.observe.v1`, delegating JSON Schema to [`Observed`].
#[derive(Debug, Serialize)]
pub(crate) struct ObserveOutput {
    pub(crate) providers: Vec<ProviderRow>,
    #[serde(rename = "_unchanged")]
    pub(crate) unchanged: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) quota_mismatches: Vec<QuotaMismatch>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) alerts: Vec<ProviderAlert>,
    pub(crate) alert_states: Vec<Value>,
}

impl JsonSchema for ObserveOutput {
    fn schema_name() -> Cow<'static, str> {
        Observed::schema_name()
    }
    fn schema_id() -> Cow<'static, str> {
        Observed::schema_id()
    }
    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        Observed::json_schema(generator)
    }
}

fn alert_state_ok(instance: &str, kind: &str, scope: &str, known_running: u64) -> Value {
    json!({ "instance": instance, "kind": kind, "scope": scope, "status": "ok", "known_running": known_running })
}

fn alert_state_firing(alert: &ProviderAlert, kind: &str) -> Value {
    let mut row = json!({
        "instance": alert.instance,
        "kind": kind,
        "scope": alert.scope,
        "status": "alerting",
        "reason": alert.reason.as_str(),
        "known_running": alert.known_running,
        "message": alert.message,
    });
    if let Some(used) = alert.used {
        row["used"] = json!(used);
    }
    if let Some(delta) = alert.delta {
        row["delta"] = json!(delta);
    }
    row
}

pub(crate) fn reconcile_samples(
    freshness: &ProviderFreshnessTracker,
    samples: Vec<InstanceSample>,
    peer_running_by_scope: BTreeMap<String, u64>,
) -> ObserveOutput {
    let mut tracker = lock(&freshness.state);
    let mut effective_running = BTreeMap::new();
    for sample in &samples {
        let cached = tracker
            .last_known_running
            .get(&sample.id)
            .copied()
            .unwrap_or(0);
        let known = if sample.auth_error.is_some() {
            let preserved = sample.observed_running.max(cached);
            tracker
                .last_known_running
                .insert(sample.id.clone(), preserved);
            preserved
        } else if sample.machines_checked {
            tracker
                .last_known_running
                .insert(sample.id.clone(), sample.observed_running);
            sample.observed_running
        } else {
            sample.observed_running.max(cached)
        };
        effective_running.insert(sample.id.clone(), known);
    }

    let mut scope_for_instance = BTreeMap::new();
    let mut running_by_scope = peer_running_by_scope;
    for sample in &samples {
        let scope = sample
            .row
            .economics
            .as_ref()
            .and_then(|e| e.account_scope.clone())
            .unwrap_or_else(|| sample.id.clone());
        *running_by_scope.entry(scope.clone()).or_insert(0) +=
            effective_running.get(&sample.id).copied().unwrap_or(0);
        scope_for_instance.insert(sample.id.clone(), scope);
    }

    let mut quota_mismatches = Vec::new();
    let mut alerts = Vec::new();
    let mut alert_states = Vec::with_capacity(samples.len() * 2);
    let mut scope_updated = BTreeSet::new();

    for sample in &samples {
        let scope = scope_for_instance
            .get(&sample.id)
            .cloned()
            .unwrap_or_else(|| sample.id.clone());
        let known_inst = effective_running.get(&sample.id).copied().unwrap_or(0);
        let known_scope = running_by_scope.get(&scope).copied().unwrap_or(0);

        if let Some(err_msg) = &sample.auth_error
            && known_inst > 0
        {
            let alert = ProviderAlert {
                instance: sample.id.clone(),
                scope: scope.clone(),
                reason: SW_BILLING_UNMANAGEABLE,
                known_running: known_inst,
                used: None,
                delta: None,
                message: format!(
                    "Provider {} credentials failed while {known_inst} sandbox(es) are running: {err_msg}",
                    sample.id
                ),
            };
            alert_states.push(alert_state_firing(&alert, "billing_unmanageable"));
            alerts.push(alert.clone());
            tracker.alerts.push(alert);
        } else {
            alert_states.push(alert_state_ok(
                &sample.id,
                "billing_unmanageable",
                &scope,
                known_inst,
            ));
        }

        let active_used = if sample.economics_stale {
            None
        } else {
            sample
                .row
                .economics
                .as_ref()
                .and_then(|e| e.quotas.as_ref())
                .and_then(|q| q.active_sandboxes.as_ref())
                .map(|w| w.used)
        };

        if let Some(used) = active_used {
            if used != known_scope {
                quota_mismatches.push(QuotaMismatch {
                    instance: sample.id.clone(),
                    scope: scope.clone(),
                    used,
                    known_running: known_scope,
                });
            }
            let consecutive = if scope_updated.insert(scope.clone()) {
                if used > known_scope {
                    let entry = tracker
                        .consecutive_untracked
                        .entry(scope.clone())
                        .or_insert(0);
                    *entry = entry.saturating_add(1);
                    *entry
                } else {
                    tracker.consecutive_untracked.remove(&scope);
                    0
                }
            } else {
                tracker
                    .consecutive_untracked
                    .get(&scope)
                    .copied()
                    .unwrap_or(0)
            };
            if used > known_scope && consecutive >= 2 {
                let delta = used - known_scope;
                let alert = ProviderAlert {
                    instance: sample.id.clone(),
                    scope: scope.clone(),
                    reason: SW_UNTRACKED_CLOUD_RESOURCES,
                    known_running: known_scope,
                    used: Some(used),
                    delta: Some(delta),
                    message: format!(
                        "Provider {} reports {used} active sandboxes vs {known_scope} tracked across the fleet ({delta} untracked across {consecutive} consecutive cycles).",
                        sample.id
                    ),
                };
                alert_states.push(alert_state_firing(&alert, "untracked_cloud_resources"));
                alerts.push(alert.clone());
                tracker.alerts.push(alert);
            } else {
                alert_states.push(alert_state_ok(
                    &sample.id,
                    "untracked_cloud_resources",
                    &scope,
                    known_scope,
                ));
            }
        } else {
            alert_states.push(alert_state_ok(
                &sample.id,
                "untracked_cloud_resources",
                &scope,
                known_scope,
            ));
        }
    }

    let rows: Vec<ProviderRow> = samples.into_iter().map(|s| s.row).collect();
    let hash = canonical_providers_hash(&rows);
    let alert_fp = serde_json::to_string(&alert_states).unwrap_or_default();
    let unchanged = tracker.last_hash.as_deref() == Some(hash.as_str())
        && tracker.last_alert_fingerprint.as_deref() == Some(alert_fp.as_str())
        && quota_mismatches.is_empty();
    if !unchanged {
        tracker.last_hash = Some(hash);
        tracker.last_alert_fingerprint = Some(alert_fp);
    }
    tracker.active_alerts = alerts.clone();
    ObserveOutput {
        providers: rows,
        unchanged,
        quota_mismatches,
        alerts,
        alert_states,
    }
}

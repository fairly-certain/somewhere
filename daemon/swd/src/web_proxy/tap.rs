//! Bounded in-memory redacted L7 tap ring and durable binding state persistence/projection
//! helpers for Phase 2 Slice 2 service bindings.
//!
//! Tap entries live strictly in memory and are never persisted to `ingress-bindings.json` or
//! SQLite. Only method, path, sorted unique query key names, status code, latency, nonce,
//! observed incarnation, and upgrade flag are stored — never query values, cookies, authorization
//! headers, or request/response bodies.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::time::Duration;

use hyper::Uri;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_family_ingress::{
    BindingMode, BindingStatus, HostRewrite, IncarnationTransition, IngressError, ServiceBinding,
    TapSummary,
};
use tokio::sync::oneshot;

/// Default maximum number of redacted L7 summaries retained per binding in memory.
pub(super) const DEFAULT_TAP_CAPACITY: usize = 64;
const LISTENER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) async fn stop_listener(
    binding_id: &str,
    shutdown: Option<oneshot::Sender<oneshot::Sender<()>>>,
) {
    let Some(tx) = shutdown else { return };
    let (done_tx, done_rx) = oneshot::channel();
    if tx.send(done_tx).is_err() {
        return;
    }
    match tokio::time::timeout(LISTENER_SHUTDOWN_TIMEOUT, done_rx).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => tracing::warn!(binding_id, "web-proxy.binding-listener-stopped-without-ack"),
        Err(_) => tracing::warn!(binding_id, "web-proxy.binding-listener-shutdown-timeout"),
    }
}

pub(super) fn validate_bind_ports(
    port: Option<u16>,
    listen_port: Option<u16>,
) -> Result<(), IngressError> {
    if let Some(p) = port
        && p < 1024
    {
        return Err(IngressError::PortInvalid(p));
    }
    if let Some(lp) = listen_port
        && lp != 0
        && lp < 1024
    {
        return Err(IngressError::PortInvalid(lp));
    }
    Ok(())
}

pub(super) fn resolve_incarnation(
    machine: &str,
    service: &str,
    port: u16,
    explicit: Option<&str>,
) -> Option<String> {
    resolve_incarnation_with_hint(machine, service, port, explicit, None)
}

pub(super) fn resolve_incarnation_with_hint(
    machine: &str,
    service: &str,
    port: u16,
    explicit: Option<&str>,
    hint: Option<&str>,
) -> Option<String> {
    super::incarnation::resolve_local_incarnation_with_hint(
        machine, service, port, true, explicit, None, hint,
    )
}

/// Bounded FIFO ring of redacted [`TapSummary`] entries kept strictly in RAM.
#[derive(Debug)]
pub(super) struct TapRing {
    capacity: usize,
    entries: VecDeque<TapSummary>,
}

impl Default for TapRing {
    fn default() -> Self {
        Self::new(DEFAULT_TAP_CAPACITY)
    }
}

impl TapRing {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::with_capacity(capacity.clamp(1, DEFAULT_TAP_CAPACITY)),
        }
    }

    pub(super) fn push(&mut self, summary: TapSummary) {
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(summary);
    }

    pub(super) fn recent(&self) -> Vec<TapSummary> {
        self.entries.iter().cloned().collect()
    }
}

/// Extracts `(path, sorted_unique_query_keys)` from `uri`, discarding every query value so
/// secrets like `?token=...` or `?secret=...` never enter tap summaries.
pub(super) fn redact_uri(uri: &Uri) -> (String, Vec<String>) {
    let path = uri.path().to_owned();
    let Some(query) = uri.query() else {
        return (path, Vec::new());
    };
    let mut keys = BTreeSet::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split_once('=').map_or(pair, |(k, _)| k).trim();
        if !key.is_empty() {
            keys.insert(key.to_owned());
        }
    }
    (path, keys.into_iter().collect())
}

/// Persisted metadata for one directed service binding (never stores tap entries or secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct StoredBinding {
    pub(super) key: String,
    pub(super) binding_id: String,
    pub(super) attempt_key: String,
    pub(super) authority: String,
    pub(super) consumer_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) consumer_generation: Option<String>,
    pub(super) listen_port: u16,
    pub(super) provider_instance: String,
    pub(super) machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) machine_generation: Option<String>,
    pub(super) service: String,
    pub(super) target_port: u16,
    #[serde(default)]
    pub(super) host_rewrite: HostRewrite,
    #[serde(default)]
    pub(super) mode: BindingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) pinned_incarnation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) observed_incarnation: Option<String>,
    #[serde(default)]
    pub(super) status: BindingStatus,
    #[serde(default)]
    pub(super) tap_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) fixture_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) wiretap_session_id: Option<String>,
    pub(super) created_at: Timestamp,
    pub(super) expires_at: Timestamp,
    #[serde(default)]
    pub(super) transitions: Vec<IncarnationTransition>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredBindingsFile {
    #[serde(default)]
    next_seq: u64,
    bindings: Vec<StoredBinding>,
}

pub(super) struct LiveBinding {
    pub(super) record: StoredBinding,
    pub(super) shutdown: Option<oneshot::Sender<oneshot::Sender<()>>>,
    pub(super) tap: TapRing,
    pub(super) last_error: Option<String>,
}

pub(super) fn is_live_binding(live: &LiveBinding) -> bool {
    live.shutdown.is_some()
        && !matches!(
            live.record.status,
            BindingStatus::Expired | BindingStatus::Released | BindingStatus::Unavailable
        )
}

pub(super) fn load_bindings(path: &Path) -> (BTreeMap<String, LiveBinding>, u64, Option<String>) {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (BTreeMap::new(), 1, None);
        }
        Err(err) => {
            let msg = format!("cannot read bindings file {}: {err}", path.display());
            tracing::error!(path = %path.display(), error = %err, "web-proxy.bindings-read-failed");
            return (BTreeMap::new(), 1, Some(msg));
        }
    };
    match serde_json::from_slice::<StoredBindingsFile>(&bytes) {
        Ok(file) => {
            let mut map = BTreeMap::new();
            let mut max_seq: u64 = 0;
            for mut record in file.bindings {
                if let Some(n) = record
                    .binding_id
                    .strip_prefix("bnd_")
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    max_seq = max_seq.max(n);
                }
                record.status = BindingStatus::Unavailable;
                map.insert(
                    record.binding_id.clone(),
                    LiveBinding {
                        record,
                        shutdown: None,
                        tap: TapRing::default(),
                        last_error: Some("listener recovery pending".into()),
                    },
                );
            }
            let next_seq = file.next_seq.max(max_seq.saturating_add(1)).max(1);
            (map, next_seq, None)
        }
        Err(err) => {
            let msg = format!("bindings file {} is corrupt: {err}", path.display());
            tracing::error!(path = %path.display(), error = %err, "web-proxy.bindings-load-failed");
            (BTreeMap::new(), 1, Some(msg))
        }
    }
}

pub(super) fn save_bindings(
    path: &Path,
    map: &BTreeMap<String, LiveBinding>,
    next_seq: u64,
) -> Result<(), IngressError> {
    if let Some(parent) = path.parent()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        return Err(IngressError::Failed(format!(
            "cannot create bindings directory {}: {err}",
            parent.display()
        )));
    }
    let file = StoredBindingsFile {
        next_seq,
        bindings: map.values().map(|b| b.record.clone()).collect(),
    };
    let mut bytes = serde_json::to_vec_pretty(&file)
        .map_err(|err| IngressError::Failed(format!("cannot encode bindings state: {err}")))?;
    bytes.push(b'\n');
    sw_store::durable::replace(path, &bytes).map_err(|err| {
        IngressError::Failed(format!(
            "cannot save bindings state to {}: {err}",
            path.display()
        ))
    })
}

pub(super) fn project_rows(map: &BTreeMap<String, LiveBinding>) -> Vec<ServiceBinding> {
    let mut counts: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
    for live in map.values() {
        let r = &live.record;
        if is_live_binding(live) {
            *counts
                .entry((&r.provider_instance, &r.machine, &r.service))
                .or_insert(0) += 1;
        }
    }
    map.values()
        .map(|live| {
            let r = &live.record;
            let count = counts
                .get(&(
                    r.provider_instance.as_str(),
                    r.machine.as_str(),
                    r.service.as_str(),
                ))
                .copied()
                .unwrap_or(0);
            ServiceBinding {
                key: r.key.clone(),
                binding_id: r.binding_id.clone(),
                attempt_key: r.attempt_key.clone(),
                authority: r.authority.clone(),
                consumer_scope: r.consumer_scope.clone(),
                consumer_generation: r.consumer_generation.clone(),
                listen_port: r.listen_port,
                listen_url: format!("http://127.0.0.1:{}/", r.listen_port),
                provider_instance: r.provider_instance.clone(),
                machine: r.machine.clone(),
                resource_id: r.resource_id.clone(),
                machine_generation: r.machine_generation.clone(),
                service: r.service.clone(),
                target_port: r.target_port,
                host_rewrite: r.host_rewrite,
                mode: r.mode,
                pinned_incarnation: r.pinned_incarnation.clone(),
                observed_incarnation: r.observed_incarnation.clone(),
                status: r.status,
                last_error: live.last_error.clone(),
                shared_target: count > 1,
                consumer_count: count,
                tap_enabled: r.tap_enabled,
                fixture_ref: r.fixture_ref.clone(),
                wiretap_session_id: r.wiretap_session_id.clone(),
                created_at: r.created_at,
                expires_at: r.expires_at,
                transitions: r.transitions.clone(),
            }
        })
        .collect()
}

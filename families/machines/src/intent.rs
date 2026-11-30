//! Pre-flight write-ahead allocation intents (`families/machines`): durably records every
//! machine allocation attempt on disk before calling a provider's [`Allocator::apply`], and
//! reconciles unsettled intents on startup or resume after a daemon crash (`SIGKILL`).
//!
//! Cloud providers without a server-side `/operations` ledger still preserve resource tags
//! (`metadata["sw.attempt"]`). By writing an atomic intent file through
//! [`sw_store::durable`] before invoking the provider and stamping `forge.attempt` plus
//! `forge.managed = "true"` onto [`AllocationRequest::Create`], startup recovery can adopt any
//! resource whose create succeeded before the daemon died (0 duplicates, 0 orphans) and cleanly
//! abandon intents whose resource never materialized.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_compute::{
    AllocationRequest, Allocator, CaptureId, Captures, IdleAction, InstanceId, Inventory,
    InventoryPage, Lifecycle, OperationContext, ProviderError, ReapAction, Resource, Spec,
};
use sw_kernel_types::OperationId;
use sw_store::{StoreError, durable};

pub use crate::intent_startup::{
    reconcile_unsettled_intents, reconcile_unsettled_intents_excluding,
};

/// Resource metadata tag carrying the Forge attempt key for idempotent crash reconciliation.
pub const ATTEMPT_METADATA_KEY: &str = "sw.attempt";

/// Resource metadata tag marking a resource as created and managed by Forge.
pub const MANAGED_METADATA_KEY: &str = "sw.managed";

/// Value written to [`MANAGED_METADATA_KEY`] on every Forge-created allocation.
pub const MANAGED_METADATA_VALUE: &str = "true";

/// Persisted request kind and non-metadata parameters for a pre-flight [`AllocationIntent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PersistedIntentRequest {
    Create {
        #[serde(default)]
        spec: Spec,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_seconds: Option<u64>,
    },
    RestoreNew {
        capture: CaptureId,
        #[serde(default)]
        spec: Spec,
    },
}

/// One durable pre-flight allocation intent written before invoking [`Allocator::apply`] or
/// [`Captures::apply`] (`RestoreInto::New`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllocationIntent {
    /// Deterministic attempt key (`op.key.as_str()`), also stamped into `metadata["sw.attempt"]`.
    pub attempt_key: String,
    /// Bare machine name being allocated on `provider_instance`.
    pub target_name: String,
    /// Target provider instance ID.
    pub provider_instance: InstanceId,
    /// Wall-clock timestamp when the pre-flight intent was recorded.
    pub created_at: Timestamp,
    /// Operation ID that owns this allocation attempt.
    pub operation_id: OperationId,
    /// Attempt restart count, preserved so recovery reconstructs the same [`Attempt`].
    #[serde(default)]
    pub restart: u32,
    /// Lease fence presented by the attempt, preserved for lookup reconstruction.
    #[serde(default)]
    pub fence: u64,
    /// Request variant (`Create` vs `RestoreNew`) and sizing parameters for faithful startup replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<PersistedIntentRequest>,
    /// Whether `effective_metadata`, `effective_lease_until`, and `effective_reap_action` hold a
    /// complete pre-flight snapshot (so `None` / empty values are replayed faithfully on recovery).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub snapshot_recorded: bool,
    /// Effective provider metadata stamped onto the original allocation attempt (including
    /// `forge.context`, `forge.attempt`, `forge.managed`, and `forge.lease_until`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub effective_metadata: BTreeMap<String, String>,
    /// Effective `lease_until` deadline computed for the original allocation attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_lease_until: Option<Timestamp>,
    /// Effective `reap_action` stamped onto the original allocation or restore attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_reap_action: Option<ReapAction>,
}

impl AllocationIntent {
    /// Builds a write-ahead allocation intent from an active [`OperationContext`].
    pub fn from_context(
        op: &OperationContext,
        provider_instance: InstanceId,
        target_name: impl Into<String>,
        created_at: Timestamp,
    ) -> Self {
        Self {
            attempt_key: op.key.as_str().to_owned(),
            target_name: target_name.into(),
            provider_instance,
            created_at,
            operation_id: op.attempt.operation,
            restart: op.attempt.restart.get(),
            fence: op.attempt.fence.get(),
            request: None,
            snapshot_recorded: false,
            effective_metadata: BTreeMap::new(),
            effective_lease_until: None,
            effective_reap_action: None,
        }
    }
}

/// Errors returned by [`IntentStore`] persistence or startup reconciliation.
#[derive(Debug, thiserror::Error)]
pub enum IntentError {
    #[error("invalid allocation intent attempt key {0:?}")]
    InvalidKey(String),
    #[error("durable intent store I/O at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("intent JSON codec at {path}: {source}")]
    Codec {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

/// Directory-backed durable write-ahead store of unsettled allocation intents.
///
/// Each pending intent is stored in `<dir>/<attempt_key>.json` via [`durable::replace`] and
/// removed via [`durable::remove`] once settled or abandoned, so concurrent creations on
/// different attempts never interfere and a power loss or `SIGKILL` leaves either the complete
/// JSON record or nothing.
#[derive(Debug)]
pub struct IntentStore {
    dir: PathBuf,
    lock: Mutex<()>,
}

impl IntentStore {
    /// Opens or creates the durable intent directory at `dir`.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, IntentError> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir).map_err(|source| IntentError::Io {
            path: dir.clone(),
            source,
        })?;
        durable::sync_folder(&dir)?;
        Ok(Self {
            dir,
            lock: Mutex::new(()),
        })
    }

    /// Directory where unsettled intent files are stored.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path_for(&self, attempt_key: &str) -> Result<PathBuf, IntentError> {
        let valid = !attempt_key.is_empty()
            && attempt_key.len() <= 128
            && attempt_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            && !attempt_key.starts_with('.');
        if !valid {
            return Err(IntentError::InvalidKey(attempt_key.to_owned()));
        }
        Ok(self.dir.join(format!("{attempt_key}.json")))
    }

    /// Durably persists `intent` before calling `allocator.apply(...)`.
    pub fn record(&self, intent: &AllocationIntent) -> Result<(), IntentError> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let path = self.path_for(&intent.attempt_key)?;
        let bytes = serde_json::to_vec_pretty(intent).map_err(|source| IntentError::Codec {
            path: path.clone(),
            source,
        })?;
        durable::replace(&path, &bytes)?;
        Ok(())
    }

    /// Reads one unsettled intent by `attempt_key`, if still present on disk.
    pub fn get(&self, attempt_key: &str) -> Result<Option<AllocationIntent>, IntentError> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let path = self.path_for(attempt_key)?;
        match std::fs::read(&path) {
            Ok(bytes) => {
                let intent = serde_json::from_slice(&bytes)
                    .map_err(|source| IntentError::Codec { path, source })?;
                Ok(Some(intent))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(IntentError::Io { path, source }),
        }
    }

    /// Marks the intent for `attempt_key` settled by durably removing its pending record.
    pub fn mark_settled(&self, attempt_key: &str) -> Result<(), IntentError> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let path = self.path_for(attempt_key)?;
        durable::remove(&path)?;
        Ok(())
    }

    /// Marks the intent for `attempt_key` abandoned/reconciled by durably removing its record.
    pub fn mark_abandoned(&self, attempt_key: &str) -> Result<(), IntentError> {
        self.mark_settled(attempt_key)
    }

    /// Lists every unsettled intent currently persisted on disk, sorted by `created_at` then
    /// `attempt_key`. Ignores temporary `.tmp` siblings left behind by an interrupted write.
    pub fn list_unsettled(&self) -> Result<Vec<AllocationIntent>, IntentError> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let entries = std::fs::read_dir(&self.dir).map_err(|source| IntentError::Io {
            path: self.dir.clone(),
            source,
        })?;
        let mut intents = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| IntentError::Io {
                path: self.dir.clone(),
                source,
            })?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let bytes = std::fs::read(&path).map_err(|source| IntentError::Io {
                path: path.clone(),
                source,
            })?;
            let intent: AllocationIntent =
                serde_json::from_slice(&bytes).map_err(|source| IntentError::Codec {
                    path: path.clone(),
                    source,
                })?;
            intents.push(intent);
        }
        intents.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.attempt_key.cmp(&b.attempt_key))
        });
        Ok(intents)
    }
}

/// Maps an instance's [`IdleAction`] policy to the provider-side [`ReapAction`] sent on create.
pub fn reap_action_for(idle_action: IdleAction) -> ReapAction {
    match idle_action {
        IdleAction::Stop => ReapAction::Stop,
        IdleAction::Delete => ReapAction::Delete,
    }
}

/// Stamps Forge ownership/attempt metadata, `reap_action`, optional `ttl_seconds`, and optional
/// `lease_until` onto an [`AllocationRequest::Create`] before invoking `allocator.plan/apply`.
pub fn stamp_create_request(
    request: &mut AllocationRequest,
    attempt_key: &str,
    idle_action: IdleAction,
    ttl_seconds: Option<u64>,
    lease_until: Option<Timestamp>,
) {
    if let AllocationRequest::Create {
        metadata,
        ttl_seconds: req_ttl,
        reap_action,
        lease_until: req_lease,
        ..
    } = request
    {
        metadata.insert(ATTEMPT_METADATA_KEY.to_owned(), attempt_key.to_owned());
        metadata.insert(
            MANAGED_METADATA_KEY.to_owned(),
            MANAGED_METADATA_VALUE.to_owned(),
        );
        if reap_action.is_none() {
            *reap_action = Some(reap_action_for(idle_action));
        }
        if let Some(action) = *reap_action {
            metadata
                .entry(crate::reap::META_REAP_ACTION.to_owned())
                .or_insert_with(|| action.as_str().to_owned());
        }
        if req_ttl.is_none() {
            *req_ttl = ttl_seconds;
        }
        if req_lease.is_none() {
            *req_lease = lease_until;
        }
        if let Some(lease) = *req_lease {
            metadata
                .entry(crate::reap::META_LEASE_UNTIL.to_owned())
                .or_insert_with(|| lease.to_string());
        }
    }
}

/// Finds a resource in `page` whose `metadata["sw.attempt"]` matches `attempt_key`.
pub fn find_by_attempt_metadata(page: &InventoryPage, attempt_key: &str) -> Option<Resource> {
    page.resources
        .iter()
        .find(|r| r.metadata.get(ATTEMPT_METADATA_KEY).map(String::as_str) == Some(attempt_key))
        .cloned()
}

/// Callback recording a non-default context binding `(bare_name, context)` durably before an
/// adopted startup intent is marked settled.
pub type ContextRecorder = Arc<dyn Fn(&str, &str) -> Result<(), String> + Send + Sync>;

/// Provider traits needed to reconcile unsettled write-ahead allocation intents for one instance.
#[derive(Clone)]
pub struct IntentProvider {
    pub inventory: Arc<dyn Inventory>,
    pub allocator: Option<Arc<dyn Allocator>>,
    pub captures: Option<Arc<dyn Captures>>,
    pub lifecycle: Option<Arc<dyn Lifecycle>>,
    pub record_context: Option<ContextRecorder>,
}

impl fmt::Debug for IntentProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntentProvider")
            .field("allocator", &self.allocator.is_some())
            .field("captures", &self.captures.is_some())
            .field("lifecycle", &self.lifecycle.is_some())
            .field("record_context", &self.record_context.is_some())
            .finish_non_exhaustive()
    }
}

/// Resolution produced for one unsettled intent during startup/resume reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentResolution {
    /// Found the resource already created for this attempt; adopted cleanly and marked settled.
    Adopted {
        intent: AllocationIntent,
        resource: Box<Resource>,
        adopted_via_lifecycle: bool,
    },
    /// Confirmed absent from complete provider inventory; marked abandoned so no orphan remains.
    Abandoned {
        intent: AllocationIntent,
        reason: String,
    },
    /// Provider lookup was inconclusive (pending, unavailable, or incomplete inventory); kept
    /// on disk for a future reconciliation pass.
    StillPending {
        intent: AllocationIntent,
        reason: String,
    },
}

/// Helper to surface a provider error on an auth failure without discarding context.
pub(crate) fn is_refused(err: &ProviderError) -> bool {
    matches!(err, ProviderError::Refused(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_create_request_sets_attempt_managed_and_reap_action() {
        let mut req = AllocationRequest::create(Some("sbx-1".into()), Spec::default(), None);
        let lease: Timestamp = "2026-11-26T22:00:00Z".parse().unwrap();
        stamp_create_request(
            &mut req,
            "0123456789abcdef0123456789abcdef",
            IdleAction::Delete,
            Some(3600),
            Some(lease),
        );
        let AllocationRequest::Create {
            metadata,
            ttl_seconds,
            reap_action,
            lease_until,
            ..
        } = req
        else {
            panic!("expected create request");
        };
        assert_eq!(
            metadata.get(ATTEMPT_METADATA_KEY).map(String::as_str),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            metadata.get(MANAGED_METADATA_KEY).map(String::as_str),
            Some(MANAGED_METADATA_VALUE)
        );
        assert_eq!(reap_action, Some(ReapAction::Delete));
        assert_eq!(ttl_seconds, Some(3600));
        assert_eq!(lease_until, Some(lease));
    }

    #[test]
    fn intent_store_persists_lists_and_settles_durably() {
        let dir = tempfile::tempdir().unwrap();
        let store = IntentStore::open(dir.path().join("intents")).unwrap();
        let ts: Timestamp = "2026-11-26T18:00:00Z".parse().unwrap();
        let intent = AllocationIntent {
            attempt_key: "aaaa1111bbbb2222cccc3333dddd4444".into(),
            target_name: "dev-1".into(),
            provider_instance: InstanceId::new("boat").unwrap(),
            created_at: ts,
            operation_id: OperationId::from_parts(ts, 7),
            restart: 0,
            fence: 1,
            request: None,
            snapshot_recorded: false,
            effective_metadata: BTreeMap::new(),
            effective_lease_until: None,
            effective_reap_action: None,
        };
        store.record(&intent).unwrap();
        assert_eq!(
            store.get(&intent.attempt_key).unwrap(),
            Some(intent.clone())
        );

        // Reopen from disk to prove durability across process restarts.
        let reopened = IntentStore::open(dir.path().join("intents")).unwrap();
        assert_eq!(reopened.list_unsettled().unwrap(), vec![intent.clone()]);

        reopened.mark_settled(&intent.attempt_key).unwrap();
        assert!(reopened.list_unsettled().unwrap().is_empty());
        assert_eq!(reopened.get(&intent.attempt_key).unwrap(), None);
    }

    #[tokio::test]
    async fn reconcile_unsettled_intents_replays_recorded_snapshot() {
        use sw_compute::{
            AllocationPlan, AllocationReceipt, CoverageScope, InventoryPage, InventoryQuery,
            LookupContext, MachineState, PageCoverage, Platform, ResourceGeneration, ResourceId,
        };
        use sw_kernel_types::{
            CoverageStatus, DaemonId, DaemonIdentity, Disposition, EffectFuture, Observation,
            Receipt,
        };

        struct RecordingProvider {
            seen: Mutex<Vec<AllocationRequest>>,
        }
        impl Inventory for RecordingProvider {
            fn observe<'a>(
                &'a self,
                _: InventoryQuery,
            ) -> EffectFuture<'a, Result<InventoryPage, ProviderError>> {
                Box::pin(async {
                    Ok(InventoryPage {
                        resources: Vec::new(),
                        coverage: vec![PageCoverage {
                            scope: CoverageScope::Inventory,
                            status: CoverageStatus::Checked,
                            complete: true,
                            detail: None,
                        }],
                        etag: None,
                        not_modified: false,
                    })
                })
            }
        }
        impl Allocator for RecordingProvider {
            fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
                Ok(AllocationPlan {
                    request,
                    detail: serde_json::json!({}),
                })
            }
            fn apply<'a>(
                &'a self,
                _: &'a OperationContext,
                _: AllocationPlan,
            ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
                unreachable!()
            }
            fn reconcile<'a>(
                &'a self,
                _: &'a LookupContext,
                request: &'a AllocationRequest,
            ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
                self.seen.lock().unwrap().push(request.clone());
                let res = Resource {
                    id: ResourceId("res_snap".into()),
                    name: "snap-vm".into(),
                    external_id: None,
                    generation: ResourceGeneration(1),
                    state: MachineState::Stopped,
                    platform: Platform {
                        os: "linux".into(),
                        arch: "amd64".into(),
                    },
                    memory_mib: Some(2048),
                    actions: sw_compute::LifecycleAction::both(),
                    idle_since: None,
                    provenance: None,
                    channel: None,
                    address: None,
                    metadata: BTreeMap::new(),
                };
                let mut out = serde_json::Map::new();
                out.insert("resource".into(), serde_json::to_value(&res).unwrap());
                Box::pin(async move {
                    Ok(Disposition::Completed {
                        outcome: Receipt {
                            provider: "boat".into(),
                            output: out,
                            native: serde_json::json!({}),
                            summary: "ok".into(),
                            resource_generation: Some(1),
                        },
                        observation: Observation {
                            provider: "boat".into(),
                            native: serde_json::json!({}),
                        },
                    })
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let store = IntentStore::open(dir.path().join("intents")).unwrap();
        let ts: Timestamp = "2026-11-28T10:05:00Z".parse().unwrap();
        let lease: Timestamp = "2026-11-28T10:20:00Z".parse().unwrap();
        let inst_id = InstanceId::new("boat").unwrap();

        let with_lease = AllocationIntent {
            attempt_key: "snap-with-lease".into(),
            target_name: "snap-vm".into(),
            provider_instance: inst_id.clone(),
            created_at: ts,
            operation_id: OperationId::from_parts(ts, 1),
            restart: 0,
            fence: 1,
            request: None,
            snapshot_recorded: true,
            effective_metadata: BTreeMap::from([("sw.context".into(), "acme".into())]),
            effective_lease_until: Some(lease),
            effective_reap_action: Some(ReapAction::Delete),
        };
        let without_lease = AllocationIntent {
            attempt_key: "snap-no-lease".into(),
            target_name: "snap-vm".into(),
            provider_instance: inst_id.clone(),
            created_at: ts,
            operation_id: OperationId::from_parts(ts, 2),
            restart: 0,
            fence: 1,
            request: None,
            snapshot_recorded: true,
            effective_metadata: BTreeMap::from([
                ("sw.context".into(), "beta".into()),
                (crate::reap::META_LEASE_UNTIL.into(), "stale".into()),
            ]),
            effective_lease_until: None,
            effective_reap_action: Some(ReapAction::Stop),
        };
        store.record(&with_lease).unwrap();
        store.record(&without_lease).unwrap();

        let prov = Arc::new(RecordingProvider {
            seen: Mutex::new(Vec::new()),
        });
        let providers = BTreeMap::from([(
            inst_id,
            IntentProvider {
                inventory: prov.clone(),
                allocator: Some(prov.clone()),
                captures: None,
                lifecycle: None,
                record_context: None,
            },
        )]);
        let daemon = DaemonIdentity::alone(DaemonId::from_parts(ts, 1));
        let results = reconcile_unsettled_intents(&store, &providers, &daemon)
            .await
            .unwrap();
        assert_eq!(results.len(), 2);
        let seen = prov.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        // Sorted by attempt_key: "snap-no-lease" then "snap-with-lease".
        match &seen[0] {
            AllocationRequest::Create {
                metadata,
                reap_action,
                lease_until,
                ..
            } => {
                assert_eq!(metadata.get("sw.context").map(String::as_str), Some("beta"));
                assert_eq!(*lease_until, None);
                assert!(!metadata.contains_key(crate::reap::META_LEASE_UNTIL));
                assert_eq!(*reap_action, Some(ReapAction::Stop));
            }
            other => panic!("unexpected: {other:?}"),
        }
        match &seen[1] {
            AllocationRequest::Create {
                metadata,
                reap_action,
                lease_until,
                ..
            } => {
                assert_eq!(metadata.get("sw.context").map(String::as_str), Some("acme"));
                assert_eq!(*lease_until, Some(lease));
                assert_eq!(
                    metadata
                        .get(crate::reap::META_LEASE_UNTIL)
                        .map(String::as_str),
                    Some("2026-11-28T10:20:00Z")
                );
                assert_eq!(*reap_action, Some(ReapAction::Delete));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}

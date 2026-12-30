//! The family-facing daemon handle: read-only access to daemon identity, clock, Views,
//! Operation summaries and grant standing without depending on `forge-core`'s driver loop
//! or `forge-kernel`.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use jiff::Timestamp;
use serde_json::{Map, Value};
use sw_kernel_types::checkpoint::Seal;
use sw_kernel_types::{
    CapabilityName, ClockGap, ContextId, Cursor, DaemonId, DecisionId, Delegation, Epoch,
    IntentKey, OperationId, OperationState, Principal, RecordedClockGap, Scope, ViewPage,
    ViewRequest,
};

use crate::error::CoreError;

/// A boxed future returned across the [`DaemonHandle`] trait boundary.
pub type ComposeFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Who this daemon is, for this epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonInfo {
    pub id: DaemonId,
    pub epoch: Epoch,
    /// This epoch's lifetime Operation, which a give-way is delivered to.
    pub lifetime: OperationId,
    pub build: String,
    pub started: Timestamp,
    /// The adapter revisions the lifetime pins, such as the journal exports'.
    pub protocol: BTreeMap<String, String>,
}

/// The projection of an Operation that family handlers read.
#[derive(Debug, Clone, PartialEq)]
pub struct OperationSummary {
    pub id: OperationId,
    pub parent: Option<OperationId>,
    pub context: ContextId,
    pub capability: CapabilityName,
    pub principal: Principal,
    pub delegation: Option<Delegation>,
    pub arguments: Value,
    pub accepted_at: Timestamp,
    pub state: OperationState,
    pub result_output: Option<Map<String, Value>>,
    /// The checkpoint seal recorded on the Operation's result entry, if any.
    pub sealed: Option<Seal>,
}

impl OperationSummary {
    /// Whether the Operation has settled.
    pub fn settled(&self) -> bool {
        matches!(self.state, OperationState::Settled(_))
    }

    /// Whether the Operation has recorded a result.
    pub fn has_result(&self) -> bool {
        self.result_output.is_some()
    }
}

/// The last sealed checkpoint of a resource, as read by family handlers.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckpointSummary {
    pub checkpoint: OperationId,
    pub resource: String,
    pub boundary: Cursor,
    pub capture: Value,
}

/// The object-safe seam `forge-core::Daemon` implements so family handlers can query the
/// daemon without depending on `forge-core` or `forge-kernel`.
pub trait DaemonHandle: Send + Sync + fmt::Debug {
    fn info(&self) -> &DaemonInfo;
    fn now(&self) -> Timestamp;
    fn view<'a>(&'a self, request: ViewRequest) -> ComposeFuture<'a, Result<ViewPage, CoreError>>;
    /// One View page as a client reads it: this daemon's rows plus any replicated peer rows
    /// for catalogue Views, falling back to [`Self::view`] when no catalogue is attached.
    fn catalogue_view<'a>(
        &'a self,
        request: ViewRequest,
    ) -> ComposeFuture<'a, Result<ViewPage, CoreError>> {
        self.view(request)
    }
    /// Resource owners reported by the enrolled daemons in their latest heartbeats.
    fn peer_owned_resources(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }
    fn by_key<'a>(
        &'a self,
        scope: Scope,
        key: IntentKey,
    ) -> ComposeFuture<'a, Result<Option<OperationId>, CoreError>>;
    fn operation_summary<'a>(
        &'a self,
        id: OperationId,
    ) -> ComposeFuture<'a, Result<Option<OperationSummary>, CoreError>>;
    fn operations_of<'a>(
        &'a self,
        capabilities: Vec<CapabilityName>,
    ) -> ComposeFuture<'a, Result<Vec<OperationSummary>, CoreError>>;
    fn grant_holds<'a>(
        &'a self,
        granted_by: DecisionId,
    ) -> ComposeFuture<'a, Result<bool, CoreError>>;
    fn checkpoint<'a>(
        &'a self,
        resource: &'a str,
    ) -> ComposeFuture<'a, Result<Option<CheckpointSummary>, CoreError>>;
    fn snapshot_store_into<'a>(&'a self, path: &'a Path) -> ComposeFuture<'a, Result<(), String>>;
    /// The most recently reported wall-clock / sleep gap in this daemon epoch, if any.
    fn last_clock_gap<'a>(&'a self) -> ComposeFuture<'a, Result<Option<ClockGap>, CoreError>> {
        Box::pin(async { Ok(None) })
    }
    /// Every timestamped clock gap observed at or after `since` in this daemon epoch.
    fn clock_gaps_since<'a>(
        &'a self,
        since: Timestamp,
    ) -> ComposeFuture<'a, Result<Vec<RecordedClockGap>, CoreError>> {
        let _ = since;
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// A cloneable family-facing handle to the running daemon.
#[derive(Debug, Clone)]
pub struct FamilyDaemon(Arc<dyn DaemonHandle>);

impl FamilyDaemon {
    pub fn new(handle: Arc<dyn DaemonHandle>) -> Self {
        Self(handle)
    }

    pub fn info(&self) -> &DaemonInfo {
        self.0.info()
    }

    pub fn now(&self) -> Timestamp {
        self.0.now()
    }

    pub async fn view(&self, request: ViewRequest) -> Result<ViewPage, CoreError> {
        self.0.view(request).await
    }

    pub async fn catalogue_view(&self, request: ViewRequest) -> Result<ViewPage, CoreError> {
        self.0.catalogue_view(request).await
    }

    pub fn peer_owned_resources(&self) -> BTreeMap<String, String> {
        self.0.peer_owned_resources()
    }

    pub async fn by_key(
        &self,
        scope: Scope,
        key: IntentKey,
    ) -> Result<Option<OperationId>, CoreError> {
        self.0.by_key(scope, key).await
    }

    pub async fn operation(&self, id: OperationId) -> Result<Option<OperationSummary>, CoreError> {
        self.0.operation_summary(id).await
    }

    pub async fn operations_of(
        &self,
        capabilities: Vec<CapabilityName>,
    ) -> Result<Vec<OperationSummary>, CoreError> {
        self.0.operations_of(capabilities).await
    }

    pub async fn grant_holds(&self, granted_by: DecisionId) -> Result<bool, CoreError> {
        self.0.grant_holds(granted_by).await
    }

    pub async fn checkpoint(&self, resource: &str) -> Result<Option<CheckpointSummary>, CoreError> {
        self.0.checkpoint(resource).await
    }

    pub async fn snapshot_store_into(&self, path: &Path) -> Result<(), String> {
        self.0.snapshot_store_into(path).await
    }

    pub async fn last_clock_gap(&self) -> Result<Option<ClockGap>, CoreError> {
        self.0.last_clock_gap().await
    }

    pub async fn clock_gaps_since(
        &self,
        since: Timestamp,
    ) -> Result<Vec<RecordedClockGap>, CoreError> {
        self.0.clock_gaps_since(since).await
    }
}

/// Reads a single page using `request`, mapping `SW_VIEW_UNKNOWN` to `Ok(None)`.
pub async fn read_view_page(
    daemon: &FamilyDaemon,
    request: ViewRequest,
) -> Result<Option<ViewPage>, CoreError> {
    match daemon.view(request).await {
        Ok(page) => Ok(Some(page)),
        Err(CoreError::Refused(refusal))
            if refusal.reason == sw_kernel_types::reason::SW_VIEW_UNKNOWN =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Reads the raw rows of View `name` with a default [`ViewRequest`], returning `Ok(None)` when
/// the composition serves no such View (`SW_VIEW_UNKNOWN`).
pub async fn read_view(daemon: &FamilyDaemon, name: &str) -> Result<Option<Vec<Value>>, CoreError> {
    let request = ViewRequest {
        view: name.into(),
        ..ViewRequest::default()
    };
    Ok(read_view_page(daemon, request).await?.map(|page| page.rows))
}

/// Reads each row's `"current"` payload from View `name` with a default [`ViewRequest`],
/// returning `Ok(None)` when the composition serves no such View (`SW_VIEW_UNKNOWN`).
pub async fn view_rows(daemon: &FamilyDaemon, name: &str) -> Result<Option<Vec<Value>>, CoreError> {
    Ok(read_view(daemon, name).await?.map(|rows| {
        rows.into_iter()
            .filter_map(|row| row.get("current").cloned())
            .collect()
    }))
}

/// The family-facing daemon handle slot: empty until the driver starts.
#[derive(Debug, Clone, Default)]
pub struct FamilyDaemonSlot(Arc<OnceLock<FamilyDaemon>>);

impl FamilyDaemonSlot {
    /// The daemon, once the driver started.
    pub fn get(&self) -> Option<&FamilyDaemon> {
        self.0.get()
    }

    /// Populates the slot when the driver starts.
    pub fn fill(&self, daemon: &FamilyDaemon) {
        let _ = self.0.set(daemon.clone());
    }
}

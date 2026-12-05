//! Live transport stream registry, in-flight exchange counter, and `DaemonLoad` projection
//! (Observability Phase 1 Item 5 / F27).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_core::{Daemon, Load};
use sw_kernel::{Budget, Cursor, OperationId, ViewRequest};

/// Default per-subscriber byte lag cap before a slow stream is cut with a `resnapshot` frame
/// (F27). Paired with bounded SSE socket `SO_SNDBUF` (<= 16 KiB), a stalled or slow subscriber
/// hits resnapshot well below ~128 KiB instead of filling multi-MB loopback socket buffers,
/// while preserving ~250+ frames of burst headroom for fast subscribers.
pub const MAX_LAG_BYTES: usize = 96 << 10;

/// One active event stream as reported in `DaemonLoad.streams`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamMetrics {
    pub operation: Option<OperationId>,
    pub since: Timestamp,
    pub acknowledged: u64,
    /// `None` for remote replicated operation streams (per contract).
    pub lag_frames: Option<u64>,
}

/// Live transport & daemon load metrics populated onto the `daemon` View's `load` row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadMetrics {
    pub parked: usize,
    pub exchanges: usize,
    pub detached: usize,
    pub streams: Vec<StreamMetrics>,
}

#[derive(Debug)]
struct StreamState {
    operation: Option<OperationId>,
    since: Timestamp,
    acknowledged: Arc<AtomicU64>,
    remote: bool,
}

/// Tracks every open SSE event stream on one [`crate::Transport`] without holding locks across
/// `.await` points or producer notifications.
#[derive(Debug, Default)]
pub(crate) struct StreamRegistry {
    next_id: AtomicU64,
    active: Mutex<BTreeMap<u64, StreamState>>,
}

impl StreamRegistry {
    pub(crate) fn register(
        self: &Arc<Self>,
        operation: Option<OperationId>,
        since: Timestamp,
        initial_seq: u64,
        remote: bool,
    ) -> StreamGuard {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let acknowledged = Arc::new(AtomicU64::new(initial_seq));
        {
            let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
            active.insert(
                id,
                StreamState {
                    operation,
                    since,
                    acknowledged: acknowledged.clone(),
                    remote,
                },
            );
        }
        StreamGuard {
            id,
            acknowledged,
            registry: self.clone(),
        }
    }

    /// Snapshots all active streams oldest-first against `newest_seq`.
    pub(crate) fn snapshot(&self, newest_seq: u64) -> Vec<StreamMetrics> {
        let active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        active
            .values()
            .map(|entry| {
                let acknowledged = entry.acknowledged.load(Ordering::Acquire);
                StreamMetrics {
                    operation: entry.operation,
                    since: entry.since,
                    acknowledged,
                    lag_frames: (!entry.remote).then(|| newest_seq.saturating_sub(acknowledged)),
                }
            })
            .collect()
    }
}

/// RAII handle that deregisters a stream on drop and updates its acknowledged sequence lock-free.
#[derive(Debug)]
pub(crate) struct StreamGuard {
    id: u64,
    acknowledged: Arc<AtomicU64>,
    registry: Arc<StreamRegistry>,
}

impl StreamGuard {
    pub(crate) fn acknowledge(&self, seq: u64) {
        self.acknowledged.fetch_max(seq, Ordering::AcqRel);
    }
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let mut active = self
            .registry
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        active.remove(&self.id);
    }
}

/// Lock-free counter for in-flight transport exchanges (e.g. carried proxy calls).
#[derive(Debug, Default)]
pub(crate) struct ExchangeCounter(AtomicUsize);

impl ExchangeCounter {
    pub(crate) fn active(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }

    pub(crate) fn track(self: &Arc<Self>) -> ExchangeGuard {
        self.0.fetch_add(1, Ordering::AcqRel);
        ExchangeGuard(self.clone())
    }
}

#[derive(Debug)]
pub(crate) struct ExchangeGuard(Arc<ExchangeCounter>);

impl Drop for ExchangeGuard {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Reads live `LoadMetrics` and the newest cursor for `GET /v1/daemon`.
pub(crate) async fn collect_load_metrics(
    daemon: &Daemon,
    load: &Load,
    registry: &StreamRegistry,
    exchanges: &ExchangeCounter,
    fleet_exchanges: usize,
) -> Result<(Cursor, LoadMetrics), sw_core::CoreError> {
    let gens = daemon
        .view(ViewRequest {
            view: "generations".into(),
            operation: None,
            budget: Budget {
                rows: Some(256),
                bytes: None,
            },
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await?;
    let mut open_ops = 0usize;
    for row in &gens.rows {
        if let Some(ops) = row.get("operations").and_then(Value::as_array) {
            open_ops = open_ops.saturating_add(ops.len());
        }
    }
    let in_flight_total: usize = load.in_flight.values().copied().sum();
    let parked = open_ops.saturating_sub(in_flight_total);
    let mut detached = 0usize;
    if let Ok(ownership) = daemon
        .view(ViewRequest {
            view: sw_kernel::ledger::VIEW.into(),
            operation: None,
            budget: Budget {
                rows: Some(256),
                bytes: None,
            },
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
    {
        for row in &ownership.rows {
            if let Some(unknowns) = row.get("unknown").and_then(Value::as_array) {
                detached = detached.saturating_add(unknowns.len());
            }
        }
    }
    let newest_seq = daemon
        .feed()
        .newest()
        .map_or(gens.cursor.seq.get(), |c| c.seq.get());
    let metrics = LoadMetrics {
        parked,
        exchanges: fleet_exchanges.saturating_add(exchanges.active()),
        detached,
        streams: registry.snapshot(newest_seq),
    };
    Ok((gens.cursor, metrics))
}

/// Formats `load` + live `metrics` as the contract's `DaemonLoad` JSON object.
pub(crate) fn daemon_load_json(load: &Load, metrics: &LoadMetrics) -> Value {
    let in_flight: BTreeMap<&str, usize> = load
        .in_flight
        .iter()
        .map(|(class, n)| (class.as_str(), *n))
        .collect();
    let streams: Vec<Value> = metrics
        .streams
        .iter()
        .map(|s| {
            let mut item = Map::new();
            if let Some(op) = s.operation {
                item.insert("operation".into(), json!(op.to_string()));
            }
            item.insert("since".into(), json!(s.since));
            item.insert("acknowledged".into(), json!(s.acknowledged));
            if let Some(lag) = s.lag_frames {
                item.insert("lag_frames".into(), json!(lag));
            }
            Value::Object(item)
        })
        .collect();
    json!({
        "queue_depth": load.queue_depth,
        "parked": metrics.parked,
        "in_flight": in_flight,
        "exchanges": metrics.exchanges,
        "detached": metrics.detached,
        "steps": {
            "count": load.steps.count,
            "last_ms": load.steps.last_ms,
            "p95_ms": load.steps.p95_ms,
        },
        "streams": streams,
    })
}

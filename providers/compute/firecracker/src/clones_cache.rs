//! Short-lived cache of `GET /v1/generation-clones` records keyed by the active
//! machines observed from `GET /v1/observations`.
//!
//! `sw-machined`'s `/v1/generation-clones` endpoint scans historical clone records
//! on disk and can take ~1s per call when a host has accumulated many clones. Once
//! a clone reaches `CloneStage::Ready`, its provenance record is immutable, so
//! subsequent `managed()` / `find()` sweeps whose active machines are all already
//! covered by the cached snapshot can avoid re-fetching the full clone log.
//!
//! Concurrent cache misses coalesce behind a single in-flight fetch (single-flight),
//! and deterministic client-side refusals (`4xx`, such as a legacy daemon's `409`)
//! back off exponentially so polling loops cannot turn a refusal into a retry storm.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use jiff::{SignedDuration, Timestamp};

use crate::client::{Runtime, RuntimeError};
use crate::wire::{GenerationClone, GenerationCloneExt as _, Observation};

/// Maximum age of a cached `/v1/generation-clones` snapshot before refreshing.
/// Safe to keep warm across lifecycle flows because [`get`] misses immediately whenever
/// `GET /v1/observations` reports any non-retired machine not yet covered by `covered_ids`.
pub(crate) const CLONES_TTL: SignedDuration = SignedDuration::from_secs(300);

/// Initial backoff after a deterministic `4xx` refusal from `/v1/generation-clones`.
pub(crate) const FAILURE_BACKOFF_INITIAL: SignedDuration = SignedDuration::from_secs(5);

/// Maximum backoff after repeated consecutive `4xx` refusals.
pub(crate) const FAILURE_BACKOFF_MAX: SignedDuration = SignedDuration::from_secs(60);

/// Thread-safe cache, negative backoff, and single-flight coordinator for `/v1/generation-clones`.
#[derive(Default)]
pub(crate) struct ClonesCache {
    inner: Mutex<CacheInner>,
}

impl ClonesCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

#[derive(Default)]
struct CacheInner {
    snapshot: Option<CachedClones>,
    failure: Option<CachedFailure>,
    in_flight: Option<Arc<InFlight>>,
}

/// Snapshot of `/v1/generation-clones` alongside the active machine IDs it covers.
struct CachedClones {
    fetched_at: Timestamp,
    clones: Vec<GenerationClone>,
    /// Machine IDs whose provenance status is settled in `clones` (either a `Ready`
    /// clone or an unmanaged machine observed when no pending clone existed for it).
    covered_ids: BTreeSet<String>,
}

struct CachedFailure {
    failed_at: Timestamp,
    backoff: SignedDuration,
    error: RuntimeError,
}

struct InFlight {
    state: Mutex<FlightState>,
}

#[derive(Default)]
struct FlightState {
    closed: bool,
    outcome: Option<Result<Vec<GenerationClone>, RuntimeError>>,
    waiters: Vec<Waker>,
}

impl InFlight {
    fn new() -> Self {
        Self {
            state: Mutex::new(FlightState::default()),
        }
    }

    fn complete(&self, outcome: Option<Result<Vec<GenerationClone>, RuntimeError>>) {
        let waiters = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.closed {
                return;
            }
            guard.closed = true;
            guard.outcome = outcome;
            std::mem::take(&mut guard.waiters)
        };
        for waker in waiters {
            waker.wake();
        }
    }
}

struct WaitFlight {
    flight: Arc<InFlight>,
}

impl Future for WaitFlight {
    type Output = Result<Option<Result<Vec<GenerationClone>, RuntimeError>>, RuntimeError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self
            .flight
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.closed {
            return Poll::Ready(Ok(guard.outcome.clone()));
        }
        if !guard.waiters.iter().any(|w| w.will_wake(cx.waker())) {
            guard.waiters.push(cx.waker().clone());
        }
        Poll::Pending
    }
}

/// RAII guard ensuring an abandoned leader always clears `in_flight` and wakes waiters.
#[must_use]
struct FlightGuard<'a> {
    cache: &'a ClonesCache,
    flight: Arc<InFlight>,
    finished: bool,
}

impl<'a> FlightGuard<'a> {
    fn finish(mut self, outcome: Result<Vec<GenerationClone>, RuntimeError>) {
        self.finished = true;
        {
            let mut guard = self
                .cache
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard
                .in_flight
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.flight))
            {
                guard.in_flight = None;
            }
        }
        self.flight.complete(Some(outcome));
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        {
            let mut guard = self
                .cache
                .inner
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard
                .in_flight
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.flight))
            {
                guard.in_flight = None;
            }
        }
        self.flight.complete(None);
    }
}

fn is_cacheable_refusal(err: &RuntimeError) -> bool {
    matches!(err, RuntimeError::Refused { status, .. } if (400..500).contains(status))
}

fn snapshot_hit(
    snapshot: Option<&CachedClones>,
    configured: &BTreeSet<String>,
    machines: &[Observation],
    now: Timestamp,
) -> Option<Vec<GenerationClone>> {
    let cached = snapshot?;
    let age = now.duration_since(cached.fetched_at);
    if age < SignedDuration::ZERO || age >= CLONES_TTL {
        return None;
    }
    let all_covered = machines
        .iter()
        .filter(|obs| obs.retirement.is_none())
        .all(|obs| {
            configured.contains(&obs.machine.id) || cached.covered_ids.contains(&obs.machine.id)
        });
    all_covered.then(|| cached.clones.clone())
}

fn active_failure(failure: Option<&CachedFailure>, now: Timestamp) -> Option<RuntimeError> {
    let cached = failure?;
    let age = now.duration_since(cached.failed_at);
    if age >= SignedDuration::ZERO && age < cached.backoff {
        Some(cached.error.clone())
    } else {
        None
    }
}

enum LookupStep {
    Hit(Vec<GenerationClone>),
    BackedOff(RuntimeError),
    Wait(Arc<InFlight>),
    Lead(Arc<InFlight>),
}

/// Returns cached clones when fresh and complete for `machines`, otherwise fetches
/// `/v1/generation-clones` from `runtime` (coalescing concurrent misses) and updates the cache.
pub(crate) async fn load(
    cache: &ClonesCache,
    runtime: &Runtime,
    configured: &BTreeSet<String>,
    machines: &[Observation],
    now: Timestamp,
    deadline: Option<Timestamp>,
) -> Result<Vec<GenerationClone>, RuntimeError> {
    loop {
        let step = {
            let mut guard = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(clones) = snapshot_hit(guard.snapshot.as_ref(), configured, machines, now) {
                LookupStep::Hit(clones)
            } else if let Some(err) = active_failure(guard.failure.as_ref(), now) {
                LookupStep::BackedOff(err)
            } else if let Some(flight) = guard.in_flight.as_ref() {
                LookupStep::Wait(Arc::clone(flight))
            } else {
                let flight = Arc::new(InFlight::new());
                guard.in_flight = Some(Arc::clone(&flight));
                LookupStep::Lead(flight)
            }
        };

        match step {
            LookupStep::Hit(clones) => return Ok(clones),
            LookupStep::BackedOff(err) => return Err(err),
            LookupStep::Wait(flight) => {
                let waited = crate::client::bounded(
                    runtime.clock(),
                    deadline,
                    "generation clones",
                    WaitFlight { flight },
                )
                .await?;
                if let Some(outcome) = waited {
                    return outcome;
                }
                // Leader was cancelled before publishing; loop to re-check or take over.
            }
            LookupStep::Lead(flight) => {
                let guard = FlightGuard {
                    cache,
                    flight,
                    finished: false,
                };
                let result = runtime.generation_clones(deadline).await;
                match &result {
                    Ok(fetched) => store(cache, machines, fetched, now),
                    Err(err) if is_cacheable_refusal(err) => record_failure(cache, err, now),
                    Err(_) => {}
                }
                guard.finish(result.clone());
                return result;
            }
        }
    }
}

/// Returns cached clones when the snapshot is fresh and covers every active
/// (non-retired) observed machine.
pub(crate) fn get(
    cache: &ClonesCache,
    configured: &BTreeSet<String>,
    machines: &[Observation],
    now: Timestamp,
) -> Option<Vec<GenerationClone>> {
    let guard = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
    snapshot_hit(guard.snapshot.as_ref(), configured, machines, now)
}

/// Stores a fresh `/v1/generation-clones` response alongside the active machines
/// observed in the same sweep.
pub(crate) fn store(
    cache: &ClonesCache,
    machines: &[Observation],
    clones: &[GenerationClone],
    now: Timestamp,
) {
    let mut pending_ids = BTreeSet::new();
    let mut covered_ids = BTreeSet::new();
    for clone in clones {
        if clone.is_settled() {
            covered_ids.insert(clone.machine.id.clone());
        } else {
            pending_ids.insert(clone.machine.id.clone());
        }
    }
    for id in &pending_ids {
        covered_ids.remove(id);
    }
    for obs in machines {
        if obs.retirement.is_none() && !pending_ids.contains(&obs.machine.id) {
            covered_ids.insert(obs.machine.id.clone());
        }
    }
    let mut guard = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
    guard.failure = None;
    guard.snapshot = Some(CachedClones {
        fetched_at: now,
        clones: clones.to_vec(),
        covered_ids,
    });
}

fn record_failure(cache: &ClonesCache, err: &RuntimeError, now: Timestamp) {
    let mut guard = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
    let next_backoff = match guard.failure.as_ref() {
        Some(prev) => {
            let doubled = prev.backoff.saturating_add(prev.backoff);
            doubled.min(FAILURE_BACKOFF_MAX)
        }
        None => FAILURE_BACKOFF_INITIAL,
    };
    guard.failure = Some(CachedFailure {
        failed_at: now,
        backoff: next_backoff,
        error: err.clone(),
    });
}

/// Updates an existing cached snapshot after a clone mutation returns its record.
pub(crate) fn record_clone(cache: &ClonesCache, clone: &GenerationClone) {
    let mut guard = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
    guard.failure = None;
    let Some(cached) = guard.snapshot.as_mut() else {
        return;
    };
    if let Some(existing) = cached.clones.iter_mut().find(|c| c.id == clone.id) {
        *existing = clone.clone();
    } else {
        cached.clones.push(clone.clone());
    }
    if clone.is_settled() {
        cached.covered_ids.insert(clone.machine.id.clone());
    } else {
        cached.covered_ids.remove(&clone.machine.id);
    }
}

/// Marks a retired machine as uncovered in the cached snapshot while retaining
/// historical clone records (needed for provenance chains of forks) and keeping
/// the cache warm for remaining active machines.
pub(crate) fn evict_machine(cache: &ClonesCache, machine_id: &str) {
    let mut guard = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(cached) = guard.snapshot.as_mut() else {
        return;
    };
    cached.covered_ids.remove(machine_id);
}

/// Drops any cached `/v1/generation-clones` snapshot and failure backoff.
pub(crate) fn invalidate(cache: &ClonesCache) {
    let mut guard = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
    guard.snapshot = None;
    guard.failure = None;
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde_json::json;
    use sw_compute::{HttpRequest, HttpResponse, ManualClock, ProcessError, UnixHttp};

    use super::*;

    fn obs(id: &str, name: &str) -> Observation {
        serde_json::from_value(json!({
            "machine": {
                "id": id,
                "created_at": "2026-12-07T21:00:00Z",
                "architecture": "amd64",
                "guest_user": "dev",
                "spec": { "name": name }
            },
            "state": "running",
            "desired": "running"
        }))
        .expect("parse observation")
    }

    fn clone_rec(clone_id: &str, machine_id: &str, stage: &str) -> GenerationClone {
        serde_json::from_value(json!({
            "id": clone_id,
            "stage": stage,
            "source": {
                "id": "gen-1",
                "machine": {
                    "id": "base-1",
                    "created_at": "2026-12-07T20:00:00Z",
                    "architecture": "amd64",
                    "guest_user": "dev",
                    "spec": { "name": "base" }
                },
                "layout": {
                    "id": "layout-1",
                    "machine_id": "base-1",
                    "actor_uid": 1000,
                    "request_id": "req-1",
                    "storage": { "layout": 2, "machine_id": "base-1", "volumes": [] },
                    "published_at": "2026-12-07T20:00:00Z"
                },
                "actor_uid": 1000,
                "request_id": "req-1",
                "stage": "ready",
                "snapshots": [],
                "created_at": "2026-12-07T20:00:00Z",
                "updated_at": "2026-12-07T20:00:00Z"
            },
            "machine": {
                "id": machine_id,
                "created_at": "2026-12-07T21:00:00Z",
                "architecture": "amd64",
                "guest_user": "dev",
                "spec": { "name": "dev-1" }
            },
            "publication_id": "pub-1"
        }))
        .expect("parse generation clone")
    }

    #[derive(Debug)]
    struct ScriptedHttp {
        calls: AtomicUsize,
        responses: Mutex<std::collections::VecDeque<HttpResponse>>,
    }

    impl ScriptedHttp {
        fn new(responses: Vec<HttpResponse>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                responses: Mutex::new(responses.into()),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl UnixHttp for ScriptedHttp {
        fn request(
            &self,
            _request: HttpRequest,
        ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, ProcessError>> + Send>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let resp = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected extra HTTP call");
            Box::pin(std::future::ready(Ok(resp)))
        }
    }

    fn http_resp(status: u16, body: serde_json::Value) -> HttpResponse {
        HttpResponse {
            status,
            headers: vec![("X-Sw-Runtime-Protocol".to_owned(), "1".to_owned())],
            body: serde_json::to_vec(&body).expect("encode body"),
        }
    }

    #[derive(Debug)]
    struct GatedHttp {
        calls: AtomicUsize,
        gate: Arc<Mutex<GateState>>,
    }

    #[derive(Debug, Default)]
    struct GateState {
        released: Option<HttpResponse>,
        waiters: Vec<Waker>,
    }

    impl GatedHttp {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                gate: Arc::new(Mutex::new(GateState::default())),
            })
        }

        fn release(&self, resp: HttpResponse) {
            let waiters = {
                let mut g = self.gate.lock().unwrap();
                g.released = Some(resp);
                std::mem::take(&mut g.waiters)
            };
            for w in waiters {
                w.wake();
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl UnixHttp for GatedHttp {
        fn request(
            &self,
            _request: HttpRequest,
        ) -> Pin<Box<dyn Future<Output = Result<HttpResponse, ProcessError>> + Send>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let gate = Arc::clone(&self.gate);
            Box::pin(std::future::poll_fn(move |cx| {
                let mut g = gate.lock().unwrap();
                if let Some(resp) = g.released.clone() {
                    return Poll::Ready(Ok(resp));
                }
                g.waiters.push(cx.waker().clone());
                Poll::Pending
            }))
        }
    }

    fn noop_waker() -> Waker {
        Waker::noop().clone()
    }

    #[test]
    fn cache_hits_for_known_active_machines_and_misses_on_new_machine_or_ttl() {
        let cache = ClonesCache::new();
        let configured = BTreeSet::new();
        let t0: Timestamp = "2026-12-07T21:00:00Z".parse().unwrap();
        let m1 = obs("m1", "dev-1");
        let c1 = clone_rec("cl-1", "m1", "ready");

        store(
            &cache,
            std::slice::from_ref(&m1),
            std::slice::from_ref(&c1),
            t0,
        );

        let hit = get(
            &cache,
            &configured,
            std::slice::from_ref(&m1),
            t0 + SignedDuration::from_secs(10),
        );
        assert_eq!(hit.as_deref().map(<[_]>::len), Some(1));

        let m2 = obs("m2", "dev-2");
        assert!(get(&cache, &configured, &[m1.clone(), m2.clone()], t0).is_none());

        let c2 = clone_rec("cl-2", "m2", "ready");
        record_clone(&cache, &c2);
        let hit2 = get(&cache, &configured, &[m1.clone(), m2], t0);
        assert_eq!(hit2.as_deref().map(<[_]>::len), Some(2));

        assert!(get(&cache, &configured, &[m1], t0 + CLONES_TTL).is_none());
    }

    #[test]
    fn pending_clone_is_never_served_from_cache() {
        let cache = ClonesCache::new();
        let configured = BTreeSet::new();
        let t0: Timestamp = "2026-12-07T21:00:00Z".parse().unwrap();
        let m1 = obs("m1", "dev-1");
        let pending = clone_rec("cl-1", "m1", "preparing");

        store(&cache, std::slice::from_ref(&m1), &[pending], t0);
        assert!(get(&cache, &configured, &[m1], t0).is_none());
    }

    #[test]
    fn evict_machine_drops_only_the_deleted_machine() {
        let cache = ClonesCache::new();
        let configured = BTreeSet::new();
        let t0: Timestamp = "2026-12-07T21:00:00Z".parse().unwrap();
        let m1 = obs("m1", "dev-1");
        let m2 = obs("m2", "dev-2");
        let c1 = clone_rec("cl-1", "m1", "ready");
        let c2 = clone_rec("cl-2", "m2", "ready");

        store(&cache, &[m1.clone(), m2.clone()], &[c1, c2], t0);
        evict_machine(&cache, "m2");

        let hit = get(&cache, &configured, std::slice::from_ref(&m1), t0);
        assert_eq!(hit.as_deref().map(<[_]>::len), Some(2));

        assert!(get(&cache, &configured, &[m1, m2], t0).is_none());
    }

    #[test]
    fn failed_clone_with_error_code_is_settled_and_does_not_poison_cache() {
        let cache = ClonesCache::new();
        let configured = BTreeSet::new();
        let t0: Timestamp = "2026-12-08T12:00:00Z".parse().unwrap();
        let m_ready = obs("m-ready", "int-9709");
        let m_failed = obs("m-failed", "sa-pool-local-cd76bc");
        let c_ready = clone_rec("cl-ready", "m-ready", "ready");
        let mut c_failed = clone_rec("cl-failed", "m-failed", "identity-preparing");
        c_failed.error_code = Some("generation-clone-incomplete".into());

        store(
            &cache,
            &[m_ready.clone(), m_failed.clone()],
            &[c_ready, c_failed],
            t0,
        );
        let hit = get(
            &cache,
            &configured,
            &[m_ready.clone(), m_failed.clone()],
            t0,
        );
        assert_eq!(hit.as_deref().map(<[_]>::len), Some(2));

        let m_live = obs("m-live", "bench-lc-1");
        let c_live = clone_rec("cl-live", "m-live", "identity-preparing");
        record_clone(&cache, &c_live);
        assert!(get(&cache, &configured, &[m_ready, m_failed, m_live], t0).is_none());
    }

    #[test]
    fn deterministic_4xx_refusal_backs_off_exponentially_and_clears_on_recovery() {
        let t0: Timestamp = "2027-01-02T18:00:00Z".parse().unwrap();
        let clock = Arc::new(ManualClock::new(t0));
        let conflict = http_resp(
            409,
            json!({"code": "generation-clone-incomplete", "message": "stale"}),
        );
        let c1 = clone_rec("cl-1", "m1", "ready");
        let http = ScriptedHttp::new(vec![
            conflict.clone(),
            conflict,
            http_resp(200, json!([c1])),
        ]);
        let runtime = Runtime::new(http.clone(), PathBuf::from("/tmp/test.sock"), clock);
        let cache = ClonesCache::new();
        let configured = BTreeSet::new();
        let machines = [obs("m1", "dev-1")];
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let mut poll_load = |ts: Timestamp| {
            let mut fut = std::pin::pin!(load(&cache, &runtime, &configured, &machines, ts, None));
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(res) => res,
                Poll::Pending => panic!("scripted http must resolve immediately"),
            }
        };

        // Call 1 hits runtime and records initial 5s backoff.
        assert!(matches!(
            poll_load(t0),
            Err(RuntimeError::Refused { status: 409, .. })
        ));
        assert_eq!(http.calls(), 1);

        // Within 5s: served from negative backoff without touching runtime.
        assert!(matches!(
            poll_load(t0 + SignedDuration::from_secs(4)),
            Err(RuntimeError::Refused { status: 409, .. })
        ));
        assert_eq!(http.calls(), 1);

        // At +5s: retries once, fails again, doubles backoff to 10s.
        let t1 = t0 + FAILURE_BACKOFF_INITIAL;
        assert!(matches!(
            poll_load(t1),
            Err(RuntimeError::Refused { status: 409, .. })
        ));
        assert_eq!(http.calls(), 2);

        // At t1 + 9s: still backed off.
        assert!(matches!(
            poll_load(t1 + SignedDuration::from_secs(9)),
            Err(RuntimeError::Refused { status: 409, .. })
        ));
        assert_eq!(http.calls(), 2);

        // Invalidate clears backoff immediately and recovery populates positive cache.
        invalidate(&cache);
        let recovered = poll_load(t1 + SignedDuration::from_secs(9)).expect("recovered");
        assert_eq!(recovered.len(), 1);
        assert_eq!(http.calls(), 3);
    }

    #[test]
    fn transient_5xx_refusal_is_not_negative_cached() {
        let t0: Timestamp = "2027-01-02T18:00:00Z".parse().unwrap();
        let clock = Arc::new(ManualClock::new(t0));
        let err500 = http_resp(500, json!({"code": "internal", "message": "boom"}));
        let http = ScriptedHttp::new(vec![err500, http_resp(200, json!([]))]);
        let runtime = Runtime::new(http.clone(), PathBuf::from("/tmp/test.sock"), clock);
        let cache = ClonesCache::new();
        let configured = BTreeSet::new();
        let machines = [obs("m1", "dev-1")];
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let r1 = {
            let mut f = std::pin::pin!(load(&cache, &runtime, &configured, &machines, t0, None));
            f.as_mut().poll(&mut cx)
        };
        assert!(matches!(
            r1,
            Poll::Ready(Err(RuntimeError::Refused { status: 500, .. }))
        ));
        let r2 = {
            let mut f = std::pin::pin!(load(
                &cache,
                &runtime,
                &configured,
                &machines,
                t0 + SignedDuration::from_secs(1),
                None,
            ));
            f.as_mut().poll(&mut cx)
        };
        assert!(matches!(r2, Poll::Ready(Ok(ref v)) if v.is_empty()));
        assert_eq!(http.calls(), 2);
    }

    #[test]
    fn concurrent_misses_coalesce_into_single_runtime_fetch() {
        let t0: Timestamp = "2027-01-02T18:00:00Z".parse().unwrap();
        let clock = Arc::new(ManualClock::new(t0));
        let http = GatedHttp::new();
        let runtime = Runtime::new(http.clone(), PathBuf::from("/tmp/test.sock"), clock);
        let cache = ClonesCache::new();
        let configured = BTreeSet::new();
        let machines = [obs("m1", "dev-1")];
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let mut f1 = std::pin::pin!(load(&cache, &runtime, &configured, &machines, t0, None));
        let mut f2 = std::pin::pin!(load(&cache, &runtime, &configured, &machines, t0, None));

        assert!(matches!(f1.as_mut().poll(&mut cx), Poll::Pending));
        assert!(matches!(f2.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(http.calls(), 1);

        let c1 = clone_rec("cl-1", "m1", "ready");
        http.release(http_resp(200, json!([c1])));

        let r1 = f1.as_mut().poll(&mut cx);
        let r2 = f2.as_mut().poll(&mut cx);
        assert!(matches!(r1, Poll::Ready(Ok(ref v)) if v.len() == 1));
        assert!(matches!(r2, Poll::Ready(Ok(ref v)) if v.len() == 1));
        assert_eq!(http.calls(), 1);
    }

    #[test]
    fn leader_cancellation_wakes_waiter_to_take_over() {
        let t0: Timestamp = "2027-01-02T18:00:00Z".parse().unwrap();
        let clock = Arc::new(ManualClock::new(t0));
        let http = GatedHttp::new();
        let runtime = Runtime::new(http.clone(), PathBuf::from("/tmp/test.sock"), clock);
        let cache = ClonesCache::new();
        let configured = BTreeSet::new();
        let machines = [obs("m1", "dev-1")];
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let mut waiter = std::pin::pin!(load(&cache, &runtime, &configured, &machines, t0, None));
        {
            let mut leader =
                std::pin::pin!(load(&cache, &runtime, &configured, &machines, t0, None));
            assert!(matches!(leader.as_mut().poll(&mut cx), Poll::Pending));
            assert!(matches!(waiter.as_mut().poll(&mut cx), Poll::Pending));
            assert_eq!(http.calls(), 1);
            // Drop leader before response arrives.
        }

        // Release HTTP response and poll waiter: it promotes to leader and succeeds.
        let c1 = clone_rec("cl-1", "m1", "ready");
        http.release(http_resp(200, json!([c1])));
        let r = waiter.as_mut().poll(&mut cx);
        assert!(matches!(r, Poll::Ready(Ok(ref v)) if v.len() == 1));
        assert_eq!(http.calls(), 2);
    }
}

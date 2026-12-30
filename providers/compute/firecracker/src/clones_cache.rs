//! Short-lived cache of `GET /v1/generation-clones` records keyed by the active
//! machines observed from `GET /v1/observations`.
//!
//! `sw-machined`'s `/v1/generation-clones` endpoint scans historical clone records
//! on disk and can take ~1s per call when a host has accumulated many clones. Once
//! a clone reaches `CloneStage::Ready`, its provenance record is immutable, so
//! subsequent `managed()` / `find()` sweeps whose active machines are all already
//! covered by the cached snapshot can avoid re-fetching the full clone log.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};

use crate::client::{Runtime, RuntimeError};
use crate::wire::{GenerationClone, GenerationCloneExt as _, Observation};

/// Returns cached clones when fresh and complete for `machines`, otherwise fetches
/// `/v1/generation-clones` from `runtime` and updates the cache.
pub(crate) async fn load(
    cache: &Mutex<Option<CachedClones>>,
    runtime: &Runtime,
    configured: &BTreeSet<String>,
    machines: &[Observation],
    now: Timestamp,
    deadline: Option<Timestamp>,
) -> Result<Vec<GenerationClone>, RuntimeError> {
    if let Some(clones) = get(cache, configured, machines, now) {
        return Ok(clones);
    }
    let fetched = runtime.generation_clones(deadline).await?;
    store(cache, machines, &fetched, now);
    Ok(fetched)
}

/// Maximum age of a cached `/v1/generation-clones` snapshot before refreshing.
/// Safe to keep warm across lifecycle flows because [`get`] misses immediately whenever
/// `GET /v1/observations` reports any non-retired machine not yet covered by `covered_ids`.
pub(crate) const CLONES_TTL: SignedDuration = SignedDuration::from_secs(300);

/// Snapshot of `/v1/generation-clones` alongside the active machine IDs it covers.
pub(crate) struct CachedClones {
    fetched_at: Timestamp,
    clones: Vec<GenerationClone>,
    /// Machine IDs whose provenance status is settled in `clones` (either a `Ready`
    /// clone or an unmanaged machine observed when no pending clone existed for it).
    covered_ids: BTreeSet<String>,
}

/// Returns cached clones when the snapshot is fresh and covers every active
/// (non-retired) observed machine.
pub(crate) fn get(
    cache: &Mutex<Option<CachedClones>>,
    configured: &BTreeSet<String>,
    machines: &[Observation],
    now: Timestamp,
) -> Option<Vec<GenerationClone>> {
    let guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    let cached = guard.as_ref()?;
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
    if !all_covered {
        return None;
    }
    Some(cached.clones.clone())
}

/// Stores a fresh `/v1/generation-clones` response alongside the active machines
/// observed in the same sweep.
pub(crate) fn store(
    cache: &Mutex<Option<CachedClones>>,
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
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    *guard = Some(CachedClones {
        fetched_at: now,
        clones: clones.to_vec(),
        covered_ids,
    });
}

/// Updates an existing cached snapshot after a clone mutation returns its record.
pub(crate) fn record_clone(cache: &Mutex<Option<CachedClones>>, clone: &GenerationClone) {
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(cached) = guard.as_mut() else {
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
pub(crate) fn evict_machine(cache: &Mutex<Option<CachedClones>>, machine_id: &str) {
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(cached) = guard.as_mut() else {
        return;
    };
    cached.covered_ids.remove(machine_id);
}

/// Drops any cached `/v1/generation-clones` snapshot.
pub(crate) fn invalidate(cache: &Mutex<Option<CachedClones>>) {
    let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
    *guard = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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

    #[test]
    fn cache_hits_for_known_active_machines_and_misses_on_new_machine_or_ttl() {
        let cache = Mutex::new(None);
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

        // Fresh hit within TTL for same active machine.
        let hit = get(
            &cache,
            &configured,
            std::slice::from_ref(&m1),
            t0 + SignedDuration::from_secs(10),
        );
        assert_eq!(hit.as_deref().map(<[_]>::len), Some(1));

        // Miss when a new unseen machine appears in observations.
        let m2 = obs("m2", "dev-2");
        assert!(get(&cache, &configured, &[m1.clone(), m2.clone()], t0).is_none());

        // Recording the new ready clone covers m2 immediately.
        let c2 = clone_rec("cl-2", "m2", "ready");
        record_clone(&cache, &c2);
        let hit2 = get(&cache, &configured, &[m1.clone(), m2], t0);
        assert_eq!(hit2.as_deref().map(<[_]>::len), Some(2));

        // Miss once TTL expires.
        assert!(get(&cache, &configured, &[m1], t0 + CLONES_TTL).is_none());
    }

    #[test]
    fn pending_clone_is_never_served_from_cache() {
        let cache = Mutex::new(None);
        let configured = BTreeSet::new();
        let t0: Timestamp = "2026-12-07T21:00:00Z".parse().unwrap();
        let m1 = obs("m1", "dev-1");
        let pending = clone_rec("cl-1", "m1", "preparing");

        store(&cache, std::slice::from_ref(&m1), &[pending], t0);
        assert!(get(&cache, &configured, &[m1], t0).is_none());
    }

    #[test]
    fn evict_machine_drops_only_the_deleted_machine() {
        let cache = Mutex::new(None);
        let configured = BTreeSet::new();
        let t0: Timestamp = "2026-12-07T21:00:00Z".parse().unwrap();
        let m1 = obs("m1", "dev-1");
        let m2 = obs("m2", "dev-2");
        let c1 = clone_rec("cl-1", "m1", "ready");
        let c2 = clone_rec("cl-2", "m2", "ready");

        store(&cache, &[m1.clone(), m2.clone()], &[c1, c2], t0);
        evict_machine(&cache, "m2");

        // Remaining active machine stays a cache hit with historical provenance intact.
        let hit = get(&cache, &configured, std::slice::from_ref(&m1), t0);
        assert_eq!(hit.as_deref().map(<[_]>::len), Some(2));

        // If the evicted machine were somehow still observed active, it forces a miss.
        assert!(get(&cache, &configured, &[m1, m2], t0).is_none());
    }

    #[test]
    fn failed_clone_with_error_code_is_settled_and_does_not_poison_cache() {
        let cache = Mutex::new(None);
        let configured = BTreeSet::new();
        let t0: Timestamp = "2026-12-08T12:00:00Z".parse().unwrap();
        let m_ready = obs("m-ready", "int-9709");
        let m_failed = obs("m-failed", "sa-pool-local-cd76bc");
        let c_ready = clone_rec("cl-ready", "m-ready", "ready");
        let mut c_failed = clone_rec("cl-failed", "m-failed", "identity-preparing");
        c_failed.error_code = Some("generation-clone-incomplete".into());

        // An errored historical clone with a non-retired machine must not force a
        // cache miss on every subsequent managed()/find() sweep (LC-10).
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

        // An active in-flight clone (no error_code) still forces a miss until it settles.
        let m_live = obs("m-live", "bench-lc-1");
        let c_live = clone_rec("cl-live", "m-live", "identity-preparing");
        record_clone(&cache, &c_live);
        assert!(get(&cache, &configured, &[m_ready, m_failed, m_live], t0).is_none());
    }
}

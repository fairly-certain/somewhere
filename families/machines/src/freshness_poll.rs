//! Generation- and revision-fenced inventory poll state and recovery tracking for
//! [`InventoryFreshness`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sw_compute::{InventoryPage, ProviderError};

use crate::freshness::{
    FreshnessHandles, MOVING_BACKOFF_STEPS_SECS, MachineActivityStore, PollRegime,
    canonical_inventory_hash, is_moving_word,
};
use crate::row::MachineRow;
use crate::singleflight::{InventoryFlightKey, Singleflight};
use crate::tombstone::DeletionTombstones;

use crate::tombstone::ResurrectionAlert;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

type FlightOutcome = (u64, PollDecision, Arc<[MachineRow]>, Vec<ResurrectionAlert>);

#[derive(Debug, Default)]
struct InstancePollState {
    generation: u64,
    publish_seq: u64,
    last_flight_outcome: Option<FlightOutcome>,
    last_observed_rows: Option<Arc<[MachineRow]>>,
    recovering: u32,
    etag: Option<String>,
    last_hash: Option<String>,
    last_rows: Option<Vec<MachineRow>>,
    last_alerting: bool,
    moving_step: usize,
}

impl InstancePollState {
    fn clear_fenced(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.publish_seq = self.publish_seq.wrapping_add(1);
        self.last_flight_outcome = None;
        self.last_observed_rows = None;
        self.etag = None;
        self.last_hash = None;
        self.last_rows = None;
        self.moving_step = 0;
    }
}

/// Outcome of recording one inventory poll cycle against [`InventoryFreshness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PollDecision {
    pub regime: PollRegime,
    pub delay: sw_kernel_types::schedule::AdaptiveDelay,
    pub unchanged: bool,
    pub hash: String,
}

/// Fence verdict returned by [`InventoryFreshness::record_poll_fenced`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollFence {
    Committed(PollDecision),
    Coalesced {
        decision: PollDecision,
        rows: Vec<MachineRow>,
        resurrected: Vec<ResurrectionAlert>,
    },
    Invalidated,
    Superseded,
}

/// Per-family freshness coordinator combining Tier 0 activity/write-through, Tier 1 adaptive +
/// hash/ETag skip, Tier 3 singleflight coalescing, and deletion tombstones.
#[derive(Debug)]
pub struct InventoryFreshness {
    pub activity: Arc<MachineActivityStore>,
    pub tombstones: Arc<DeletionTombstones>,
    pub singleflight: Singleflight<InventoryFlightKey, InventoryPage, ProviderError>,
    instances: Mutex<BTreeMap<String, InstancePollState>>,
}

impl InventoryFreshness {
    pub fn new(handles: FreshnessHandles) -> Self {
        Self {
            activity: handles.activity,
            tombstones: handles.tombstones,
            singleflight: Singleflight::new(),
            instances: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn generation(&self, instance: &str) -> u64 {
        lock(&self.instances)
            .get(instance)
            .map_or(0, |s| s.generation)
    }

    pub fn snapshot(&self, instance: &str) -> (u64, u64, Option<String>, Option<Vec<MachineRow>>) {
        let (generation, publish_seq, etag, rows, _) = self.snapshot_with_recovery(instance);
        (generation, publish_seq, etag, rows)
    }

    pub fn snapshot_with_recovery(
        &self,
        instance: &str,
    ) -> (u64, u64, Option<String>, Option<Vec<MachineRow>>, bool) {
        let map = lock(&self.instances);
        map.get(instance).map_or((0, 0, None, None, false), |s| {
            (
                s.generation,
                s.publish_seq,
                s.etag.clone(),
                s.last_rows.clone(),
                s.recovering > 0,
            )
        })
    }

    pub fn last_etag(&self, instance: &str) -> Option<String> {
        lock(&self.instances)
            .get(instance)
            .and_then(|s| s.etag.clone())
    }

    /// Consult one coherent snapshot across providers. Discarded observations and rows
    /// suppressed by deletion tombstones must never be able to redirect a write.
    pub(crate) fn with_owners<T>(
        &self,
        name: &str,
        resolve: impl FnOnce(&dyn Fn(&str) -> bool) -> T,
    ) -> T {
        let map = lock(&self.instances);
        resolve(&|instance| {
            map.get(instance)
                .and_then(|state| state.last_rows.as_ref())
                .is_some_and(|rows| {
                    rows.iter().any(|row| {
                        row.fleet.name == name && !self.tombstones.matches_active_row(instance, row)
                    })
                })
        })
    }

    pub fn last_rows(&self, instance: &str) -> Option<Vec<MachineRow>> {
        lock(&self.instances)
            .get(instance)
            .and_then(|s| s.last_rows.clone())
    }

    /// Marks `instance` as entering supervisor recovery and invalidates its cached snapshot.
    pub fn begin_recovery(&self, instance: &str) {
        let mut map = lock(&self.instances);
        let state = map.entry(instance.to_owned()).or_default();
        state.clear_fenced();
        state.recovering = state.recovering.saturating_add(1);
    }

    /// Marks one supervisor recovery attempt on `instance` as settled, invalidating stale state.
    pub fn end_recovery(&self, instance: &str) {
        let mut map = lock(&self.instances);
        if let Some(state) = map.get_mut(instance)
            && state.recovering > 0
        {
            state.recovering -= 1;
            state.clear_fenced();
        }
    }

    /// Whether supervisor recovery is currently active for `instance`.
    pub fn is_recovering(&self, instance: &str) -> bool {
        lock(&self.instances)
            .get(instance)
            .is_some_and(|s| s.recovering > 0)
    }

    /// Bumps generation/publish_seq and clears cached ETag, hash, rows, and moving backoff step.
    pub fn invalidate_instance(&self, instance: &str) {
        lock(&self.instances)
            .entry(instance.to_owned())
            .or_default()
            .clear_fenced();
    }

    pub fn record_poll(
        &self,
        instance: &str,
        rows: &[MachineRow],
        raw_has_moving: bool,
        page: &InventoryPage,
        provider_rows: usize,
        alerting: bool,
    ) -> PollDecision {
        match self.record_poll_inner(
            instance,
            None,
            None,
            None,
            rows,
            raw_has_moving,
            page,
            provider_rows,
            Some(alerting),
            Vec::new,
        ) {
            PollFence::Committed(d) | PollFence::Coalesced { decision: d, .. } => d,
            _ => unreachable!("unconditional record_poll always commits"),
        }
    }

    /// Records a poll result only if `instance`'s generation still equals `expected_gen`.
    /// Returns `None` without mutating state if an invalidation occurred concurrently.
    #[allow(clippy::too_many_arguments)]
    pub fn record_poll_for_generation(
        &self,
        instance: &str,
        expected_gen: u64,
        rows: &[MachineRow],
        raw_has_moving: bool,
        page: &InventoryPage,
        provider_rows: usize,
        alerting: bool,
    ) -> Option<PollDecision> {
        match self.record_poll_inner(
            instance,
            Some(expected_gen),
            None,
            None,
            rows,
            raw_has_moving,
            page,
            provider_rows,
            Some(alerting),
            Vec::new,
        ) {
            PollFence::Committed(d) | PollFence::Coalesced { decision: d, .. } => Some(d),
            PollFence::Invalidated | PollFence::Superseded => None,
        }
    }

    /// Records a poll result only if both `generation` and `publish_seq` still match the
    /// snapshot captured when this observation began.
    #[allow(clippy::too_many_arguments)]
    pub fn record_poll_fenced(
        &self,
        instance: &str,
        expected_gen: u64,
        expected_pub_seq: u64,
        rows: &[MachineRow],
        raw_has_moving: bool,
        page: &InventoryPage,
        provider_rows: usize,
        alerting: bool,
    ) -> PollFence {
        self.record_poll_inner(
            instance,
            Some(expected_gen),
            Some(expected_pub_seq),
            None,
            rows,
            raw_has_moving,
            page,
            provider_rows,
            Some(alerting),
            Vec::new,
        )
    }

    /// Records a poll result fenced by `(expected_gen, expected_pub_seq)`, allowing coalesced
    /// followers of the same singleflight `flight_id` to reuse the leader's exact committed rows,
    /// resurrection alerts, and decision without re-overwriting cache state or retrying.
    #[allow(clippy::too_many_arguments)]
    pub fn record_poll_fenced_for_flight(
        &self,
        instance: &str,
        expected_gen: u64,
        expected_pub_seq: u64,
        flight_id: Option<u64>,
        rows: &[MachineRow],
        raw_has_moving: bool,
        page: &InventoryPage,
        provider_rows: usize,
        resurrected: &[ResurrectionAlert],
    ) -> PollFence {
        self.record_poll_inner(
            instance,
            Some(expected_gen),
            Some(expected_pub_seq),
            flight_id,
            rows,
            raw_has_moving,
            page,
            provider_rows,
            None,
            || resurrected.to_vec(),
        )
    }

    /// Fenced poll commit that invokes `commit_alerts` only once recovery, generation, and
    /// `publish_seq` checks all pass, caching the revision-verified alerts for coalesced followers.
    #[allow(clippy::too_many_arguments)]
    pub fn record_poll_fenced_for_flight_committing(
        &self,
        instance: &str,
        expected_gen: u64,
        expected_pub_seq: u64,
        flight_id: Option<u64>,
        rows: &[MachineRow],
        raw_has_moving: bool,
        page: &InventoryPage,
        provider_rows: usize,
        commit_alerts: impl FnOnce() -> Vec<ResurrectionAlert>,
    ) -> PollFence {
        self.record_poll_inner(
            instance,
            Some(expected_gen),
            Some(expected_pub_seq),
            flight_id,
            rows,
            raw_has_moving,
            page,
            provider_rows,
            None,
            commit_alerts,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn record_poll_inner(
        &self,
        instance: &str,
        expected_gen: Option<u64>,
        expected_pub_seq: Option<u64>,
        flight_id: Option<u64>,
        rows: &[MachineRow],
        raw_has_moving: bool,
        page: &InventoryPage,
        provider_rows: usize,
        explicit_alerting: Option<bool>,
        commit_alerts: impl FnOnce() -> Vec<ResurrectionAlert>,
    ) -> PollFence {
        let has_moving = raw_has_moving
            || self.activity.has_in_flight(instance)
            || rows.iter().any(|r| is_moving_word(&r.observed));
        let has_running = rows
            .iter()
            .any(|r| !crate::AT_REST.contains(&r.observed.as_str()));
        // Compute the full canonical hash outside the shared `instances` mutex so large
        // inventories never serialise unrelated providers. Only skip hashing when the
        // provider reported `not_modified`; if the cache misses under the lock we drop
        // the lock, hash outside it, and retry the fenced commit.
        let mut precomputed_hash = if page.not_modified {
            None
        } else {
            Some(canonical_inventory_hash(rows))
        };
        let mut commit_alerts = Some(commit_alerts);
        loop {
            let mut map = lock(&self.instances);
            let state = map.entry(instance.to_owned()).or_default();
            if expected_gen.is_some() && state.recovering > 0 {
                return PollFence::Invalidated;
            }
            if let Some(expected) = expected_gen
                && state.generation != expected
            {
                return PollFence::Invalidated;
            }
            if let Some(expected_seq) = expected_pub_seq
                && state.publish_seq != expected_seq
            {
                if let Some(fid) = flight_id
                    && let Some((last_fid, ref last_decision, ref last_rows, ref last_resurrected)) =
                        state.last_flight_outcome
                    && last_fid == fid
                {
                    return PollFence::Coalesced {
                        decision: last_decision.clone(),
                        rows: last_rows.to_vec(),
                        resurrected: last_resurrected.clone(),
                    };
                }
                return PollFence::Superseded;
            }
            let reused_rows = if page.not_modified {
                state
                    .last_observed_rows
                    .as_ref()
                    .filter(|cached| cached.as_ref() == rows)
                    .cloned()
            } else {
                None
            };
            let hash = match precomputed_hash.take() {
                Some(h) => h,
                None => match (reused_rows.is_some(), state.last_hash.as_ref()) {
                    (true, Some(cached)) => cached.clone(),
                    _ => {
                        // Drop `map` before hashing so unrelated instances never wait.
                        drop(map);
                        precomputed_hash = Some(canonical_inventory_hash(rows));
                        continue;
                    }
                },
            };
            let committed_alerts = commit_alerts
                .take()
                .expect("commit_alerts runs at most once per poll commit")(
            );
            let alerting = explicit_alerting.unwrap_or(!committed_alerts.is_empty());
            if let Some(etag) = &page.etag {
                state.etag = Some(etag.clone());
            } else if !page.not_modified {
                state.etag = None;
            }
            let alert_changed = alerting || state.last_alerting != alerting;
            let unchanged = !alert_changed && state.last_hash.as_deref() == Some(hash.as_str());
            state.last_alerting = alerting;
            if !unchanged || state.last_hash.is_none() {
                state.last_hash = Some(hash.clone());
                // Hash the full view, but never replay a host-only simulator as a provider guest.
                state.last_rows = Some(rows[..provider_rows].to_vec());
            }
            let observed_rows = match reused_rows {
                Some(cached) => Some(cached),
                None if flight_id.is_none() && unchanged && state.last_observed_rows.is_some() => {
                    None
                }
                None => {
                    let shared: Arc<[MachineRow]> = Arc::from(rows);
                    state.last_observed_rows = Some(shared.clone());
                    Some(shared)
                }
            };
            state.publish_seq = state.publish_seq.wrapping_add(1);
            let regime = if has_moving {
                let max_idx = MOVING_BACKOFF_STEPS_SECS.len() - 1;
                let step = state.moving_step.min(max_idx);
                state.moving_step = (state.moving_step + 1).min(max_idx);
                PollRegime::Moving { step }
            } else {
                state.moving_step = 0;
                if has_running {
                    PollRegime::Active
                } else {
                    PollRegime::Quiescent
                }
            };
            let decision = PollDecision {
                regime,
                delay: regime.delay(),
                unchanged,
                hash,
            };
            if let Some(fid) = flight_id {
                let shared = observed_rows.unwrap_or_else(|| Arc::from(rows));
                state.last_flight_outcome = Some((fid, decision.clone(), shared, committed_alerts));
            }
            return PollFence::Committed(decision);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use sw_compute::{
        InstanceId, InventoryPage, MachineState, Resource, ResourceGeneration, ResourceId,
    };

    use super::*;
    use crate::freshness::{FreshnessHandles, InventoryFlightKey, PollRegime};

    fn sample_row(name: &str, state: MachineState) -> MachineRow {
        sample_row_for("boat", "boat", name, None, 1, state)
    }

    fn sample_row_for(
        instance: &str,
        kind: &str,
        name: &str,
        external_id: Option<&str>,
        generation: u64,
        state: MachineState,
    ) -> MachineRow {
        let id = InstanceId::new(instance).expect("id");
        let res = Resource {
            id: ResourceId(format!("sb-{name}")),
            name: name.to_owned(),
            state,
            generation: ResourceGeneration(generation),
            external_id: external_id.map(str::to_owned),
            platform: sw_compute::Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(8192),
            actions: BTreeSet::new(),
            address: None,
            idle_since: None,
            provenance: None,
            channel: None,
            metadata: BTreeMap::new(),
        };
        MachineRow::of("host", kind, &id, &res)
    }

    #[test]
    fn invalidate_instance_clears_etag_hash_rows_and_moving_step() {
        let freshness = InventoryFreshness::new(FreshnessHandles::new());
        let rows = vec![sample_row("dev", MachineState::Running)];
        let page = InventoryPage {
            resources: Vec::new(),
            coverage: Vec::new(),
            etag: Some("etag-v1".into()),
            not_modified: false,
        };
        let first = freshness.record_poll("boat", &rows, true, &page, rows.len(), false);
        assert!(!first.unchanged);
        assert_eq!(first.regime, PollRegime::Moving { step: 0 });
        assert_eq!(freshness.last_etag("boat").as_deref(), Some("etag-v1"));
        assert!(freshness.last_rows("boat").is_some());

        let second = freshness.record_poll("boat", &rows, true, &page, rows.len(), false);
        assert!(second.unchanged);
        assert_eq!(second.regime, PollRegime::Moving { step: 1 });

        let gen_before = freshness.generation("boat");
        freshness.invalidate_instance("boat");
        assert_eq!(freshness.generation("boat"), gen_before + 1);
        assert_eq!(freshness.last_etag("boat"), None);
        assert!(freshness.last_rows("boat").is_none());
        assert_eq!(freshness.snapshot("boat"), (gen_before + 1, 3, None, None));

        let stale = freshness.record_poll_for_generation(
            "boat",
            gen_before,
            &rows,
            true,
            &page,
            rows.len(),
            false,
        );
        assert!(stale.is_none());
        assert!(freshness.last_rows("boat").is_none());

        let page_no_etag = InventoryPage {
            resources: Vec::new(),
            coverage: Vec::new(),
            etag: None,
            not_modified: false,
        };
        let after = freshness
            .record_poll_for_generation(
                "boat",
                gen_before + 1,
                &rows,
                true,
                &page_no_etag,
                rows.len(),
                false,
            )
            .expect("current generation accepted");
        assert!(!after.unchanged);
        assert_eq!(after.regime, PollRegime::Moving { step: 0 });
    }

    #[test]
    fn invalidate_unpolled_instance_still_bumps_generation() {
        let freshness = InventoryFreshness::new(FreshnessHandles::new());
        assert_eq!(freshness.generation("fresh"), 0);
        freshness.invalidate_instance("fresh");
        assert_eq!(freshness.generation("fresh"), 1);
        let key_old =
            InventoryFlightKey::of_generation("fresh", 0, &sw_compute::InventoryQuery::default());
        let key_new =
            InventoryFlightKey::of_generation("fresh", 1, &sw_compute::InventoryQuery::default());
        assert_ne!(key_old, key_new);
    }

    #[test]
    fn deletion_between_polls_stops_routing_bare_and_kind_names_to_stale_row() {
        let freshness = InventoryFreshness::new(FreshnessHandles::new());
        let page = InventoryPage::default();
        let boat_row = sample_row_for(
            "boat",
            "firecracker",
            "dev",
            Some("ext-dev"),
            1,
            MachineState::Running,
        );
        let sibling_row = sample_row_for(
            "sibling",
            "firecracker",
            "dev",
            Some("ext-dev"),
            1,
            MachineState::Running,
        );
        let sibling_other = sample_row_for(
            "sibling",
            "firecracker",
            "other",
            Some("ext-other"),
            1,
            MachineState::Running,
        );
        freshness.record_poll(
            "boat",
            std::slice::from_ref(&boat_row),
            false,
            &page,
            1,
            false,
        );
        freshness.record_poll(
            "sibling",
            &[sibling_row, sibling_other],
            false,
            &page,
            2,
            false,
        );

        let providers = [
            ("boat", "firecracker"),
            ("sibling", "firecracker"),
            ("local", "boat"),
        ];
        let route = |machine: &str, explicit: Option<&str>| {
            let name = crate::row::MachineName::parse(machine).expect("name");
            freshness
                .with_owners(&name.name, |lists| {
                    crate::resolve::resolve(providers.into_iter(), &name, explicit, "local", lists)
                        .map(str::to_owned)
                })
                .expect("route")
        };
        assert!(freshness.with_owners("dev", |lists| lists("boat")));
        assert!(freshness.with_owners("dev", |lists| lists("sibling")));
        assert_eq!(route("boat/dev", None), "boat");
        assert_eq!(route("boat/dev", Some("boat")), "boat");

        // Deletion succeeds and records a tombstone before any new poll commits rows.
        let deleted_at: jiff::Timestamp = "2026-12-27T10:00:00Z".parse().expect("ts");
        freshness.tombstones.record_deleted_incarnation(
            "boat",
            "dev",
            &["sb-dev", "ext-dev"],
            Some("ext-dev"),
            Some(1),
            deleted_at,
        );

        // Bare and kind-qualified names route to the live sibling; exact instance routing is
        // independent of inventory and still names the deleted instance.
        assert_eq!(route("dev", None), "sibling");
        assert_eq!(route("firecracker/dev", None), "sibling");
        assert_eq!(route("boat/dev", None), "boat");
        assert_eq!(route("boat/dev", Some("boat")), "boat");
        assert!(!freshness.with_owners("dev", |lists| lists("boat")));
        assert!(freshness.with_owners("dev", |lists| lists("sibling")));
        assert!(freshness.with_owners("other", |lists| lists("sibling")));

        // Grace expiry with no fresh observation does not revive the stale committed row.
        let long_after = deleted_at + jiff::SignedDuration::from_secs(3600);
        assert!(
            !freshness
                .tombstones
                .is_suppressed("boat", "dev", long_after)
        );
        assert_eq!(route("dev", None), "sibling");

        // A fresh observation past grace clears the tombstone and restores provider truth.
        let reconciled = freshness
            .tombstones
            .reconcile_rows("boat", vec![boat_row], long_after);
        assert_eq!(reconciled.rows.len(), 1);
        assert_eq!(reconciled.resurrected.len(), 1);
        freshness.record_poll(
            "boat",
            &reconciled.rows,
            false,
            &page,
            reconciled.rows.len(),
            true,
        );
        assert!(freshness.with_owners("dev", |lists| lists("boat")));
        assert_eq!(route("boat/dev", Some("boat")), "boat");
    }

    #[test]
    fn next_incarnation_is_not_suppressed_by_an_active_tombstone() {
        let freshness = InventoryFreshness::new(FreshnessHandles::new());
        let page = InventoryPage::default();
        let deleted_at: jiff::Timestamp = "2026-12-27T10:00:00Z".parse().expect("ts");
        freshness.tombstones.record_deleted_incarnation(
            "boat",
            "dev",
            &["sb-dev", "ext-old"],
            Some("ext-old"),
            Some(1),
            deleted_at,
        );
        let fresh_row = sample_row_for(
            "boat",
            "boat",
            "dev",
            Some("ext-new"),
            1,
            MachineState::Running,
        );
        freshness.record_poll("boat", &[fresh_row], false, &page, 1, false);
        assert!(freshness.with_owners("dev", |lists| lists("boat")));
        assert_eq!(
            freshness.tombstones.active_for_instance("boat").len(),
            1,
            "the new incarnation owns its name without the old tombstone being consulted"
        );
    }

    #[test]
    fn record_poll_fenced_for_flight_rejects_while_recovering_even_with_matching_seq() {
        let freshness = InventoryFreshness::new(FreshnessHandles::new());
        freshness.begin_recovery("boat");
        let (obs_gen, pub_seq, _, _, recovering) = freshness.snapshot_with_recovery("boat");
        assert!(recovering);
        let rows = vec![sample_row("dev", MachineState::Running)];
        let page = InventoryPage {
            resources: Vec::new(),
            coverage: Vec::new(),
            etag: Some("etag-rec".into()),
            not_modified: false,
        };
        let fence = freshness.record_poll_fenced_for_flight(
            "boat",
            obs_gen,
            pub_seq,
            Some(7),
            &rows,
            false,
            &page,
            rows.len(),
            &[],
        );
        assert_eq!(fence, PollFence::Invalidated);
        assert!(freshness.last_rows("boat").is_none());
        assert_eq!(freshness.last_etag("boat"), None);
    }
}

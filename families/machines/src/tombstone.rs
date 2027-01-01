//! Deletion tombstone grace window for eventually-consistent cloud inventory APIs.
//!
//! When `machine.delete.v1` succeeds on an instance, some cloud providers continue returning
//! the deleted sandbox from `list()` for several seconds. [`DeletionTombstones`] records each
//! deleted resource with a configurable grace window (default 60 s):
//! - While `now <= grace_until`, a stale listing entry for that resource is suppressed so the
//!   machine does not resurrect in the `machines` View.
//! - Once the resource disappears from `list()`, its tombstone is cleared cleanly.
//! - If the provider still reports the resource after `now > grace_until`, suppression is
//!   cleared (truth is shown) and a [`ResurrectionAlert`] carrying
//!   [`SW_DELETE_RESURRECTED`](sw_kernel_types::reason::SW_DELETE_RESURRECTED) is
//!   emitted.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sw_kernel_types::reason::SW_DELETE_RESURRECTED;
use sw_kernel_types::{
    CapabilityName, Clause, NotificationRule, Predicate, Reason, Refetch, RuleSource, Side,
};

use crate::row::MachineRow;

/// Default grace window after a succeeded `machine.delete.v1` during which stale provider
/// listings of the deleted resource are suppressed.
pub const TOMBSTONE_GRACE_WINDOW: SignedDuration = SignedDuration::from_secs(60);

/// Notification rule ID for resurrected deleted machines.
pub const DELETE_RESURRECTED_RULE_ID: &str = "machine-delete-resurrected";
/// Notification rule ID for resurrected deleted machines from recurring `inventory.poll.v1`.
pub const DELETE_RESURRECTED_POLL_RULE_ID: &str = "machine-delete-resurrected-poll";

/// One active deletion tombstone for a resource on a provider instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TombstoneEntry {
    pub instance: String,
    pub resource_key: String,
    pub deleted_at: Timestamp,
    pub grace_until: Timestamp,
}

/// Operator alert emitted when a deleted resource still appears after its grace window elapsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResurrectionAlert {
    pub instance: String,
    pub resource_id: String,
    pub machine: String,
    pub deleted_at: Timestamp,
    pub observed_at: Timestamp,
    pub reason: Reason,
    pub message: String,
}

/// Deferred tombstone mutations produced by [`DeletionTombstones::preview_reconcile_rows`]
/// and applied only after the caller's observation commits via
/// [`DeletionTombstones::commit_reconcile`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TombstoneCommit {
    expired_keys: Vec<(String, u64)>,
    cleared_keys: Vec<(String, u64)>,
    alerts: Vec<(String, u64, ResurrectionAlert)>,
}

/// Result of reconciling a provider's listed rows against active deletion tombstones.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileOutcome {
    /// Rows to keep and publish (suppressed entries removed; expired entries kept as truth).
    pub rows: Vec<MachineRow>,
    /// Primary keys of deleted resources suppressed during their grace window.
    pub suppressed: Vec<String>,
    /// Alerts emitted for deleted resources still reported after `grace_until`.
    pub resurrected: Vec<ResurrectionAlert>,
    /// Primary keys of tombstones cleared because the provider no longer lists the resource.
    pub cleared: Vec<String>,
}

#[derive(Debug, Clone)]
struct TombstoneRecord {
    revision: u64,
    deleted_at: Timestamp,
    grace_until: Timestamp,
    aliases: BTreeSet<String>,
    /// External provider ID of the deleted incarnation, when known. A listed row with a
    /// different `external_id` is a freshly recreated resource and must never be suppressed.
    external_id: Option<String>,
    /// Resource generation of the deleted incarnation, when known. A listed row with a
    /// strictly newer generation is a newer incarnation and must never be suppressed.
    generation: Option<u64>,
}

impl TombstoneRecord {
    fn matches_identifier(&self, primary: &str, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        if primary == candidate || self.aliases.contains(candidate) {
            return true;
        }
        if let Some((_, bare)) = candidate.rsplit_once('/')
            && (primary == bare || self.aliases.contains(bare))
        {
            return true;
        }
        false
    }

    fn matches_row(&self, primary: &str, row: &MachineRow) -> bool {
        let name_matches = self.matches_identifier(primary, &row.resource.id)
            || self.matches_identifier(primary, &row.fleet.name)
            || self.matches_identifier(primary, &row.machine)
            || row
                .external_id
                .as_deref()
                .is_some_and(|ext| self.matches_identifier(primary, ext));
        if !name_matches {
            return false;
        }
        if let (Some(deleted_ext), Some(row_ext)) =
            (self.external_id.as_deref(), row.external_id.as_deref())
            && !deleted_ext.is_empty()
            && !row_ext.is_empty()
            && deleted_ext != row_ext
        {
            return false;
        }
        if let Some(deleted_gen) = self.generation
            && row.resource.generation > deleted_gen
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Default)]
struct TombstoneState {
    next_revision: u64,
    entries: BTreeMap<(String, String), TombstoneRecord>,
    alerts: Vec<ResurrectionAlert>,
}

/// Thread-safe per-`(instance, resource_id_or_name)` deletion tombstone table.
#[derive(Debug)]
pub struct DeletionTombstones {
    grace: SignedDuration,
    state: Mutex<TombstoneState>,
}

impl Default for DeletionTombstones {
    fn default() -> Self {
        Self::new()
    }
}

impl DeletionTombstones {
    /// Creates a tombstone table with the default 60-second grace window.
    pub fn new() -> Self {
        Self::with_grace(TOMBSTONE_GRACE_WINDOW)
    }

    /// Creates a tombstone table with a custom grace window.
    pub fn with_grace(grace: SignedDuration) -> Self {
        Self {
            grace,
            state: Mutex::new(TombstoneState::default()),
        }
    }

    /// Records a succeeded deletion of `resource_id_or_name` on `instance` at `deleted_at`.
    pub fn record_deleted(
        &self,
        instance: &str,
        resource_id_or_name: &str,
        deleted_at: Timestamp,
    ) -> TombstoneEntry {
        self.record_deleted_with_aliases(instance, resource_id_or_name, &[], deleted_at)
    }

    /// Records a succeeded deletion along with additional lookup aliases (such as external ID or
    /// qualified machine name).
    pub fn record_deleted_with_aliases(
        &self,
        instance: &str,
        resource_id_or_name: &str,
        aliases: &[&str],
        deleted_at: Timestamp,
    ) -> TombstoneEntry {
        self.record_deleted_incarnation(
            instance,
            resource_id_or_name,
            aliases,
            None,
            None,
            deleted_at,
        )
    }

    /// Records a succeeded deletion scoped to the deleted incarnation's `external_id` and
    /// `generation` so a freshly recreated machine with the same name is never suppressed.
    pub fn record_deleted_incarnation(
        &self,
        instance: &str,
        resource_id_or_name: &str,
        aliases: &[&str],
        external_id: Option<&str>,
        generation: Option<u64>,
        deleted_at: Timestamp,
    ) -> TombstoneEntry {
        let primary = normalize_key(resource_id_or_name);
        let grace_until = deleted_at.checked_add(self.grace).unwrap_or(deleted_at);
        let mut alias_set = BTreeSet::new();
        if resource_id_or_name != primary && !resource_id_or_name.is_empty() {
            alias_set.insert(resource_id_or_name.to_owned());
        }
        for alias in aliases {
            if !alias.is_empty() {
                alias_set.insert((*alias).to_owned());
                let bare = normalize_key(alias);
                if !bare.is_empty() {
                    alias_set.insert(bare);
                }
            }
        }
        let external_id = external_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let key = (instance.to_owned(), primary.clone());
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (final_external_id, final_generation) = if external_id.is_none() && generation.is_none()
        {
            // Preserve incarnation fencing already recorded by the delete handler when
            // the settlement hook subsequently records a bare `(instance, name)` tombstone.
            if let Some(existing) = state.entries.get(&key)
                && existing.deleted_at <= deleted_at
            {
                alias_set.extend(existing.aliases.iter().cloned());
                (existing.external_id.clone(), existing.generation)
            } else {
                (None, None)
            }
        } else {
            (external_id, generation)
        };
        state.next_revision = state.next_revision.wrapping_add(1);
        let revision = state.next_revision;
        state.entries.insert(
            key,
            TombstoneRecord {
                revision,
                deleted_at,
                grace_until,
                aliases: alias_set,
                external_id: final_external_id,
                generation: final_generation,
            },
        );
        TombstoneEntry {
            instance: instance.to_owned(),
            resource_key: primary,
            deleted_at,
            grace_until,
        }
    }

    /// Clears any active tombstone matching `resource_id_or_name` on `instance` (for example
    /// when a machine with the same name is being recreated).
    pub fn clear_resource(&self, instance: &str, resource_id_or_name: &str) -> bool {
        let primary = normalize_key(resource_id_or_name);
        if primary.is_empty() && resource_id_or_name.is_empty() {
            return false;
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let before = state.entries.len();
        state.entries.retain(|(inst, key), record| {
            if inst != instance {
                return true;
            }
            let matches = key == &primary
                || record.matches_identifier(key, resource_id_or_name)
                || (!primary.is_empty() && record.matches_identifier(key, &primary));
            !matches
        });
        state.entries.len() < before
    }

    /// Returns whether `row` matches an active tombstone on `instance`, regardless of grace
    /// expiry. An entry stays active until a fresh observation reconciles it, so a previously
    /// committed row must not regain ownership just because time passed without a new listing.
    pub(crate) fn matches_active_row(&self, instance: &str, row: &MachineRow) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .entries
            .iter()
            .any(|((inst, key), record)| inst == instance && record.matches_row(key, row))
    }

    /// Returns whether `resource_id_or_name` on `instance` is currently suppressed at `now`.
    pub fn is_suppressed(&self, instance: &str, resource_id_or_name: &str, now: Timestamp) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.entries.iter().any(|((inst, key), record)| {
            inst == instance
                && record.matches_identifier(key, resource_id_or_name)
                && now <= record.grace_until
        })
    }

    /// Returns all active tombstones recorded for `instance`.
    pub fn active_for_instance(&self, instance: &str) -> Vec<TombstoneEntry> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .entries
            .iter()
            .filter(|((inst, _), _)| inst == instance)
            .map(|((inst, key), record)| TombstoneEntry {
                instance: inst.clone(),
                resource_key: key.clone(),
                deleted_at: record.deleted_at,
                grace_until: record.grace_until,
            })
            .collect()
    }

    /// Computes the reconciled view rows and deferred tombstone mutations without mutating
    /// active entries or recorded alerts. Call [`Self::commit_reconcile`] only after the
    /// observation passes its publication fence.
    pub fn preview_reconcile_rows(
        &self,
        instance: &str,
        rows: Vec<MachineRow>,
        now: Timestamp,
    ) -> (ReconcileOutcome, TombstoneCommit) {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let active_entries: Vec<(String, u64)> = state
            .entries
            .iter()
            .filter(|((inst, _), _)| inst == instance)
            .map(|((_, key), rec)| (key.clone(), rec.revision))
            .collect();
        if active_entries.is_empty() {
            return (
                ReconcileOutcome {
                    rows,
                    ..ReconcileOutcome::default()
                },
                TombstoneCommit::default(),
            );
        }

        let mut outcome = ReconcileOutcome::default();
        let mut commit = TombstoneCommit::default();
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();

        for row in rows {
            let matched = active_entries.iter().find(|(key, _)| {
                state
                    .entries
                    .get(&(instance.to_owned(), key.clone()))
                    .is_some_and(|rec| rec.matches_row(key, &row))
            });
            let Some((key, _)) = matched.cloned() else {
                outcome.rows.push(row);
                continue;
            };
            seen_keys.insert(key.clone());
            let Some(record) = state.entries.get(&(instance.to_owned(), key.clone())) else {
                outcome.rows.push(row);
                continue;
            };
            if now <= record.grace_until {
                outcome.suppressed.push(key);
            } else {
                let alert = ResurrectionAlert {
                    instance: instance.to_owned(),
                    resource_id: row.resource.id.clone(),
                    machine: row.machine.clone(),
                    deleted_at: record.deleted_at,
                    observed_at: now,
                    reason: SW_DELETE_RESURRECTED,
                    message: format!(
                        "{} ({}) on {instance} reappeared in inventory after deletion at {} (grace expired at {}).",
                        row.machine, row.resource.id, record.deleted_at, record.grace_until
                    ),
                };
                commit
                    .alerts
                    .push((key.clone(), record.revision, alert.clone()));
                outcome.resurrected.push(alert);
                outcome.rows.push(row);
                commit.expired_keys.push((key, record.revision));
            }
        }

        for (key, rev) in active_entries {
            if !seen_keys.contains(&key) {
                outcome.cleared.push(key.clone());
                commit.cleared_keys.push((key, rev));
            }
        }

        (outcome, commit)
    }

    /// Applies deferred tombstone removals and resurrection alerts produced by
    /// [`Self::preview_reconcile_rows`], skipping entries superseded by a newer deletion revision.
    /// Returns the subset of resurrection alerts whose tombstone revision still matched.
    pub fn commit_reconcile(
        &self,
        instance: &str,
        commit: TombstoneCommit,
    ) -> Vec<ResurrectionAlert> {
        if commit.expired_keys.is_empty()
            && commit.cleared_keys.is_empty()
            && commit.alerts.is_empty()
        {
            return Vec::new();
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut committed_alerts = Vec::new();
        for (key, rev, alert) in commit.alerts {
            if state
                .entries
                .get(&(instance.to_owned(), key))
                .is_some_and(|rec| rec.revision == rev)
            {
                state.alerts.push(alert.clone());
                committed_alerts.push(alert);
            }
        }
        for (key, rev) in commit.expired_keys {
            let entry_key = (instance.to_owned(), key);
            if state
                .entries
                .get(&entry_key)
                .is_some_and(|rec| rec.revision == rev)
            {
                state.entries.remove(&entry_key);
            }
        }
        for (key, rev) in commit.cleared_keys {
            let entry_key = (instance.to_owned(), key);
            if state
                .entries
                .get(&entry_key)
                .is_some_and(|rec| rec.revision == rev)
            {
                state.entries.remove(&entry_key);
            }
        }
        committed_alerts
    }

    /// Reconciles one complete inventory listing of `instance` at `now` against active
    /// tombstones:
    /// - Rows matching an active tombstone with `now <= grace_until` are suppressed.
    /// - Rows matching an expired tombstone (`now > grace_until`) clear suppression, remain in
    ///   `outcome.rows` so the View shows truth, and emit a `SW_DELETE_RESURRECTED` alert.
    /// - Tombstones whose resource no longer appears in `rows` are cleared cleanly.
    pub fn reconcile_rows(
        &self,
        instance: &str,
        rows: Vec<MachineRow>,
        now: Timestamp,
    ) -> ReconcileOutcome {
        let (outcome, commit) = self.preview_reconcile_rows(instance, rows, now);
        self.commit_reconcile(instance, commit);
        outcome
    }

    /// Returns all resurrection alerts recorded so far.
    pub fn alerts(&self) -> Vec<ResurrectionAlert> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .alerts
            .clone()
    }
}

/// Builds the alert-state row emitted inside `inventory.observe.v1` output for the kernel's
/// `notifications` View router.
pub(crate) fn alert_state_row(instance: &str, resurrected: &[ResurrectionAlert]) -> Value {
    if let Some(first) = resurrected.first() {
        let machines: Vec<&str> = resurrected.iter().map(|a| a.machine.as_str()).collect();
        json!({
            "instance": instance,
            "status": "alerting",
            "reason": SW_DELETE_RESURRECTED.as_str(),
            "machine": first.machine,
            "resource_id": first.resource_id,
            "count": resurrected.len(),
            "machines": machines,
            "message": first.message,
        })
    } else {
        json!({
            "instance": instance,
            "status": "ok",
            "count": 0,
        })
    }
}

/// Notification rule routing `SW_DELETE_RESURRECTED` alerts from `inventory.observe.v1` into
/// the kernel's `notifications` View.
pub fn delete_resurrected_rule() -> Result<NotificationRule, sw_kernel_types::InvalidCapability> {
    delete_resurrected_rule_for(DELETE_RESURRECTED_RULE_ID, crate::INVENTORY)
}

/// Notification rule routing `SW_DELETE_RESURRECTED` alerts from `inventory.poll.v1` into
/// the kernel's `notifications` View.
pub fn delete_resurrected_poll_rule() -> Result<NotificationRule, sw_kernel_types::InvalidCapability>
{
    delete_resurrected_rule_for(DELETE_RESURRECTED_POLL_RULE_ID, crate::INVENTORY_POLL)
}

fn delete_resurrected_rule_for(
    id: &str,
    capability: &str,
) -> Result<NotificationRule, sw_kernel_types::InvalidCapability> {
    Ok(NotificationRule {
        id: id.into(),
        source: RuleSource::Capability(CapabilityName::new(capability)?),
        key: "machines:{instance}:delete-resurrected".into(),
        rows: "/alert_states".into(),
        alert_when: Predicate(vec![
            Clause::Exists(Side::Previous),
            Clause::not(Side::Previous, "status", "alerting"),
            Clause::is_in(Side::Current, "status", &["alerting"]),
        ]),
        keep: vec![
            "reason".into(),
            "machine".into(),
            "resource_id".into(),
            "count".into(),
            "message".into(),
        ],
        show: vec!["reason".into(), "machine".into(), "resource_id".into()],
        refetch: Some(Refetch {
            view: crate::VIEW.into(),
            arguments: Map::new(),
        }),
        message: Some(Arc::new(|current| {
            current
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    "Deleted machine reappeared in provider inventory after grace window.".into()
                })
        })),
        retain: None,
    })
}

fn normalize_key(raw: &str) -> String {
    raw.rsplit_once('/')
        .map_or_else(|| raw.to_owned(), |(_, bare)| bare.to_owned())
}

#[cfg(test)]
mod tests {
    use sw_compute::{
        InstanceId, LifecycleAction, MachineState, Platform, Resource, ResourceGeneration,
        ResourceId,
    };

    use super::*;

    fn row(name: &str) -> MachineRow {
        let resource = Resource {
            id: ResourceId(format!("res_cloud_{name}")),
            name: name.to_owned(),
            external_id: Some(format!("ext-{name}")),
            generation: ResourceGeneration(1),
            state: MachineState::Running,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(4096),
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: BTreeMap::new(),
        };
        MachineRow::of(
            "gate",
            "cloud",
            &InstanceId::new("cloud-1").expect("id"),
            &resource,
        )
    }

    #[test]
    fn suppresses_within_grace_clears_on_disappearance_and_alerts_past_grace() {
        let tombstones = DeletionTombstones::new();
        let t0: Timestamp = "2026-11-26T10:00:00Z".parse().expect("ts");

        // Record deletion of dev-1; within 60s grace it must stay suppressed.
        let entry = tombstones.record_deleted("cloud-1", "dev-1", t0);
        assert_eq!(entry.grace_until, t0 + SignedDuration::from_secs(60));
        assert!(tombstones.is_suppressed("cloud-1", "dev-1", t0 + SignedDuration::from_secs(30)));
        assert!(tombstones.is_suppressed("cloud-1", "dev-1", t0 + SignedDuration::from_secs(60)));
        assert!(!tombstones.is_suppressed("cloud-1", "dev-1", t0 + SignedDuration::from_secs(61)));

        let within = tombstones.reconcile_rows(
            "cloud-1",
            vec![row("dev-1"), row("dev-2")],
            t0 + SignedDuration::from_secs(45),
        );
        assert_eq!(within.rows.len(), 1);
        assert_eq!(within.rows[0].fleet.name, "dev-2");
        assert_eq!(within.suppressed, vec!["dev-1"]);
        assert!(within.resurrected.is_empty());
        assert!(within.cleared.is_empty());

        // Past 60s grace, dev-1 is STILL reported: show truth and emit SW_DELETE_RESURRECTED.
        let past = tombstones.reconcile_rows(
            "cloud-1",
            vec![row("dev-1"), row("dev-2")],
            t0 + SignedDuration::from_secs(61),
        );
        assert_eq!(past.rows.len(), 2);
        assert!(past.suppressed.is_empty());
        assert_eq!(past.resurrected.len(), 1);
        assert_eq!(past.resurrected[0].reason, SW_DELETE_RESURRECTED);
        assert_eq!(past.resurrected[0].machine, "cloud-1/dev-1");
        assert!(tombstones.active_for_instance("cloud-1").is_empty());

        // Clean disappearance clears tombstone without emitting any alert.
        tombstones.record_deleted("cloud-1", "dev-2", t0 + SignedDuration::from_secs(70));
        let gone = tombstones.reconcile_rows(
            "cloud-1",
            vec![row("dev-1")],
            t0 + SignedDuration::from_secs(80),
        );
        assert_eq!(gone.cleared, vec!["dev-2"]);
        assert!(gone.resurrected.is_empty());
        assert!(tombstones.active_for_instance("cloud-1").is_empty());
    }

    #[test]
    fn recreated_machine_with_new_external_id_or_generation_is_never_suppressed() {
        let tombstones = DeletionTombstones::new();
        let t0: Timestamp = "2026-12-04T01:00:00Z".parse().expect("ts");

        // Delete incarnation (ext-old, gen 1), followed by settlement hook calling record_deleted.
        tombstones.record_deleted_incarnation(
            "cloud-1",
            "dev-1",
            &["res_dev-1", "ext-old"],
            Some("ext-old"),
            Some(1),
            t0,
        );
        tombstones.record_deleted("cloud-1", "dev-1", t0 + SignedDuration::from_secs(1));

        // Same incarnation still appears -> suppressed within grace.
        let mut old_row = row("dev-1");
        old_row.external_id = Some("ext-old".into());
        old_row.resource.generation = 1;
        let stale =
            tombstones.reconcile_rows("cloud-1", vec![old_row], t0 + SignedDuration::from_secs(5));
        assert!(stale.rows.is_empty());
        assert_eq!(stale.suppressed, vec!["dev-1"]);
        assert!(stale.resurrected.is_empty());

        // Recreated incarnation with a brand-new external_id appears immediately and clears
        // the old tombstone cleanly without emitting SW_DELETE_RESURRECTED.
        let mut recreated = row("dev-1");
        recreated.external_id = Some("ext-new".into());
        recreated.resource.generation = 1;
        let fresh = tombstones.reconcile_rows(
            "cloud-1",
            vec![recreated],
            t0 + SignedDuration::from_secs(10),
        );
        assert_eq!(fresh.rows.len(), 1);
        assert_eq!(fresh.rows[0].external_id.as_deref(), Some("ext-new"));
        assert!(fresh.suppressed.is_empty());
        assert!(fresh.resurrected.is_empty());
        assert_eq!(fresh.cleared, vec!["dev-1"]);
        assert!(tombstones.active_for_instance("cloud-1").is_empty());

        // Strictly newer generation with same external_id is also never suppressed.
        tombstones.record_deleted_incarnation(
            "cloud-1",
            "dev-2",
            &[],
            Some("ext-2"),
            Some(2),
            t0 + SignedDuration::from_secs(20),
        );
        let mut newer_gen = row("dev-2");
        newer_gen.external_id = Some("ext-2".into());
        newer_gen.resource.generation = 3;
        let fresh_gen = tombstones.reconcile_rows(
            "cloud-1",
            vec![newer_gen],
            t0 + SignedDuration::from_secs(25),
        );
        assert_eq!(fresh_gen.rows.len(), 1);
        assert!(fresh_gen.suppressed.is_empty());
        assert!(fresh_gen.resurrected.is_empty());
        assert_eq!(fresh_gen.cleared, vec!["dev-2"]);

        // Explicit clear_resource clears an active tombstone immediately.
        tombstones.record_deleted("cloud-1", "dev-3", t0 + SignedDuration::from_secs(30));
        assert!(tombstones.clear_resource("cloud-1", "cloud/dev-3"));
        assert!(!tombstones.is_suppressed("cloud-1", "dev-3", t0 + SignedDuration::from_secs(35)));
    }

    #[test]
    fn commit_reconcile_preserves_newer_deletion_revision_and_drops_stale_alert() {
        let tombstones = DeletionTombstones::new();
        let t0: Timestamp = "2026-12-27T10:00:00Z".parse().expect("ts");

        // Record rev 1 tombstones for dev-expired (will expire) and dev-cleared (will disappear).
        tombstones.record_deleted("cloud-1", "dev-expired", t0);
        tombstones.record_deleted("cloud-1", "dev-cleared", t0);

        let (preview, stale_commit) = tombstones.preview_reconcile_rows(
            "cloud-1",
            vec![row("dev-expired")],
            t0 + SignedDuration::from_secs(120),
        );
        assert_eq!(preview.resurrected.len(), 1);
        assert_eq!(preview.cleared, vec!["dev-cleared"]);

        // Before commit runs, newer deletions (rev 2) replace both entries.
        let t_new = t0 + SignedDuration::from_secs(125);
        tombstones.record_deleted("cloud-1", "dev-expired", t_new);
        tombstones.record_deleted("cloud-1", "dev-cleared", t_new);

        let committed = tombstones.commit_reconcile("cloud-1", stale_commit);
        assert!(
            committed.is_empty(),
            "stale commit must return zero committed alerts for superseded revision"
        );

        assert!(
            tombstones.is_suppressed(
                "cloud-1",
                "dev-expired",
                t_new + SignedDuration::from_secs(5)
            ),
            "stale expired commit must not remove newer deletion revision"
        );
        assert!(
            tombstones.is_suppressed(
                "cloud-1",
                "dev-cleared",
                t_new + SignedDuration::from_secs(5)
            ),
            "stale cleared commit must not remove newer deletion revision"
        );
        assert!(
            tombstones.alerts().is_empty(),
            "stale commit must not emit alert for superseded tombstone revision"
        );

        // A fresh reconcile matching rev 2 past grace still alerts and removes cleanly.
        let fresh = tombstones.reconcile_rows(
            "cloud-1",
            vec![row("dev-expired")],
            t_new + SignedDuration::from_secs(120),
        );
        assert_eq!(fresh.resurrected.len(), 1);
        assert_eq!(fresh.cleared, vec!["dev-cleared"]);
        assert!(tombstones.active_for_instance("cloud-1").is_empty());
        assert_eq!(tombstones.alerts().len(), 1);
    }
}

//! Durable failure inventory, input-revision fingerprinting, same-digest repair detection,
//! and enforcing per-`(bundle, ContextId)` repair token buckets (Phase 4: I4 / I5).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_digest::{Bundle as BundleKind, Digest};
use sw_kernel::bundle::BundleFailure;
use sw_kernel::{ContextId, Reason};

use crate::ExtensionError;
use crate::installed::Installed;
use crate::modules::{Behind, Modules};
use crate::upgrade_stage::write_atomic_via;

const FAILED_INPUTS_FILE: &str = "extensions-failed-inputs.json";
pub(crate) const FAILED_INPUTS_DIR: &str = ".failed-inputs";

pub(crate) use crate::bundle_lock::clear_stale_work_dirs;
const REPAIR_BUCKET_CAPACITY: f64 = 3.0;
const REPAIR_REFILL_PER_HOUR: f64 = 6.0;

static FAILED_PERSIST_SEQ: AtomicU64 = AtomicU64::new(0);

/// Persisted snapshot of the last failed start's inputs for a `(bundle, ContextId)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FailedInputRecord {
    pub(crate) generation: Option<String>,
    pub(crate) input_revision: String,
    pub(crate) reason: String,
    #[serde(default)]
    pub(crate) detail: String,
    pub(crate) attempts: u32,
    pub(crate) since: String,
}

/// Per-`(bundle, ContextId)` enforcing repair token bucket for transient self-healing.
#[derive(Debug, Clone)]
pub(crate) struct RepairBucket {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last_refill: Option<Timestamp>,
}

impl Default for RepairBucket {
    fn default() -> Self {
        Self::new(REPAIR_BUCKET_CAPACITY, REPAIR_REFILL_PER_HOUR)
    }
}

impl RepairBucket {
    pub(crate) fn new(capacity: f64, refill_per_hour: f64) -> Self {
        Self {
            capacity: capacity.max(1.0),
            refill_per_sec: (refill_per_hour / 3600.0).max(0.0),
            tokens: capacity.max(1.0),
            last_refill: None,
        }
    }

    /// Returns whether at least 1 repair token is available at `now` without consuming it.
    pub(crate) fn peek_available(&self, now: Timestamp) -> bool {
        let mut tokens = self.tokens;
        if let Some(prev) = self.last_refill {
            let secs = (now.duration_since(prev).as_secs_f64()).max(0.0);
            tokens = (tokens + secs * self.refill_per_sec).min(self.capacity);
        }
        tokens >= 1.0
    }

    /// Consumes 1 repair token if available at `now` after refilling elapsed time.
    pub(crate) fn try_take(&mut self, now: Timestamp) -> bool {
        if let Some(prev) = self.last_refill {
            let secs = (now.duration_since(prev).as_secs_f64()).max(0.0);
            self.tokens = (self.tokens + secs * self.refill_per_sec).min(self.capacity);
        }
        self.last_refill = Some(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub(crate) fn available_tokens(&self) -> f64 {
        self.tokens
    }
}

pub(crate) use crate::bundle_lock::{
    actual_executable_matches, input_revision, is_deterministic_refusal,
};

fn failed_inputs_path(work_dir: &Path) -> PathBuf {
    if work_dir.file_name().and_then(|n| n.to_str()) == Some("extensions") {
        work_dir.with_file_name(FAILED_INPUTS_FILE)
    } else {
        work_dir.join(".failed-inputs").join("state.json")
    }
}

/// Durable store of failed bundle input revisions and enforcing repair token buckets.
#[derive(Debug)]
pub(crate) struct FailedInputStore {
    work_dir: PathBuf,
    records: Mutex<BTreeMap<(String, ContextId), FailedInputRecord>>,
    buckets: Mutex<BTreeMap<(String, ContextId), RepairBucket>>,
    persist_seq: AtomicU64,
    persist_io: Mutex<()>,
}

impl FailedInputStore {
    pub(crate) fn load(work_dir: &Path) -> Self {
        let records = load_failed_inputs(work_dir);
        Self {
            work_dir: work_dir.to_path_buf(),
            records: Mutex::new(records),
            buckets: Mutex::default(),
            persist_seq: AtomicU64::new(0),
            persist_io: Mutex::new(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_failure(
        &self,
        bundle: &str,
        context: &ContextId,
        generation: Option<String>,
        input_rev: String,
        reason: &str,
        detail: &str,
        since: Timestamp,
    ) -> u32 {
        let (snapshot, seq, attempts) = {
            let mut map = self.records.lock().unwrap_or_else(PoisonError::into_inner);
            let key = (bundle.to_owned(), context.clone());
            let attempts = map
                .get(&key)
                .map(|prev| prev.attempts.saturating_add(1))
                .unwrap_or(1);
            map.insert(
                key,
                FailedInputRecord {
                    generation,
                    input_revision: input_rev,
                    reason: reason.to_owned(),
                    detail: detail.to_owned(),
                    attempts,
                    since: since.to_string(),
                },
            );
            let seq = self.persist_seq.fetch_add(1, Ordering::AcqRel) + 1;
            (map.clone(), seq, attempts)
        };
        self.flush_snapshot(&snapshot, seq);
        attempts
    }

    pub(crate) fn clear(&self, bundle: &str, context: &ContextId) {
        let maybe = {
            let mut map = self.records.lock().unwrap_or_else(PoisonError::into_inner);
            if map.remove(&(bundle.to_owned(), context.clone())).is_none() {
                None
            } else {
                let seq = self.persist_seq.fetch_add(1, Ordering::AcqRel) + 1;
                Some((map.clone(), seq))
            }
        };
        if let Some((snapshot, seq)) = maybe {
            self.flush_snapshot(&snapshot, seq);
        }
    }

    pub(crate) fn get(&self, bundle: &str, context: &ContextId) -> Option<FailedInputRecord> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(bundle.to_owned(), context.clone()))
            .cloned()
    }

    pub(crate) fn snapshot_records(&self) -> Vec<((String, ContextId), FailedInputRecord)> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

pub(crate) struct SelfHealCheck<'a> {
    pub(crate) failed_digest: Option<&'a Digest<BundleKind>>,
    pub(crate) failed_reason: Option<&'a str>,
    pub(crate) offer_digest: &'a Digest<BundleKind>,
    pub(crate) inst: Option<&'a Installed>,
    pub(crate) settings: Option<&'a Value>,
    pub(crate) config_dir: &'a Path,
    pub(crate) now: Timestamp,
    pub(crate) consume_token: bool,
}

impl FailedInputStore {
    pub(crate) fn should_self_heal(
        &self,
        bundle: &str,
        context: &ContextId,
        check: SelfHealCheck<'_>,
    ) -> bool {
        if check.failed_digest.is_some_and(|d| d != check.offer_digest) {
            return true;
        }
        let reason_str = check.failed_reason.unwrap_or("");
        if let Some(inst) = check.inst {
            if reason_str == "SW_EXTENSION_DIGEST" {
                return actual_executable_matches(inst);
            }
            let current_rev = input_revision(inst, check.settings, check.config_dir);
            if let Some(prev) = self.get(bundle, context) {
                if prev.input_revision != current_rev {
                    return true;
                }
            } else if !is_deterministic_refusal(reason_str) {
                return self.check_repair_token(bundle, context, check.now, check.consume_token);
            }
        }
        if is_deterministic_refusal(reason_str) {
            return false;
        }
        self.check_repair_token(bundle, context, check.now, check.consume_token)
    }

    fn check_repair_token(
        &self,
        bundle: &str,
        context: &ContextId,
        now: Timestamp,
        consume: bool,
    ) -> bool {
        let mut guard = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let bucket = guard
            .entry((bundle.to_owned(), context.clone()))
            .or_default();
        if consume {
            bucket.try_take(now)
        } else {
            bucket.peek_available(now)
        }
    }

    fn flush_snapshot(
        &self,
        snapshot: &BTreeMap<(String, ContextId), FailedInputRecord>,
        seq: u64,
    ) {
        let _io = self
            .persist_io
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.persist_seq.load(Ordering::Acquire) != seq {
            return;
        }
        let mut nested: BTreeMap<&str, BTreeMap<&str, &FailedInputRecord>> = BTreeMap::new();
        for ((bundle, ctx), rec) in snapshot {
            nested
                .entry(bundle.as_str())
                .or_default()
                .insert(ctx.as_str(), rec);
        }
        let Ok(bytes) = serde_json::to_vec(&nested) else {
            return;
        };
        let path = failed_inputs_path(&self.work_dir);
        if let Some(parent) = path.parent()
            && std::fs::create_dir_all(parent).is_err()
        {
            return;
        }
        let write_id = FAILED_PERSIST_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp.{}.{write_id}", std::process::id()));
        if let Err(err) = write_atomic_via(&path, &tmp, &bytes) {
            tracing::debug!(path = %path.display(), %err, "failed_inputs.persist_skipped");
        }
    }
}

fn load_failed_inputs(work_dir: &Path) -> BTreeMap<(String, ContextId), FailedInputRecord> {
    let path = failed_inputs_path(work_dir);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    let Ok(raw) =
        serde_json::from_str::<BTreeMap<String, BTreeMap<String, FailedInputRecord>>>(&text)
    else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (bundle, by_ctx) in raw {
        for (ctx_str, rec) in by_ctx {
            if let Ok(ctx) = ctx_str.parse::<ContextId>() {
                out.insert((bundle.clone(), ctx), rec);
            }
        }
    }
    out
}

/// Converts boot-scan [`ExtensionError`] problems into tenant-safe [`BundleFailure`] records,
/// stripping raw host directory prefixes so Views never leak absolute host paths.
pub(crate) fn sanitize_boot_problems(
    roots: &[&Path],
    problems: &[ExtensionError],
    now: Timestamp,
) -> Vec<BundleFailure> {
    let mut out = Vec::with_capacity(problems.len());
    for err in problems {
        let (bundle, reason, detail) = match err {
            ExtensionError::Installed { path, message } => {
                let bundle = bundle_name_from_path(roots, Path::new(path));
                let clean_msg = strip_roots(roots, message);
                (bundle, Reason::new("SW_EXTENSION_INSTALL"), clean_msg)
            }
            ExtensionError::Manifest { reason, message } => {
                let bundle = message
                    .split_whitespace()
                    .next()
                    .and_then(|tok| tok.split('@').next())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("unknown")
                    .to_owned();
                let clean_msg = strip_roots(roots, message);
                (bundle, Reason::new(reason), clean_msg)
            }
            ExtensionError::Duplicate(reference) => {
                let bundle = reference.split('@').next().unwrap_or(reference).to_owned();
                (
                    bundle,
                    Reason::new("SW_MODULE_STATE"),
                    format!("{reference} is offered twice"),
                )
            }
        };
        out.push(BundleFailure {
            bundle,
            context: None,
            attempted_digest: None,
            running_digest: None,
            input_revision: None,
            reason,
            detail,
            since: now,
            attempts: 1,
        });
    }
    out
}

fn bundle_name_from_path(roots: &[&Path], path: &Path) -> String {
    for root in roots {
        if let Ok(rel) = path.strip_prefix(root)
            && let Some(first) = rel.components().next()
        {
            let name = first.as_os_str().to_string_lossy();
            if !name.is_empty() {
                return name.into_owned();
            }
        }
    }
    path.parent()
        .and_then(|p| p.file_name())
        .or_else(|| path.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn strip_roots(roots: &[&Path], text: &str) -> String {
    let mut cleaned = text.to_owned();
    for root in roots {
        let prefix = root.to_string_lossy();
        if !prefix.is_empty() {
            cleaned = cleaned.replace(&format!("{prefix}/"), "");
            cleaned = cleaned.replace(prefix.as_ref(), "<bundles>");
        }
    }
    cleaned
}

/// Failure inventory and repair state owned by [`Modules`].
#[derive(Debug)]
pub(crate) struct RepairState {
    pub(crate) boot_failures: Vec<BundleFailure>,
    pub(crate) failed_inputs: FailedInputStore,
}

impl RepairState {
    pub(crate) fn new(work_dir: &Path, boot_failures: Vec<BundleFailure>) -> Self {
        Self {
            boot_failures,
            failed_inputs: FailedInputStore::load(work_dir),
        }
    }
}

impl Modules {
    /// Rehydrates persisted deterministic start failures into `last_failures` and
    /// `BundleAvailability` on reopen when on-disk inputs remain unchanged, so conditions,
    /// `modules` View, and role availability survive restarts without triggering retry storms.
    pub(crate) fn rehydrate_persisted_failures(&self) {
        for ((bundle, ctx), rec) in self.repair.failed_inputs.snapshot_records() {
            // Prefer a newly selected Context pin or upgraded active generation over a stale
            // persisted failure generation so pinning/upgrading immediately resets old refusals.
            let pinned = self
                .context_generation(&bundle, &ctx)
                .filter(|d| self.offered_read().contains_key(d));
            let Some(chosen_digest) =
                pinned.or_else(|| self.active_digest(&bundle)).or_else(|| {
                    rec.generation
                        .as_deref()
                        .and_then(|d| d.parse::<Digest<BundleKind>>().ok())
                        .filter(|d| self.offered_read().contains_key(d))
                })
            else {
                continue;
            };
            let Some(offer) = self.offered_read().get(&chosen_digest).cloned() else {
                continue;
            };
            if self.should_self_heal_failed(
                &bundle,
                &ctx,
                rec.generation.as_deref().unwrap_or(""),
                Some(rec.reason.as_str()),
                &chosen_digest,
                &offer,
                false,
            ) {
                continue;
            }
            let since = rec
                .since
                .parse::<Timestamp>()
                .unwrap_or_else(|_| (self.settings.now)());
            let detail: std::sync::Arc<str> = if rec.detail.is_empty() {
                format!("{bundle} failed with {}", rec.reason).into()
            } else {
                rec.detail.clone().into()
            };
            let reason = Reason::read(rec.reason.clone());
            self.last_failures
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(ctx.clone())
                .or_default()
                .insert(
                    bundle.clone(),
                    crate::availability::StartFailure {
                        reason: reason.clone(),
                        detail: std::sync::Arc::clone(&detail),
                        generation: rec.generation.clone(),
                        since,
                    },
                );
            self.roles.mark_unavailable_in(
                &bundle,
                &ctx,
                reason.clone(),
                std::sync::Arc::clone(&detail),
                rec.generation.clone(),
                since,
                None,
            );
            if let Some(session) = self.settings.providers.session_in(&bundle, &ctx) {
                session.availability().mark_unavailable(
                    reason,
                    detail,
                    rec.generation.clone(),
                    since,
                    None,
                );
            }
        }
    }

    /// Returns sanitized boot-scan failures plus active Context-scoped start failures.
    /// When `filter_ctx` is `Some(ctx)`, skips host-wide `offered` and `running` scans entirely
    /// whenever `ctx` has no active start failures, and preserves strict lock ordering when it does.
    pub(crate) fn collect_boot_failures_for(
        &self,
        filter_ctx: Option<&ContextId>,
    ) -> Vec<BundleFailure> {
        let mut out: Vec<BundleFailure> = self
            .repair
            .boot_failures
            .iter()
            .filter(|f| {
                filter_ctx
                    .is_none_or(|want| f.context.is_none() || f.context.as_ref() == Some(want))
            })
            .cloned()
            .collect();
        let failures = self.snapshot_failures_for(filter_ctx);
        if failures.is_empty() {
            return out;
        }
        // For single-Context reads, only inspect offered digests belonging to the locally failed
        // bundles and perform O(log R) point lookups in `running` — never scanning unrelated
        // tenants' running processes (Gate P3).
        let running_by_bundle_ctx: BTreeMap<(String, ContextId), String> =
            if let Some(want) = filter_ctx {
                let failed_bundles: std::collections::BTreeSet<&str> =
                    failures.iter().map(|((b, _), _)| b.as_str()).collect();
                let candidates: Vec<(String, Digest<BundleKind>)> = self
                    .offered_read()
                    .iter()
                    .filter(|(_, o)| failed_bundles.contains(o.manifest.id()))
                    .map(|(d, o)| (o.manifest.id().to_owned(), *d))
                    .collect();
                let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
                let mut found = BTreeMap::new();
                for (bundle, digest) in candidates {
                    let key_scoped = crate::modules::ProcessKey {
                        digest,
                        context: Some(want.clone()),
                        authority: None,
                    };
                    let key_default = want.is_default().then_some(crate::modules::ProcessKey {
                        digest,
                        context: None,
                        authority: None,
                    });
                    if running.contains_key(&key_scoped)
                        || key_default.is_some_and(|k| running.contains_key(&k))
                    {
                        found.insert((bundle, want.clone()), digest.to_string());
                    }
                }
                found
            } else {
                let digest_to_bundle: BTreeMap<Digest<BundleKind>, String> = self
                    .offered_read()
                    .iter()
                    .map(|(d, o)| (*d, o.manifest.id().to_owned()))
                    .collect();
                self.running
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .keys()
                    .filter_map(|k| {
                        let bundle = digest_to_bundle.get(&k.digest)?;
                        Some((
                            (bundle.clone(), k.context.clone().unwrap_or_default()),
                            k.digest.to_string(),
                        ))
                    })
                    .collect()
            };
        for ((bundle, ctx), f) in failures {
            let rec = self.repair.failed_inputs.get(&bundle, &ctx);
            let running_digest = running_by_bundle_ctx
                .get(&(bundle.clone(), ctx.clone()))
                .cloned();
            out.push(BundleFailure {
                bundle,
                // Always `Some(ctx)` (including `Some(default)`) so default-Context failures
                // are strictly distinct from host-global (`None`) boot-scan failures.
                context: Some(ctx),
                attempted_digest: f.generation,
                running_digest,
                input_revision: rec.as_ref().map(|r| r.input_revision.clone()),
                reason: f.reason,
                detail: f.detail.to_string(),
                since: f.since,
                attempts: rec.as_ref().map_or(1, |r| r.attempts),
            });
        }
        out
    }

    /// Computes and persists the failed-start input fingerprint for `(bundle, context)`.
    pub(crate) fn record_failed_input_fingerprint(
        &self,
        bundle: &str,
        context: &ContextId,
        generation: Option<String>,
        reason: &str,
        detail: &str,
        since: Timestamp,
    ) {
        let inst = generation
            .as_deref()
            .and_then(|d| d.parse::<Digest<BundleKind>>().ok())
            .or_else(|| self.active_digest(bundle))
            .and_then(|d| self.offered_read().get(&d).cloned())
            .and_then(|o| match o.code {
                Behind::Installed(i) => Some(i),
                Behind::Compiled { .. } => None,
            });
        let settings = self.settings_for(bundle, context);
        let rev = inst
            .as_ref()
            .map(|i| input_revision(i, settings.as_ref(), &self.settings.confine.config))
            .unwrap_or_else(|| format!("gen:{}", generation.as_deref().unwrap_or("unknown")));
        let _ = self
            .repair
            .failed_inputs
            .record_failure(bundle, context, generation, rev, reason, detail, since);
    }

    /// Evaluates whether a `failed` module row is eligible for self-healing; consumes a
    /// transient retry token only when `consume_token` is `true` (at actual submission time).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn should_self_heal_failed(
        &self,
        bundle: &str,
        context: &ContextId,
        row_digest: &str,
        row_reason: Option<&str>,
        offer_digest: &Digest<BundleKind>,
        offer: &crate::modules::Offer,
        consume_token: bool,
    ) -> bool {
        let failed_digest = row_digest.parse::<Digest<BundleKind>>().ok();
        let inst = match &offer.code {
            Behind::Installed(i) => Some(i),
            Behind::Compiled { .. } => None,
        };
        let settings = self.settings_for(bundle, context);
        let now = (self.settings.now)();
        self.repair.failed_inputs.should_self_heal(
            bundle,
            context,
            SelfHealCheck {
                failed_digest: failed_digest.as_ref(),
                failed_reason: row_reason,
                offer_digest,
                inst,
                settings: settings.as_ref(),
                config_dir: &self.settings.confine.config,
                now,
                consume_token,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_bucket_enforces_capacity_and_refills_over_time() {
        let t0: Timestamp = "2026-12-08T10:00:00Z".parse().expect("ts");
        let mut bucket = RepairBucket::new(2.0, 6.0); // 1 token per 10 min
        assert!(bucket.try_take(t0));
        assert!(bucket.try_take(t0));
        assert!(!bucket.try_take(t0), "third immediate retry must be denied");
        assert!(bucket.available_tokens() < 1.0);
        let t1 = t0
            .checked_add(jiff::SignedDuration::from_mins(11))
            .expect("t1");
        assert!(bucket.try_take(t1), "token must refill after 11 min");
    }

    #[test]
    fn sanitize_boot_problems_strips_host_paths_and_extracts_bundle_id() {
        let root = Path::new("/home/alice/.config/somewhere/bundles");
        let problems = vec![ExtensionError::Installed {
            path: "/home/alice/.config/somewhere/bundles/broken-pack/manifest.json".into(),
            message:
                "invalid JSON in /home/alice/.config/somewhere/bundles/broken-pack/manifest.json"
                    .into(),
        }];
        let now: Timestamp = "2026-12-08T10:00:00Z".parse().expect("ts");
        let failures = sanitize_boot_problems(&[root], &problems, now);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].bundle, "broken-pack");
        assert_eq!(failures[0].reason.as_str(), "SW_EXTENSION_INSTALL");
        assert!(
            !failures[0].detail.contains("/home/alice"),
            "host path leaked: {}",
            failures[0].detail
        );
    }
}

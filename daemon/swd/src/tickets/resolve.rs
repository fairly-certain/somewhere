//! `tickets.resolve.v1` execution, per-link Generation provenance cache, explicit
//! 1/3–2/3 budget splitting, and truthful coverage reporting (Phase 5).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_bundle::ticket_role::{CallProvenance, DynTicketSource, parse_http_url_host};
use sw_claims::Reference;
use sw_compute::{Clock, SystemClock};
use sw_family_claims::{ReferenceSnapshot, ReferenceSnapshots};
use sw_kernel::{
    ContextId, EffectCall, EffectError, EffectFuture, Execute, Receipt, current_attempt_budget,
};

use super::observe::StageBudget;
use super::{
    ADAPTER, RESOLVE_CAPABILITY, TicketContextStore, TicketSettings, normalize_ticket_input_with,
    validate_issue_key,
};
use crate::error::err_failed;

/// Maximum age before a cached ticket snapshot is considered stale during `fetch: true`.
pub const SNAPSHOT_FRESH_TTL: SignedDuration = SignedDuration::from_mins(5);

const DEFAULT_RESOLVE_TOTAL_BUDGET: Duration = Duration::from_secs(15);
const MIN_STAGE_BUDGET: Duration = Duration::from_millis(250);
const MAX_RESOLVE_STAGE_BUDGET: Duration = Duration::from_secs(5);
const SAFETY_HEADROOM: Duration = Duration::from_millis(500);

/// Truthful coverage status reported by `tickets.resolve.v1` and `tickets.snapshots.observe.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketCoverage {
    /// Verified live fetch (or fresh verified snapshot within TTL).
    Checked,
    /// Local-only normalization (`fetch = false`), no live tracker verification performed.
    Unchecked,
    /// Last-known cached snapshot returned after TTL expiry or tracker failure.
    Stale,
    /// Live fetch succeeded only partially (missing fields or subset of tickets).
    Partial,
    /// Live tracker failed/timed out and no cached snapshot was available.
    Unavailable,
}

impl TicketCoverage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Checked => "checked",
            Self::Unchecked => "unchecked",
            Self::Stale => "stale",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Attribution for one cached snapshot field (bundle ID, link Generation, observation time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_bundle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    pub observed_at: String,
}

/// Cached ticket snapshot carrying full per-link Generation provenance and completeness so a
/// cached v1 title returned after a v2 `resolve` retains v1 attribution and partial entries never
/// get promoted to `checked` on cache hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedTicketSnapshot {
    pub snapshot: ReferenceSnapshot,
    pub source_bundle: Option<String>,
    pub generation: Option<String>,
    pub observed_at: Timestamp,
    pub coverage: TicketCoverage,
    pub field_provenance: BTreeMap<String, FieldProvenance>,
}

impl CachedTicketSnapshot {
    pub fn from_snapshot(
        snapshot: ReferenceSnapshot,
        provenance: Option<CallProvenance>,
        observed_at: Timestamp,
    ) -> Self {
        let cov = if snapshot
            .title
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
            && snapshot
                .state
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        {
            TicketCoverage::Checked
        } else {
            TicketCoverage::Partial
        };
        Self::from_live_read(snapshot, provenance.clone(), provenance, cov, observed_at)
    }

    /// Builds a cached entry attributing `title`/`state`/`summary` to `read_prov` and `url` to
    /// `url_prov` (preserving distinct `resolve` vs `read` provenance across a hot-swap).
    pub fn from_live_read(
        snapshot: ReferenceSnapshot,
        read_prov: Option<CallProvenance>,
        url_prov: Option<CallProvenance>,
        coverage: TicketCoverage,
        observed_at: Timestamp,
    ) -> Self {
        let (source_bundle, generation) = match read_prov {
            Some(p) => (Some(p.bundle), Some(p.generation)),
            None => (None, None),
        };
        let read_fp = FieldProvenance {
            source_bundle: source_bundle.clone(),
            generation: generation.clone(),
            observed_at: observed_at.to_string(),
        };
        let url_fp = match url_prov {
            Some(p) => FieldProvenance {
                source_bundle: Some(p.bundle),
                generation: Some(p.generation),
                observed_at: observed_at.to_string(),
            },
            None => read_fp.clone(),
        };
        let mut field_provenance = BTreeMap::new();
        if snapshot.title.is_some() {
            field_provenance.insert("title".into(), read_fp.clone());
        }
        if snapshot.state.is_some() {
            field_provenance.insert("state".into(), read_fp.clone());
        }
        if snapshot.url.is_some() {
            field_provenance.insert("url".into(), url_fp);
        }
        if snapshot.summary.is_some() {
            field_provenance.insert("summary".into(), read_fp);
        }
        Self {
            snapshot,
            source_bundle,
            generation,
            observed_at,
            coverage,
            field_provenance,
        }
    }

    pub fn is_fresh(&self, now: Timestamp) -> bool {
        now.duration_since(self.observed_at) <= SNAPSHOT_FRESH_TTL
    }
}

/// Thread-safe in-memory cache of resolved external ticket snapshots, partitioned by `ContextId`
/// so resolved titles and provenance never leak across Contexts.
#[derive(Debug, Default)]
pub struct TicketSnapshots {
    entries: RwLock<BTreeMap<(ContextId, String), CachedTicketSnapshot>>,
}

impl TicketSnapshots {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, canonical: impl Into<String>, snapshot: ReferenceSnapshot) {
        self.insert_in(&ContextId::default(), canonical, snapshot);
    }

    pub fn insert_in(
        &self,
        context: &ContextId,
        canonical: impl Into<String>,
        snapshot: ReferenceSnapshot,
    ) {
        let entry = CachedTicketSnapshot::from_snapshot(snapshot, None, SystemClock.now());
        self.insert_entry_in(context, canonical, entry);
    }

    pub fn insert_entry_in(
        &self,
        context: &ContextId,
        canonical: impl Into<String>,
        entry: CachedTicketSnapshot,
    ) {
        if let Ok(mut guard) = self.entries.write() {
            guard.insert((context.clone(), canonical.into()), entry);
        }
    }

    pub fn get(&self, canonical: &str) -> Option<ReferenceSnapshot> {
        self.get_in(&ContextId::default(), canonical)
    }

    pub fn get_in(&self, context: &ContextId, canonical: &str) -> Option<ReferenceSnapshot> {
        self.get_entry_in(context, canonical).map(|e| e.snapshot)
    }

    pub fn get_entry_in(
        &self,
        context: &ContextId,
        canonical: &str,
    ) -> Option<CachedTicketSnapshot> {
        self.entries
            .read()
            .ok()
            .and_then(|guard| guard.get(&(context.clone(), canonical.to_owned())).cloned())
    }

    /// Evicts cached snapshots for any Context removed by live configuration reload.
    pub fn retain_contexts(&self, active: &BTreeSet<ContextId>) {
        if let Ok(mut guard) = self.entries.write() {
            guard.retain(|(ctx, _), _| ctx.is_default() || active.contains(ctx));
        }
    }
}

impl ReferenceSnapshots for TicketSnapshots {
    fn resolve(&self, reference: &Reference) -> Option<ReferenceSnapshot> {
        self.get(&reference.canonical())
    }

    fn resolve_in(&self, context: &ContextId, reference: &Reference) -> Option<ReferenceSnapshot> {
        self.get_in(context, &reference.canonical())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveArgs {
    input: String,
    #[serde(default = "default_true")]
    fetch: bool,
}

fn default_true() -> bool {
    true
}

pub(super) fn remaining_effect_budget() -> Duration {
    let raw = current_attempt_budget()
        .map(|b| {
            b.remaining_now()
                .unwrap_or_else(|| b.remaining_duration(SystemClock.now()))
        })
        .unwrap_or(DEFAULT_RESOLVE_TOTAL_BUDGET);
    let after_headroom = raw.saturating_sub(SAFETY_HEADROOM);
    if after_headroom.is_zero() {
        raw.min(MIN_STAGE_BUDGET)
    } else {
        after_headroom
    }
}

pub(super) fn resolve_stage_budget(total_remaining: Duration) -> Duration {
    let third = total_remaining / 3;
    third
        .min(MAX_RESOLVE_STAGE_BUDGET)
        .min(total_remaining)
        .max(Duration::from_millis(1).min(total_remaining))
}

pub(super) fn read_stage_budget(remaining_after_resolve: Duration) -> Duration {
    let two_thirds = (remaining_after_resolve * 2) / 3;
    let floor = MIN_STAGE_BUDGET.min(remaining_after_resolve);
    two_thirds.max(floor).min(remaining_after_resolve)
}

/// Applies explicit Context-level prefix or host mappings BEFORE live routing so a legacy
/// fallback resolver can never hijack a ticket explicitly mapped to another source.
fn apply_explicit_context_binding(raw_input: &str, settings: &TicketSettings) -> String {
    let trimmed = raw_input.trim();
    if let Some((host_full, host_no_port)) = parse_http_url_host(trimmed)
        && let Some(mapped) = settings
            .host_sources
            .get(&host_full)
            .or_else(|| settings.host_sources.get(&host_no_port))
        && let Some((_, tail)) = trimmed.split_once("/issue/")
        && let Some(candidate) = tail.split(['/', '?', '#']).next()
        && let Ok(upper) = validate_issue_key(candidate, trimmed)
    {
        return format!("{mapped}:{upper}");
    }
    if !trimmed.contains(':')
        && let Ok(upper) = validate_issue_key(trimmed, trimmed)
        && let Some((prefix, _)) = upper.split_once('-')
        && let Some(mapped) = settings
            .prefix_sources
            .get(prefix)
            .or_else(|| settings.prefix_sources.get("*"))
    {
        return format!("{mapped}:{upper}");
    }
    trimmed.to_owned()
}

pub(super) struct TicketResolve {
    pub(super) snapshots: Arc<TicketSnapshots>,
    pub(super) contexts: TicketContextStore,
    pub(super) roles: Option<sw_extensions::Roles>,
}

impl Execute for TicketResolve {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: ResolveArgs =
                serde_json::from_value(call.arguments.clone()).map_err(|e| {
                    err_failed(
                        sw_kernel::reason::SW_INTENT_ARGUMENTS,
                        format!("invalid {RESOLVE_CAPABILITY} arguments: {e}"),
                    )
                })?;

            let mut ctx_settings = self.contexts.for_context(call.context);
            let routing_input = apply_explicit_context_binding(&args.input, &ctx_settings);
            let routed = match self.roles.as_ref() {
                Some(roles) => roles
                    .route_ticket_sources_in(call.context, &routing_input)
                    .map_err(|msg| err_failed(sw_kernel::reason::SW_INTENT_ARGUMENTS, msg))?,
                None => Vec::new(),
            };
            enrich_settings_from_roles(&mut ctx_settings, &args.input, &routed);

            // Share ONE awake stage budget across all resolve candidates so legacy
            // fallbacks never renew the 1/3 resolve allowance.
            let total_remaining = remaining_effect_budget();
            let resolve_stage = StageBudget::start(resolve_stage_budget(total_remaining));
            let mut resolve_warnings: Vec<String> = Vec::new();
            let mut resolved_live: Option<(
                Arc<dyn DynTicketSource>,
                sw_bundle::ticket_role::TicketRef,
                Option<CallProvenance>,
            )> = None;

            let explicit_expected_source = routing_input.split_once(':').and_then(|(s, r)| {
                let s = s.trim();
                (!s.is_empty()
                    && !r.trim().is_empty()
                    && !s.eq_ignore_ascii_case("http")
                    && !s.eq_ignore_ascii_case("https"))
                .then(|| s.to_ascii_lowercase())
            });
            for source in &routed {
                let stage_left = resolve_stage.remaining();
                if stage_left.is_zero() {
                    resolve_warnings.push("resolve stage budget exhausted".into());
                    break;
                }
                match source
                    .resolve_with_provenance_budget(&routing_input, stage_left)
                    .await
                {
                    Ok((ticket_ref, prov)) => {
                        if let Some(want) = &explicit_expected_source
                            && !ticket_ref.source.eq_ignore_ascii_case(want)
                        {
                            let label = source.bundle_id().unwrap_or_else(|| source.kind());
                            resolve_warnings.push(format!(
                                "{label}: returned source {:?} for explicit binding {:?}",
                                ticket_ref.source, want
                            ));
                            continue;
                        }
                        resolved_live = Some((Arc::clone(source), ticket_ref, prov));
                        break;
                    }
                    Err(err) => {
                        let label = source.bundle_id().unwrap_or_else(|| source.kind());
                        resolve_warnings.push(format!("{label}: {err}"));
                    }
                }
            }

            let now = SystemClock.now();
            if let Some((source, ticket_ref, resolve_prov)) = resolved_live {
                let reference = Reference::new(ticket_ref.source.clone(), ticket_ref.id.clone())
                    .map_err(|e| err_failed(sw_kernel::reason::SW_EFFECT_FAILED, e.to_string()))?;
                let canonical = reference.canonical();
                let cached_entry = self.snapshots.get_entry_in(call.context, &canonical);
                let mut cached = false;
                let mut warning: Option<String> = None;
                let (entry, coverage) = if !args.fetch {
                    match cached_entry {
                        Some(hit) => {
                            cached = true;
                            let cov = if hit.is_fresh(now) {
                                TicketCoverage::Unchecked
                            } else {
                                TicketCoverage::Stale
                            };
                            (Some(hit), cov)
                        }
                        None => (None, TicketCoverage::Unchecked),
                    }
                } else if let Some(hit) = cached_entry.as_ref().filter(|e| e.is_fresh(now)) {
                    cached = true;
                    (Some(hit.clone()), hit.coverage)
                } else {
                    let read_budget = read_stage_budget(remaining_effect_budget());
                    match source
                        .read_with_provenance_budget(&ticket_ref.id, read_budget)
                        .await
                    {
                        Ok((rec, read_prov)) => {
                            let observed_at = SystemClock.now();
                            let cov = if rec.title.trim().is_empty() || rec.state.trim().is_empty()
                            {
                                TicketCoverage::Partial
                            } else {
                                TicketCoverage::Checked
                            };
                            let (url, url_prov) = match rec.web_url {
                                Some(u) if !u.trim().is_empty() => (Some(u), read_prov.clone()),
                                _ => (ticket_ref.web_url.clone(), resolve_prov.clone()),
                            };
                            let snap = ReferenceSnapshot {
                                title: Some(rec.title),
                                state: Some(rec.state),
                                summary: None,
                                url,
                            };
                            let fresh = CachedTicketSnapshot::from_live_read(
                                snap,
                                read_prov,
                                url_prov,
                                cov,
                                observed_at,
                            );
                            self.snapshots.insert_entry_in(
                                call.context,
                                canonical.clone(),
                                fresh.clone(),
                            );
                            (Some(fresh), cov)
                        }
                        Err(err) => {
                            warning = Some(err.to_string());
                            match cached_entry {
                                Some(stale) => {
                                    cached = true;
                                    (Some(stale), TicketCoverage::Stale)
                                }
                                None => (None, TicketCoverage::Unavailable),
                            }
                        }
                    }
                };
                return Ok(build_resolve_receipt(ResolveReceiptInput {
                    provider: source.kind().to_owned(),
                    reference,
                    url_fallback: ticket_ref.web_url,
                    entry,
                    resolve_prov,
                    cached,
                    coverage,
                    warning,
                }));
            }

            let resolve_warning =
                (!resolve_warnings.is_empty()).then(|| resolve_warnings.join("; "));
            let (reference, url) = normalize_ticket_input_with(&args.input, &ctx_settings)
                .map_err(|msg| {
                    let detail = match &resolve_warning {
                        Some(warn) => format!("{msg} (ticket role failed earlier: {warn})"),
                        None => msg,
                    };
                    err_failed(sw_kernel::reason::SW_INTENT_ARGUMENTS, detail)
                })?;
            let canonical = reference.canonical();
            let cached_entry = self.snapshots.get_entry_in(call.context, &canonical);
            let (cached, coverage) = match (&cached_entry, &resolve_warning, args.fetch) {
                (Some(_), Some(_), _) => (true, TicketCoverage::Stale),
                (Some(hit), None, false) => (
                    true,
                    if hit.is_fresh(now) {
                        TicketCoverage::Unchecked
                    } else {
                        TicketCoverage::Stale
                    },
                ),
                (Some(hit), None, true) => (
                    true,
                    if hit.is_fresh(now) {
                        hit.coverage
                    } else {
                        TicketCoverage::Stale
                    },
                ),
                (None, Some(_), _) => (false, TicketCoverage::Unavailable),
                (None, None, false) => (false, TicketCoverage::Unchecked),
                (None, None, true) => (false, TicketCoverage::Unchecked),
            };
            Ok(build_resolve_receipt(ResolveReceiptInput {
                provider: ADAPTER.into(),
                reference,
                url_fallback: (!url.is_empty()).then_some(url),
                entry: cached_entry,
                resolve_prov: None,
                cached,
                coverage,
                warning: resolve_warning,
            }))
        })
    }
}

/// If `settings` has no explicit prefix/default source mapping yet, derives an unambiguous
/// fallback source from a single routed `ticket_role` (e.g. a broken `youtrack` pack in Context B
/// still allows bare `INT-9722` to normalize to `youtrack:INT-9722` with `coverage = unavailable`).
fn enrich_settings_from_roles(
    settings: &mut TicketSettings,
    raw_input: &str,
    routed: &[Arc<dyn DynTicketSource>],
) {
    if routed.len() != 1 {
        return;
    }
    let src = &routed[0];
    let kind = src.kind().trim().to_ascii_lowercase();
    if kind.is_empty() {
        return;
    }
    if let Some(matchers) = src.ticket_matchers() {
        for prefix in &matchers.key_prefixes {
            settings
                .prefix_sources
                .entry(prefix.trim().to_ascii_uppercase())
                .or_insert_with(|| kind.clone());
        }
        for host in &matchers.hosts {
            settings
                .host_sources
                .entry(host.trim().to_ascii_lowercase())
                .or_insert_with(|| kind.clone());
        }
    }
    if settings.default_source.is_none()
        && validate_issue_key(raw_input.trim(), raw_input).is_ok()
        && settings.base_url.is_none()
    {
        settings.default_source = Some(kind);
    }
}

struct ResolveReceiptInput {
    provider: String,
    reference: Reference,
    url_fallback: Option<String>,
    entry: Option<CachedTicketSnapshot>,
    resolve_prov: Option<CallProvenance>,
    cached: bool,
    coverage: TicketCoverage,
    warning: Option<String>,
}

fn build_resolve_receipt(input: ResolveReceiptInput) -> Receipt {
    let canonical = input.reference.canonical();
    let mut output = Map::new();
    output.insert(
        "reference".into(),
        json!({
            "source": input.reference.source,
            "id": input.reference.id,
            "canonical": canonical,
            "aliases": input.reference.aliases,
        }),
    );
    let url = input
        .entry
        .as_ref()
        .and_then(|e| e.snapshot.url.as_deref())
        .or(input.url_fallback.as_deref())
        .filter(|u| !u.is_empty());
    if let Some(url) = url {
        output.insert("url".into(), json!(url));
    }
    if let Some(entry) = &input.entry {
        if let Some(title) = &entry.snapshot.title {
            output.insert("title".into(), json!(title));
        }
        if let Some(state) = &entry.snapshot.state {
            output.insert("state".into(), json!(state));
        }
        if let Some(summary) = &entry.snapshot.summary {
            output.insert("summary".into(), json!(summary));
        }
        output.insert("observed_at".into(), json!(entry.observed_at.to_string()));
    }
    output.insert("content".into(), json!("external"));
    output.insert("cached".into(), json!(input.cached));
    output.insert("coverage".into(), json!(input.coverage.as_str()));
    if let Some(warn) = input.warning {
        output.insert("lookup_warning".into(), json!(warn));
    }

    let mut provenance = Map::new();
    if let Some(rp) = &input.resolve_prov {
        provenance.insert(
            "reference".into(),
            json!({"source_bundle": rp.bundle, "generation": rp.generation}),
        );
    }
    if let Some(entry) = &input.entry {
        let mut snap_prov = Map::new();
        if let Some(b) = &entry.source_bundle {
            snap_prov.insert("source_bundle".into(), json!(b));
        }
        if let Some(g) = &entry.generation {
            snap_prov.insert("generation".into(), json!(g));
        }
        snap_prov.insert("observed_at".into(), json!(entry.observed_at.to_string()));
        provenance.insert("snapshot".into(), Value::Object(snap_prov));
        if !entry.field_provenance.is_empty() {
            provenance.insert(
                "field_provenance".into(),
                serde_json::to_value(&entry.field_provenance).unwrap_or_default(),
            );
        }
    }
    if !provenance.is_empty() {
        output.insert("provenance".into(), Value::Object(provenance));
    }

    let summary = input
        .entry
        .as_ref()
        .and_then(|e| e.snapshot.title.as_deref())
        .map_or_else(
            || format!("Resolved {canonical}."),
            |title| format!("Resolved {canonical}: {title}."),
        );
    Receipt {
        provider: input.provider,
        native: json!({
            "canonical": canonical,
            "cached": input.cached,
            "coverage": input.coverage.as_str(),
        }),
        output,
        summary,
        resource_generation: None,
    }
}

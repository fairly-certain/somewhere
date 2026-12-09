//! Track E2 ticket source snapshots and canonical `tickets.resolve.v1`
//! (docs/proposals/forge/core-platform/edges.md, "Freshness" and "Phases: E2").
//!
//! Keeps a Context-partitioned in-memory snapshot cache ([`TicketSnapshots`]) with per-link
//! Generation provenance implementing [`sw_family_claims::ReferenceSnapshots`]. Ticket resolution
//! and live snapshot fetching route through Context-scoped `ticket_role` bundles
//! ([`sw_extensions::Roles`] / [`sw_bundle::ticket_role::DynTicketSource`]) with explicit budget
//! splitting, truthful coverage, and per-Context fair snapshot scheduling.

mod observe;
mod resolve;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_claims::Reference;
use sw_core::{Composer, StartRead};
use sw_kernel::describe::{CliHint, Describe};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ContextId, Effect, Rate, Recurrence, Retention, SchemaDoc,
    SourceBudget, TriggerScope,
};

pub use resolve::{
    CachedTicketSnapshot, FieldProvenance, SNAPSHOT_FRESH_TTL, TicketCoverage, TicketSnapshots,
};

use observe::TicketSnapshotsObserve;
use resolve::TicketResolve;

use crate::SwdError;

pub const ADAPTER: &str = "tickets";
pub const RESOLVE_CAPABILITY: &str = "tickets.resolve.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's ticket resolve verb
pub const SNAPSHOTS_OBSERVE_CAPABILITY: &str = "tickets.snapshots.observe.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's ticket snapshot observer

const OBSERVE_INTERVAL: SignedDuration = SignedDuration::from_mins(5);
pub(crate) const MAX_TICKETS_PER_RUN: usize = 32;

const RESOLVE_INPUT: &str = r#"{"type":"object","properties":{"input":{"type":"string","minLength":1,"description":"Ticket key (e.g. APP-42), canonical reference (<source>:<id>), or issue URL"},"fetch":{"type":"boolean","description":"Fetch and cache a fresh title/state snapshot from the Context's ticket extension when not cached (default true)"}},"required":["input"],"additionalProperties":false}"#;
const RESOLVE_OUTPUT: &str = r#"{"type":"object","properties":{"reference":{"type":"object"},"url":{"type":"string"},"title":{"type":"string"},"state":{"type":"string"},"summary":{"type":"string"},"content":{"type":"string"},"cached":{"type":"boolean"},"coverage":{"type":"string","enum":["checked","unchecked","stale","partial","unavailable"]},"observed_at":{"type":"string"},"provenance":{"type":"object"},"lookup_warning":{"type":"string"}}}"#;
const OBSERVE_INPUT: &str = r#"{"type":"object","properties":{"tickets":{"type":"array","items":{"type":"string"},"description":"Optional explicit ticket inputs to refresh; when omitted, refreshes only tickets referenced in live claims"}},"additionalProperties":false}"#;
const OBSERVE_OUTPUT: &str = r#"{"type":"object","properties":{"referenced":{"type":"integer"},"fetched":{"type":"integer"},"failed":{"type":"integer"},"coverage":{"type":"string","enum":["checked","unchecked","stale","partial","unavailable"]},"short_circuited":{"type":"integer"},"snapshots":{"type":"array"}}}"#;

/// Context-scoped fallback URL, prefix, and host settings for ticket reference normalization
/// when no `ticket_role` bundle is serving.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TicketSettings {
    /// Context name for diagnostic error messages.
    pub context: Option<String>,
    /// Explicit issue tracker base URL from `contexts.<name>.integrations.youtrack_base_url`.
    pub base_url: Option<String>,
    /// Explicit bare ticket key prefix -> canonical source mappings (keys uppercased).
    pub prefix_sources: BTreeMap<String, String>,
    /// Explicit URL host -> canonical source mappings (keys lowercased).
    pub host_sources: BTreeMap<String, String>,
    /// Optional unambiguous default canonical source for bare `<PREFIX>-<NUM>` keys.
    pub default_source: Option<String>,
}

impl TicketSettings {
    pub fn from_context(
        context: Option<&str>,
        integrations: Option<&sw_config::ContextIntegrationsConfig>,
    ) -> Self {
        let base_url = integrations
            .and_then(|i| {
                i.youtrack_base_url
                    .as_deref()
                    .or(i.youtrack_server.as_deref())
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let mut prefix_sources = BTreeMap::new();
        let mut host_sources = BTreeMap::new();
        if let Some(i) = integrations {
            for (k, v) in &i.ticket_prefixes {
                let key = k.trim().to_ascii_uppercase();
                let val = v.trim().to_ascii_lowercase();
                if !key.is_empty() && !val.is_empty() {
                    prefix_sources.insert(key, val);
                }
            }
            for (k, v) in &i.ticket_hosts {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_ascii_lowercase();
                if !key.is_empty() && !val.is_empty() {
                    host_sources.insert(key, val);
                }
            }
        }
        Self {
            context: context.map(str::to_owned),
            base_url,
            prefix_sources,
            host_sources,
            default_source: None,
        }
    }

    pub fn is_configured(&self) -> bool {
        self.base_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || !self.prefix_sources.is_empty()
            || !self.host_sources.is_empty()
            || self.default_source.is_some()
    }
}

/// Per-`ContextId` registry of [`TicketSettings`] built from all configured Contexts so one
/// Context's integrations never leak into another Context at composition or runtime (Phase 5).
#[derive(Debug, Clone, Default)]
pub struct TicketContextMap {
    per_context: BTreeMap<ContextId, TicketSettings>,
    known_contexts: BTreeSet<ContextId>,
    removed_contexts: BTreeSet<ContextId>,
}

impl TicketContextMap {
    pub fn single(context: ContextId, settings: TicketSettings) -> Self {
        let mut map = Self::default();
        map.known_contexts.insert(context.clone());
        map.per_context.insert(context, settings);
        map
    }

    pub fn from_config(config: &sw_config::Config) -> Self {
        let mut map = Self::default();
        for (name, ctx_cfg) in &config.contexts {
            let Ok(ctx_id) = name.parse::<ContextId>() else {
                continue;
            };
            map.known_contexts.insert(ctx_id.clone());
            let settings =
                TicketSettings::from_context(Some(name.as_str()), ctx_cfg.integrations.as_ref());
            if settings.is_configured() {
                map.per_context.insert(ctx_id, settings);
            }
        }
        map
    }

    /// Resolves [`TicketSettings`] strictly for `context` (never leaking another Context's config).
    pub fn for_context(&self, context: &ContextId) -> TicketSettings {
        self.per_context
            .get(context)
            .cloned()
            .unwrap_or_else(|| TicketSettings {
                context: Some(context.as_str().to_owned()),
                ..TicketSettings::default()
            })
    }

    /// Returns every [`ContextId`] that should run a recurring `tickets.snapshots.observe.v1`
    /// schedule: any Context with explicit ticket settings, plus each configured Context (and
    /// default) whose effective role templates include a `ticket_role` (so restoring one pinned
    /// Context's ticket role never schedules unrelated siblings whose active generation dropped it).
    pub fn scheduled_contexts(&self, roles: Option<&sw_extensions::Roles>) -> BTreeSet<ContextId> {
        let mut out: BTreeSet<ContextId> = self
            .per_context
            .iter()
            .filter(|(_, s)| s.is_configured())
            .map(|(c, _)| c.clone())
            .collect();
        if let Some(roles) = roles {
            for ctx in
                std::iter::once(ContextId::default()).chain(self.known_contexts.iter().cloned())
            {
                if !roles.ticket_role_kinds_in(&ctx).is_empty() {
                    out.insert(ctx);
                }
            }
        }
        out
    }
}

/// Live-reloadable handle over [`TicketContextMap`] shared between `tickets.resolve.v1` and
/// `host.contexts.observe.v1` so Context config updates take effect immediately without restart.
#[derive(Debug, Clone, Default)]
pub struct TicketContextStore {
    inner: Arc<std::sync::RwLock<TicketContextMap>>,
}

impl TicketContextStore {
    pub fn new(map: TicketContextMap) -> Self {
        Self {
            inner: Arc::new(std::sync::RwLock::new(map)),
        }
    }

    /// Atomically swaps live config Contexts AND prunes removed Contexts' cached snapshots
    /// under the store write lock so no concurrent observer/resolver can write after eviction.
    pub fn reload_and_prune(
        &self,
        mut map: TicketContextMap,
        snapshots: &TicketSnapshots,
        active: &BTreeSet<ContextId>,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            for prev in guard
                .known_contexts
                .iter()
                .chain(guard.removed_contexts.iter())
            {
                if !prev.is_default()
                    && !map.known_contexts.contains(prev)
                    && !map.per_context.contains_key(prev)
                {
                    map.removed_contexts.insert(prev.clone());
                }
            }
            *guard = map;
            snapshots.retain_contexts(active);
        }
    }

    /// Atomically checks whether `context` is still active AND inserts `entry` into `snapshots`
    /// while holding the store read lock, fencing in-flight writes against concurrent reload eviction.
    pub fn insert_snapshot_if_active(
        &self,
        snapshots: &TicketSnapshots,
        context: &ContextId,
        key: String,
        entry: CachedTicketSnapshot,
    ) -> bool {
        let Ok(guard) = self.inner.read() else {
            return false;
        };
        let active = context.is_default()
            || (!guard.removed_contexts.contains(context)
                && (guard.known_contexts.contains(context)
                    || guard.per_context.contains_key(context)
                    || guard.known_contexts.iter().all(ContextId::is_default)));
        if !active {
            return false;
        }
        snapshots.insert_entry_in(context, key, entry);
        true
    }

    pub fn replace(&self, mut map: TicketContextMap) {
        if let Ok(mut guard) = self.inner.write() {
            for prev in guard
                .known_contexts
                .iter()
                .chain(guard.removed_contexts.iter())
            {
                if !prev.is_default()
                    && !map.known_contexts.contains(prev)
                    && !map.per_context.contains_key(prev)
                {
                    map.removed_contexts.insert(prev.clone());
                }
            }
            *guard = map;
        }
    }

    pub fn for_context(&self, context: &ContextId) -> TicketSettings {
        self.inner
            .read()
            .map(|g| g.for_context(context))
            .unwrap_or_default()
    }

    pub fn scheduled_contexts(&self, roles: Option<&sw_extensions::Roles>) -> BTreeSet<ContextId> {
        self.inner
            .read()
            .map(|g| g.scheduled_contexts(roles))
            .unwrap_or_default()
    }

    /// Returns whether `context` is currently active in the live config (default Context is
    /// always active; ad-hoc named Contexts remain active when no named Contexts are configured
    /// unless they were explicitly removed by a live config reload).
    pub fn is_active_context(&self, context: &ContextId) -> bool {
        self.inner
            .read()
            .map(|g| {
                if context.is_default() {
                    return true;
                }
                if g.removed_contexts.contains(context) {
                    return false;
                }
                g.known_contexts.contains(context)
                    || g.per_context.contains_key(context)
                    || g.known_contexts.iter().all(ContextId::is_default)
            })
            .unwrap_or(true)
    }
}

/// Reconciles recurring `tickets.snapshots.observe.v1` schedules after a live `config.toml`
/// reload: cancels removed Contexts' schedules and submits schedules for newly added Contexts.
pub(crate) async fn reconcile_live_schedules(
    daemon: &sw_core::DaemonSlot,
    store: &TicketContextStore,
    roles: Option<&sw_extensions::Roles>,
) -> Result<(), sw_kernel::EffectError> {
    let Some(daemon) = daemon.get().cloned() else {
        return Ok(());
    };
    let cap =
        CapabilityName::new(SNAPSHOTS_OBSERVE_CAPABILITY).map_err(|e| sw_kernel::EffectError {
            code: sw_kernel::Code::Failed,
            reason: sw_kernel::reason::SW_EFFECT_FAILED,
            message: format!("invalid schedule capability: {e}"),
            chain: Vec::new(),
            retryable: true,
        })?;
    let active = store.scheduled_contexts(roles);
    let mut schedules = Vec::with_capacity(active.len());
    let mut schedule_contexts = BTreeMap::new();
    for ctx in &active {
        let name = snapshot_schedule_name(ctx);
        schedule_contexts.insert(name.clone(), ctx.clone());
        schedules.push(StartRead {
            name,
            capability: cap.clone(),
            arguments: json!({}),
        });
    }
    daemon
        .cancel_orphaned_context_schedules(&cap, &active)
        .await
        .map_err(|message| sw_kernel::EffectError {
            code: sw_kernel::Code::Failed,
            reason: sw_kernel::reason::SW_EFFECT_FAILED,
            message,
            chain: Vec::new(),
            retryable: true,
        })?;
    let results = daemon
        .submit_schedules_with_contexts(&schedules, &schedule_contexts)
        .await;
    let mut errors = Vec::new();
    for (name, res) in results {
        match res {
            Ok(sw_kernel::Submitted::Accepted { .. } | sw_kernel::Submitted::Existing { .. }) => {}
            Ok(other) => {
                errors.push(format!("{name}: unexpected schedule submit {other:?}"));
            }
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }
    if !errors.is_empty() {
        return Err(sw_kernel::EffectError {
            code: sw_kernel::Code::Failed,
            reason: sw_kernel::reason::SW_EFFECT_FAILED,
            message: format!(
                "reconcile ticket snapshot schedules failed: {}",
                errors.join("; ")
            ),
            chain: Vec::new(),
            retryable: true,
        });
    }
    Ok(())
}

pub(crate) fn normalize_issue_base_url(base: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.ends_with("/issue") {
        format!("{trimmed}/")
    } else {
        format!("{trimmed}/issue/")
    }
}

/// Normalizes a canonical `<source>:<id>` reference, explicit `/issue/<KEY>` URL, or bare
/// `<PREFIX>-<NUM>` key using `settings`'s Context-scoped prefix/host mappings or explicit
/// `base_url`. Never falls back to any organisation-specific host.
pub fn normalize_ticket_input_with(
    raw: &str,
    settings: &TicketSettings,
) -> Result<(Reference, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ticket input must not be empty".into());
    }
    if let Some((scheme, rest)) = trimmed.split_once("://")
        && (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
    {
        let (prefix, tail) = rest
            .split_once("/issue/")
            .ok_or_else(|| format!("URL {trimmed:?} does not contain `/issue/<KEY>`"))?;
        let (host_full, host_no_port) = sw_bundle::ticket_role::parse_http_url_host(trimmed)
            .unwrap_or_else(|| (String::new(), String::new()));
        let mapped_source = settings
            .host_sources
            .get(&host_full)
            .or_else(|| settings.host_sources.get(&host_no_port))
            .cloned()
            .unwrap_or_else(|| "issue".to_owned());
        let candidate = tail.split(['/', '?', '#']).next().unwrap_or_default();
        let upper = validate_issue_key(candidate, raw)?;
        let scheme_lower = scheme.to_ascii_lowercase();
        let canonical_url = format!("{scheme_lower}://{prefix}/issue/{upper}");
        let mut aliases = vec![trimmed.to_owned()];
        if !aliases.iter().any(|a| a == &canonical_url) {
            aliases.push(canonical_url.clone());
        }
        let reference = Reference::new(mapped_source, upper)
            .map_err(|e| e.to_string())?
            .with_aliases(aliases);
        return Ok((reference, canonical_url));
    }

    if let Some((source, id)) = trimmed.split_once(':') {
        let source = source.trim().to_ascii_lowercase();
        let id = id.trim();
        if source.is_empty() || id.is_empty() {
            return Err(format!(
                "{raw:?} is not a valid canonical reference (expected `<source>:<id>`)"
            ));
        }
        let url = settings
            .base_url
            .as_deref()
            .map(|base| format!("{}{id}", normalize_issue_base_url(base)))
            .unwrap_or_default();
        let mut reference = Reference::new(source, id).map_err(|e| e.to_string())?;
        if !url.is_empty() {
            reference = reference.with_aliases(vec![url.clone()]);
        }
        return Ok((reference, url));
    }

    let upper = validate_issue_key(trimmed, raw)?;
    let key_prefix = upper.split_once('-').map(|(p, _)| p).unwrap_or_default();
    let explicit_source = settings
        .prefix_sources
        .get(key_prefix)
        .or_else(|| settings.prefix_sources.get("*"))
        .or(settings.default_source.as_ref())
        .cloned();
    let base = settings
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(source) = explicit_source.or_else(|| base.map(|_| "issue".to_owned())) else {
        return Err(format!(
            "no ticket extension, prefix mapping, or base_url configured for context {:?}; install a ticket bundle or pass `<source>:<id>`",
            settings.context.as_deref().unwrap_or("default")
        ));
    };
    let url = base
        .map(|b| format!("{}{upper}", normalize_issue_base_url(b)))
        .unwrap_or_default();
    let mut reference = Reference::new(source, upper).map_err(|e| e.to_string())?;
    if !url.is_empty() {
        reference = reference.with_aliases(vec![url.clone()]);
    }
    Ok((reference, url))
}

pub(crate) fn validate_issue_key(candidate: &str, raw: &str) -> Result<String, String> {
    let upper = candidate.to_ascii_uppercase();
    let Some((prefix, digits)) = upper.split_once('-') else {
        return Err(format!(
            "{raw:?} is not a valid ticket key (expected e.g. APP-42 or <source>:<id>)"
        ));
    };
    if !(2..=12).contains(&prefix.len())
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        || !prefix.as_bytes()[0].is_ascii_uppercase()
        || digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!(
            "{raw:?} is not a valid ticket key (expected e.g. APP-42 or <source>:<id>)"
        ));
    }
    Ok(upper)
}

/// Schedule name for `tickets.snapshots.observe.v1` in `context`.
pub fn snapshot_schedule_name(context: &ContextId) -> String {
    if context.is_default() {
        "tickets-snapshots".into()
    } else {
        format!("tickets-snapshots-{context}")
    }
}

/// Registers `tickets.resolve.v1` and `tickets.snapshots.observe.v1` for a single Context
/// (convenience wrapper kept for tests and single-Context callers).
pub fn register_with_roles(
    composer: &mut Composer,
    follow: bool,
    settings: TicketSettings,
    roles: Option<sw_extensions::Roles>,
) -> Result<Arc<TicketSnapshots>, SwdError> {
    let ctx = settings
        .context
        .as_deref()
        .and_then(|c| c.parse::<ContextId>().ok())
        .unwrap_or_default();
    let contexts = TicketContextMap::single(ctx, settings);
    register_for_contexts(composer, follow, contexts, roles)
}

/// Registers `tickets.resolve.v1` and `tickets.snapshots.observe.v1` with per-Context
/// [`TicketContextMap`] resolution and per-Context recurring schedules (Phase 5).
pub fn register_for_contexts(
    composer: &mut Composer,
    follow: bool,
    contexts: TicketContextMap,
    roles: Option<sw_extensions::Roles>,
) -> Result<Arc<TicketSnapshots>, SwdError> {
    register_for_context_store(composer, follow, TicketContextStore::new(contexts), roles)
}

/// Registers `tickets.resolve.v1` and `tickets.snapshots.observe.v1` backed by a live-reloadable
/// [`TicketContextStore`].
pub fn register_for_context_store(
    composer: &mut Composer,
    follow: bool,
    contexts: TicketContextStore,
    roles: Option<sw_extensions::Roles>,
) -> Result<Arc<TicketSnapshots>, SwdError> {
    let bad = |e: &dyn std::fmt::Display| SwdError::Failed(format!("ticket capabilities: {e}"));
    composer.adapter(ADAPTER);
    let snapshots = Arc::new(TicketSnapshots::new());
    let daemon = composer.daemon();
    let scheduled_contexts = contexts.scheduled_contexts(roles.as_ref());

    let mut resolve = CapabilityDecl::new(
        CapabilityName::new(RESOLVE_CAPABILITY).map_err(|e| bad(&e))?,
        SchemaDoc::parse(RESOLVE_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(RESOLVE_OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(TicketResolve {
            snapshots: snapshots.clone(),
            contexts: contexts.clone(),
            roles: roles.clone(),
        })),
        ADAPTER,
    );
    resolve.timeout = SignedDuration::from_secs(15);
    resolve.interruptible = true;
    resolve.describe = Describe {
        summary: "Normalize a ticket key, reference, or URL and cache its snapshot.".into(),
        use_when: Some(
            "Resolve a ticket key or URL before asserting an `implements` claim.".into(),
        ),
        avoid_when: None,
        prerequisites: vec![sw_kernel::describe::Prerequisite {
            name: "none for local canonical normalization; active Context ticket extension when fetch is true".into(),
            detail: None,
        }],
        example: Some(json!({"input": "acme:ACME-42", "fetch": false})),
        arguments: BTreeMap::from([
            ("input".into(), "Ticket key, reference, or URL.".into()),
            (
                "fetch".into(),
                "Fetch and cache snapshot from the Context's ticket extension (default true)."
                    .into(),
            ),
        ]),
        cli: Some(CliHint {
            path: Some(vec!["tickets".into(), "resolve".into()]),
            positional: vec!["input".into()],
            columns: Vec::new(),
        }),
    };
    composer.capability(resolve);

    let observe_cap = CapabilityName::new(SNAPSHOTS_OBSERVE_CAPABILITY).map_err(|e| bad(&e))?;
    let mut observe = CapabilityDecl::new(
        observe_cap.clone(),
        SchemaDoc::parse(OBSERVE_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OBSERVE_OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(TicketSnapshotsObserve::new(
            daemon,
            snapshots.clone(),
            contexts,
            roles,
        ))),
        ADAPTER,
    );
    observe.timeout = SignedDuration::from_mins(1);
    observe.interruptible = true;
    observe.retention = Retention::LatestOnly;
    observe.schedule = Some(Recurrence {
        interval: OBSERVE_INTERVAL,
        jitter: SignedDuration::from_secs(15),
        while_failing: None,
        source: Arc::new(|_| Ok("tickets:snapshots".to_owned())),
        budget: SourceBudget {
            capacity: 4,
            refill: Rate {
                tokens_per_hour: 24.0,
            },
        },
    });
    observe.triggered_by = [
        sw_family_claims::ASSERT,
        sw_family_workspace::GIT_OBSERVE,
        sw_family_workspace::GIT_POLL,
    ]
    .into_iter()
    .filter_map(|c| CapabilityName::new(c).ok())
    .collect();
    observe.trigger_scope = TriggerScope::SameContext;
    observe.describe = Describe {
        summary: "Refresh cached ticket snapshots for tickets referenced in live claims.".into(),
        use_when: Some(
            "Never directly: scheduled by swd; read machine-summary or work Views instead.".into(),
        ),
        avoid_when: None,
        prerequisites: Vec::new(),
        example: Some(json!({})),
        arguments: BTreeMap::from([("tickets".into(), "Ticket inputs to refresh.".into())]),
        cli: None,
    };
    composer.capability(observe);

    if follow {
        for ctx in scheduled_contexts {
            composer.follow_in(
                ctx.clone(),
                StartRead {
                    name: snapshot_schedule_name(&ctx),
                    capability: observe_cap.clone(),
                    arguments: json!({}),
                },
            );
        }
    }

    Ok(snapshots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_family_claims::{ReferenceSnapshot, ReferenceSnapshots};

    #[test]
    fn normalizes_canonical_refs_urls_and_explicit_base_url() {
        let configured = TicketSettings::from_context(
            Some("work"),
            Some(&sw_config::ContextIntegrationsConfig {
                youtrack_base_url: Some("https://issues.example.test".into()),
                ..Default::default()
            }),
        );
        let (r1, u1) = normalize_ticket_input_with("app-42", &configured).expect("key");
        assert_eq!(r1.canonical(), "issue:APP-42");
        assert_eq!(u1, "https://issues.example.test/issue/APP-42");

        let (r2, u2) = normalize_ticket_input_with(
            "https://issues.example.test/issue/APP-99/add-worktrees",
            &TicketSettings::default(),
        )
        .expect("url");
        assert_eq!(r2.canonical(), "issue:APP-99");
        assert_eq!(u2, "https://issues.example.test/issue/APP-99");
        assert!(
            r2.aliases
                .iter()
                .any(|a| a.ends_with("/issue/APP-99/add-worktrees"))
        );

        let (r3, _) =
            normalize_ticket_input_with("acme:ACME-12", &TicketSettings::default()).expect("ref");
        assert_eq!(r3.canonical(), "acme:ACME-12");

        assert!(normalize_ticket_input_with("not-a-ticket", &configured).is_err());
        assert!(normalize_ticket_input_with("", &configured).is_err());
    }

    #[test]
    fn per_context_prefix_and_host_mappings_normalize_without_cross_context_leak() {
        let mut cfg = sw_config::Config::default();
        cfg.contexts.insert(
            "ctx-a".into(),
            sw_config::ContextConfig {
                integrations: Some(sw_config::ContextIntegrationsConfig {
                    youtrack_base_url: Some("https://tracker-a.example.test".into()),
                    ticket_prefixes: BTreeMap::from([("INT".into(), "youtrack".into())]),
                    ticket_hosts: BTreeMap::from([(
                        "tracker-a.example.test".into(),
                        "youtrack".into(),
                    )]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        cfg.contexts.insert("ctx-b".into(), Default::default());

        let map = TicketContextMap::from_config(&cfg);
        let ctx_a: ContextId = "ctx-a".parse().unwrap();
        let ctx_b: ContextId = "ctx-b".parse().unwrap();

        let (r_key, u_key) =
            normalize_ticket_input_with("INT-9722", &map.for_context(&ctx_a)).expect("key");
        assert_eq!(r_key.canonical(), "youtrack:INT-9722");
        assert_eq!(u_key, "https://tracker-a.example.test/issue/INT-9722");

        let (r_url, _) = normalize_ticket_input_with(
            "https://tracker-a.example.test/issue/INT-9722",
            &map.for_context(&ctx_a),
        )
        .expect("url");
        assert_eq!(r_url.canonical(), "youtrack:INT-9722");

        // Context B must NOT inherit Context A's mappings or base_url.
        assert!(normalize_ticket_input_with("INT-9722", &map.for_context(&ctx_b)).is_err());
    }

    #[test]
    fn unconfigured_context_refuses_bare_ticket_keys_with_no_org_default() {
        let unconfigured = TicketSettings {
            context: Some("personal".into()),
            ..TicketSettings::default()
        };
        let err = normalize_ticket_input_with("APP-42", &unconfigured).unwrap_err();
        assert!(err.contains("personal"), "{err}");
        assert!(!err.contains("youtrack.cloud"), "{err}");

        let default_ctx = TicketSettings::default();
        let err_default = normalize_ticket_input_with("APP-42", &default_ctx).unwrap_err();
        assert!(!err_default.contains("youtrack.cloud"), "{err_default}");
    }

    #[test]
    fn normalizes_custom_issue_base_url() {
        assert_eq!(
            normalize_issue_base_url("https://issues.example.test"),
            "https://issues.example.test/issue/"
        );
        assert_eq!(
            normalize_issue_base_url("https://issues.example.test/"),
            "https://issues.example.test/issue/"
        );
        assert_eq!(
            normalize_issue_base_url("https://issues.example.test/issue/"),
            "https://issues.example.test/issue/"
        );
    }

    #[test]
    fn round_robin_window_covers_more_than_32_tickets_fairly() {
        let all: BTreeSet<String> = (1..=45).map(|i| format!("acme:T-{i:03}")).collect();
        let w1 = observe::select_round_robin_window(&all, None, 32);
        assert_eq!(w1.len(), 32);
        assert_eq!(w1.first().map(String::as_str), Some("acme:T-001"));
        assert_eq!(w1.last().map(String::as_str), Some("acme:T-032"));

        let w2 = observe::select_round_robin_window(&all, w1.last().map(String::as_str), 32);
        assert_eq!(w2.len(), 32);
        assert_eq!(w2.first().map(String::as_str), Some("acme:T-033"));
        assert!(w2.contains(&"acme:T-045".to_owned()));
        assert_eq!(w2.last().map(String::as_str), Some("acme:T-019"));
    }

    #[test]
    fn ticket_snapshots_are_isolated_per_context() {
        let snapshots = TicketSnapshots::new();
        let alpha: ContextId = "alpha".parse().unwrap();
        let beta: ContextId = "beta".parse().unwrap();

        snapshots.insert_in(
            &alpha,
            "acme:ACME-1",
            ReferenceSnapshot {
                title: Some("Alpha secret title".into()),
                state: Some("open".into()),
                summary: None,
                url: None,
            },
        );
        snapshots.insert_in(
            &beta,
            "acme:ACME-1",
            ReferenceSnapshot {
                title: Some("Beta title".into()),
                state: Some("closed".into()),
                summary: None,
                url: None,
            },
        );

        assert_eq!(
            snapshots
                .get_in(&alpha, "acme:ACME-1")
                .and_then(|s| s.title),
            Some("Alpha secret title".into())
        );
        assert_eq!(
            snapshots.get_in(&beta, "acme:ACME-1").and_then(|s| s.title),
            Some("Beta title".into())
        );
        assert!(
            snapshots.get("acme:ACME-1").is_none(),
            "default Context must not see alpha or beta snapshots"
        );
        let reference = Reference::new("acme", "ACME-1").unwrap();
        assert_eq!(
            snapshots
                .resolve_in(&alpha, &reference)
                .and_then(|s| s.title),
            Some("Alpha secret title".into())
        );
        assert_eq!(
            snapshots
                .resolve_in(&beta, &reference)
                .and_then(|s| s.title),
            Some("Beta title".into())
        );
        assert!(
            snapshots
                .resolve_in(&ContextId::default(), &reference)
                .is_none(),
            "ReferenceSnapshots::resolve_in must isolate default from alpha/beta"
        );
    }
}

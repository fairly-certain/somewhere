//! Track E2 ticket source snapshots and canonical `tickets.resolve.v1`
//! (docs/proposals/forge/core-platform/edges.md, "Freshness" and "Phases: E2").
//!
//! Keeps an in-memory snapshot cache (`TicketSnapshots`) implementing
//! [`sw_family_claims::ReferenceSnapshots`] so `machine-summary` and `work` walks enrich
//! referenced tickets with `"content": "external"` titles without ever blocking on the network.
//! Ticket resolution and live snapshot fetching delegate to the Context's registered
//! `ticket_role` extension ([`sw_extensions::Roles`] / [`sw_bundle::ticket_role::DynTicketSource`]);
//! when no ticket bundle is serving, `tickets.resolve.v1` still normalizes canonical
//! `<source>:<id>` references and explicit Context-configured issue URLs without shelling out
//! to any vendor CLI or hardcoding organisation defaults.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_claims::{ClaimObject, ClaimRow, Reference};
use sw_core::{Composer, DaemonSlot, StartRead};
use sw_family_claims::{ReferenceSnapshot, ReferenceSnapshots};
use sw_kernel::describe::{CliHint, Describe};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, ContextId, Effect, EffectCall, EffectError,
    EffectFuture, Execute, Rate, Receipt, Recurrence, Retention, SchemaDoc, SourceBudget,
    ViewRequest,
};

use crate::SwdError;
use crate::error::err_failed;

pub const ADAPTER: &str = "tickets";
pub const RESOLVE_CAPABILITY: &str = "tickets.resolve.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's ticket resolve verb
pub const SNAPSHOTS_OBSERVE_CAPABILITY: &str = "tickets.snapshots.observe.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's ticket snapshot observer

const OBSERVE_INTERVAL: SignedDuration = SignedDuration::from_mins(5);
const MAX_TICKETS_PER_RUN: usize = 32;

const RESOLVE_INPUT: &str = r#"{"type":"object","properties":{"input":{"type":"string","minLength":1,"description":"Ticket key (e.g. APP-42), canonical reference (<source>:<id>), or issue URL"},"fetch":{"type":"boolean","description":"Fetch and cache a fresh title/state snapshot from the Context's ticket extension when not cached (default true)"}},"required":["input"],"additionalProperties":false}"#;
const RESOLVE_OUTPUT: &str = r#"{"type":"object","properties":{"reference":{"type":"object"},"url":{"type":"string"},"title":{"type":"string"},"state":{"type":"string"},"summary":{"type":"string"},"content":{"type":"string"},"cached":{"type":"boolean"},"lookup_warning":{"type":"string"}}}"#;
const OBSERVE_INPUT: &str = r#"{"type":"object","properties":{"tickets":{"type":"array","items":{"type":"string"},"description":"Optional explicit ticket inputs to refresh; when omitted, refreshes only tickets referenced in live claims"}},"additionalProperties":false}"#;
const OBSERVE_OUTPUT: &str = r#"{"type":"object","properties":{"referenced":{"type":"integer"},"fetched":{"type":"integer"},"failed":{"type":"integer"},"snapshots":{"type":"array"}}}"#;

/// Context-scoped fallback URL settings for ticket reference normalization when no
/// `ticket_role` bundle is serving.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TicketSettings {
    /// Active context name for diagnostic error messages.
    pub context: Option<String>,
    /// Explicit issue tracker base URL from `contexts.<name>.integrations.youtrack_base_url`.
    pub base_url: Option<String>,
}

impl TicketSettings {
    pub fn from_context(
        context: Option<&str>,
        integrations: Option<&sw_config::ContextIntegrationsConfig>,
    ) -> Self {
        Self {
            context: context.map(str::to_owned),
            base_url: integrations
                .and_then(|i| i.youtrack_base_url.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.base_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    }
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
/// `<PREFIX>-<NUM>` key (when `settings.base_url` is explicitly configured). Never falls back
/// to any organisation-specific host.
pub fn normalize_ticket_input_with(
    raw: &str,
    settings: &TicketSettings,
) -> Result<(Reference, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ticket input must not be empty".into());
    }
    if let Some((scheme, rest)) = trimmed.split_once("://")
        && matches!(scheme, "https" | "http")
    {
        let (prefix, tail) = rest
            .split_once("/issue/")
            .ok_or_else(|| format!("URL {trimmed:?} does not contain `/issue/<KEY>`"))?;
        let candidate = tail.split(['/', '?', '#']).next().unwrap_or_default();
        let upper = validate_issue_key(candidate, raw)?;
        let canonical_url = format!("{scheme}://{prefix}/issue/{upper}");
        let mut aliases = vec![trimmed.to_owned()];
        if !aliases.iter().any(|a| a == &canonical_url) {
            aliases.push(canonical_url.clone());
        }
        let reference = Reference::new("issue", upper)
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
    let Some(base) = settings
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(format!(
            "no ticket extension or base_url configured for context {:?}; install a ticket bundle or pass `<source>:<id>`",
            settings.context.as_deref().unwrap_or("default")
        ));
    };
    let url = format!("{}{upper}", normalize_issue_base_url(base));
    let reference = Reference::new("issue", upper)
        .map_err(|e| e.to_string())?
        .with_aliases(vec![url.clone()]);
    Ok((reference, url))
}

fn validate_issue_key(candidate: &str, raw: &str) -> Result<String, String> {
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

/// Thread-safe in-memory cache of resolved external ticket snapshots, partitioned by `ContextId`
/// so resolved titles never leak across Contexts.
#[derive(Debug, Default)]
pub struct TicketSnapshots {
    entries: RwLock<BTreeMap<(ContextId, String), ReferenceSnapshot>>,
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
        if let Ok(mut guard) = self.entries.write() {
            guard.insert((context.clone(), canonical.into()), snapshot);
        }
    }

    pub fn get(&self, canonical: &str) -> Option<ReferenceSnapshot> {
        self.get_in(&ContextId::default(), canonical)
    }

    pub fn get_in(&self, context: &ContextId, canonical: &str) -> Option<ReferenceSnapshot> {
        self.entries
            .read()
            .ok()
            .and_then(|guard| guard.get(&(context.clone(), canonical.to_owned())).cloned())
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

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveArgs {
    #[serde(default)]
    tickets: Vec<String>,
}

struct TicketResolve {
    snapshots: Arc<TicketSnapshots>,
    settings: TicketSettings,
    roles: Option<sw_extensions::Roles>,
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

            // Prefer a live bundle-backed `DynTicketSource` scoped to `call.context`.
            let mut resolve_warning: Option<String> = None;
            if let Some(source) = self
                .roles
                .as_ref()
                .and_then(|r| r.any_ticket_source_in(call.context))
            {
                match source.resolve(&args.input).await {
                    Ok(ticket_ref) => {
                        let reference =
                            Reference::new(ticket_ref.source.clone(), ticket_ref.id.clone())
                                .map_err(|e| {
                                    err_failed(sw_kernel::reason::SW_EFFECT_FAILED, e.to_string())
                                })?;
                        let canonical = reference.canonical();
                        let mut cached = false;
                        let mut warning: Option<String> = None;
                        let snapshot =
                            if let Some(hit) = self.snapshots.get_in(call.context, &canonical) {
                                cached = true;
                                Some(hit)
                            } else if args.fetch {
                                match source.read(&ticket_ref.id).await {
                                    Ok(rec) => {
                                        let snap = ReferenceSnapshot {
                                            title: Some(rec.title),
                                            state: Some(rec.state),
                                            summary: None,
                                            url: rec.web_url.or_else(|| ticket_ref.web_url.clone()),
                                        };
                                        self.snapshots.insert_in(
                                            call.context,
                                            canonical.clone(),
                                            snap.clone(),
                                        );
                                        Some(snap)
                                    }
                                    Err(err) => {
                                        warning = Some(err.to_string());
                                        None
                                    }
                                }
                            } else {
                                None
                            };
                        let mut output = Map::new();
                        output.insert(
                            "reference".into(),
                            json!({
                                "source": reference.source,
                                "id": reference.id,
                                "canonical": canonical,
                                "aliases": Vec::<String>::new(),
                            }),
                        );
                        let url = snapshot
                            .as_ref()
                            .and_then(|s| s.url.as_deref())
                            .or(ticket_ref.web_url.as_deref())
                            .filter(|u| !u.is_empty());
                        if let Some(url) = url {
                            output.insert("url".into(), json!(url));
                        }
                        if let Some(snap) = &snapshot {
                            if let Some(title) = &snap.title {
                                output.insert("title".into(), json!(title));
                            }
                            if let Some(state) = &snap.state {
                                output.insert("state".into(), json!(state));
                            }
                            if let Some(summary) = &snap.summary {
                                output.insert("summary".into(), json!(summary));
                            }
                        }
                        output.insert("content".into(), json!("external"));
                        output.insert("cached".into(), json!(cached));
                        if let Some(warn) = warning {
                            output.insert("lookup_warning".into(), json!(warn));
                        }
                        let summary = snapshot
                            .as_ref()
                            .and_then(|s| s.title.as_deref())
                            .map_or_else(
                                || format!("Resolved {canonical}."),
                                |title| format!("Resolved {canonical}: {title}."),
                            );
                        return Ok(Receipt {
                            provider: source.kind().to_owned(),
                            native: json!({"canonical": canonical, "cached": cached, "role": source.kind()}),
                            output,
                            summary,
                            resource_generation: None,
                        });
                    }
                    Err(err) => {
                        resolve_warning = Some(err.to_string());
                    }
                }
            }

            let (reference, url) = normalize_ticket_input_with(&args.input, &self.settings)
                .map_err(|msg| {
                    let detail = match &resolve_warning {
                        Some(warn) => format!("{msg} (ticket role failed earlier: {warn})"),
                        None => msg,
                    };
                    err_failed(sw_kernel::reason::SW_INTENT_ARGUMENTS, detail)
                })?;
            let canonical = reference.canonical();

            let mut cached = false;
            let snapshot = if let Some(hit) = self.snapshots.get_in(call.context, &canonical) {
                cached = true;
                Some(hit)
            } else {
                None
            };

            let mut output = Map::new();
            output.insert(
                "reference".into(),
                json!({
                    "source": reference.source,
                    "id": reference.id,
                    "canonical": canonical,
                    "aliases": reference.aliases,
                }),
            );
            if !url.is_empty() {
                output.insert("url".into(), json!(url));
            }
            if let Some(snap) = &snapshot {
                if let Some(title) = &snap.title {
                    output.insert("title".into(), json!(title));
                }
                if let Some(state) = &snap.state {
                    output.insert("state".into(), json!(state));
                }
                if let Some(summary) = &snap.summary {
                    output.insert("summary".into(), json!(summary));
                }
            }
            output.insert("content".into(), json!("external"));
            output.insert("cached".into(), json!(cached));
            if let Some(warn) = resolve_warning {
                output.insert("lookup_warning".into(), json!(warn));
            }

            let summary = snapshot
                .as_ref()
                .and_then(|s| s.title.as_deref())
                .map_or_else(
                    || format!("Resolved {canonical}."),
                    |title| format!("Resolved {canonical}: {title}."),
                );
            Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"canonical": canonical, "cached": cached}),
                output,
                summary,
                resource_generation: None,
            })
        })
    }
}

struct TicketSnapshotsObserve {
    daemon: DaemonSlot,
    snapshots: Arc<TicketSnapshots>,
    roles: Option<sw_extensions::Roles>,
}

impl Execute for TicketSnapshotsObserve {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: ObserveArgs =
                serde_json::from_value(call.arguments.clone()).map_err(|e| {
                    err_failed(
                        sw_kernel::reason::SW_INTENT_ARGUMENTS,
                        format!("invalid {SNAPSHOTS_OBSERVE_CAPABILITY} arguments: {e}"),
                    )
                })?;

            let mut inputs = BTreeSet::new();
            if !args.tickets.is_empty() {
                for raw in &args.tickets {
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() {
                        inputs.insert(trimmed.to_owned());
                    }
                }
            } else if let Some(daemon) = self.daemon.get()
                && let Ok(page) = daemon
                    .view(ViewRequest {
                        view: "claims".into(),
                        operation: None,
                        budget: Budget::default(),
                        offset: 0,
                        principal: None,
                        delegation: None,
                        arguments: Default::default(),
                        context: call.context.clone(),
                    })
                    .await
            {
                for row in &page.rows {
                    let Some(current) = row.get("current") else {
                        continue;
                    };
                    if let Ok(claim) = serde_json::from_value::<ClaimRow>(current.clone())
                        && claim.is_live()
                        && let ClaimObject::Reference(reference) = claim.object
                    {
                        inputs.insert(reference.canonical());
                    }
                }
            }

            let referenced = inputs.len();
            let mut fetched = 0usize;
            let mut failed = 0usize;
            let mut snapshots_out = Vec::new();

            if let Some(source) = self
                .roles
                .as_ref()
                .and_then(|r| r.any_ticket_source_in(call.context))
            {
                for raw in inputs.into_iter().take(MAX_TICKETS_PER_RUN) {
                    let Ok(ticket_ref) = source.resolve(&raw).await else {
                        continue;
                    };
                    let Ok(reference) =
                        Reference::new(ticket_ref.source.clone(), ticket_ref.id.clone())
                    else {
                        failed += 1;
                        continue;
                    };
                    match source.read(&ticket_ref.id).await {
                        Ok(rec) => {
                            let canonical = reference.canonical();
                            let snap = ReferenceSnapshot {
                                title: Some(rec.title),
                                state: Some(rec.state),
                                summary: None,
                                url: rec.web_url.or(ticket_ref.web_url),
                            };
                            self.snapshots
                                .insert_in(call.context, canonical.clone(), snap.clone());
                            fetched += 1;
                            snapshots_out.push(json!({
                                "ref": canonical,
                                "title": snap.title,
                                "state": snap.state,
                                "url": snap.url,
                                "content": "external",
                            }));
                        }
                        Err(_) => {
                            failed += 1;
                        }
                    }
                }
            }

            let mut output = Map::new();
            output.insert("referenced".into(), json!(referenced));
            output.insert("fetched".into(), json!(fetched));
            output.insert("failed".into(), json!(failed));
            output.insert("snapshots".into(), Value::Array(snapshots_out));
            Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"referenced": referenced, "fetched": fetched, "failed": failed}),
                output,
                summary: format!(
                    "Refreshed {fetched} of {referenced} referenced ticket snapshot(s) ({failed} failed)."
                ),
                resource_generation: None,
            })
        })
    }
}

/// Registers `tickets.resolve.v1` and `tickets.snapshots.observe.v1` with explicit
/// context/integration overrides and optional bundle-backed [`sw_extensions::Roles`].
pub fn register_with_roles(
    composer: &mut Composer,
    follow: bool,
    settings: TicketSettings,
    roles: Option<sw_extensions::Roles>,
) -> Result<Arc<TicketSnapshots>, SwdError> {
    let bad = |e: &dyn std::fmt::Display| SwdError::Failed(format!("ticket capabilities: {e}"));
    composer.adapter(ADAPTER);
    let snapshots = Arc::new(TicketSnapshots::new());
    let daemon = composer.daemon();

    let mut resolve = CapabilityDecl::new(
        CapabilityName::new(RESOLVE_CAPABILITY).map_err(|e| bad(&e))?,
        SchemaDoc::parse(RESOLVE_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(RESOLVE_OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(TicketResolve {
            snapshots: snapshots.clone(),
            settings,
            roles: roles.clone(),
        })),
        ADAPTER,
    );
    resolve.timeout = SignedDuration::from_secs(15);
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

    let mut observe = CapabilityDecl::new(
        CapabilityName::new(SNAPSHOTS_OBSERVE_CAPABILITY).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OBSERVE_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OBSERVE_OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(TicketSnapshotsObserve {
            daemon,
            snapshots: snapshots.clone(),
            roles,
        })),
        ADAPTER,
    );
    observe.timeout = SignedDuration::from_mins(1);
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
        composer.follow(StartRead {
            name: "tickets-snapshots".into(),
            capability: CapabilityName::new(SNAPSHOTS_OBSERVE_CAPABILITY).map_err(|e| bad(&e))?,
            arguments: json!({}),
        });
    }

    Ok(snapshots)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn unconfigured_context_refuses_bare_ticket_keys_with_no_org_default() {
        let unconfigured = TicketSettings {
            context: Some("personal".into()),
            base_url: None,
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

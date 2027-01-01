//! Request-scoped [`ContextId`] extraction and validation for HTTP, SSE, MCP, and ACP routes.
//!
//! Callers may select a Context via the `X-Sw-Context` HTTP header, an optional `?context=<id>`
//! query parameter, or an optional JSON `"context"` field on Intent/ACP payloads. When more than
//! one source names a Context and they disagree, or when any value fails [`ContextId`] syntax
//! validation, the request is refused with `400 Bad Request` (`SW_REQUEST_CONTEXT`).

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::{Arc, PoisonError, RwLock};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use serde_json::Value;
use sw_kernel::{Code, ContextId, Reason, Refusal};

use crate::errors;
use crate::guard::Caller;

/// HTTP header naming the Context a request executes in.
pub const CONTEXT_HEADER: &str = "X-Sw-Context";
/// HTTP header allowing the human socket owner to read cross-context overviews.
pub const ALL_CONTEXTS_HEADER: &str = "X-Sw-All-Contexts";

/// Refusal reason for invalid or conflicting Context selectors.
pub const SW_REQUEST_CONTEXT: Reason = Reason::new("SW_REQUEST_CONTEXT");

/// Whether the HTTP request explicitly named a Context (via header, query, or Intent body).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExplicitContext(pub Option<ContextId>);

/// Shared dynamic handle for the configured Context allow-list (`None` when unrestricted).
#[derive(Debug, Clone, Default)]
pub struct AllowedContexts(Arc<RwLock<Option<Arc<BTreeSet<ContextId>>>>>);

impl AllowedContexts {
    /// Builds a handle from an optional set of configured Contexts (always including `"default"`).
    #[must_use]
    pub fn new(contexts: Option<BTreeSet<ContextId>>) -> Self {
        let normalized = contexts.map(|mut set| {
            set.insert(ContextId::default());
            Arc::new(set)
        });
        Self(Arc::new(RwLock::new(normalized)))
    }

    /// Returns a cheap snapshot of the currently active Context allow-list, if restricted.
    #[must_use]
    pub fn snapshot(&self) -> Option<Arc<BTreeSet<ContextId>>> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Atomically replaces the active Context allow-list (always including `"default"` when `Some`).
    pub fn replace(&self, contexts: Option<BTreeSet<ContextId>>) {
        let normalized = contexts.map(|mut set| {
            set.insert(ContextId::default());
            Arc::new(set)
        });
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = normalized;
    }
}

impl crate::Transport {
    /// Restricts explicit request Contexts to `contexts` (always including `"default"`) when `Some`.
    #[must_use]
    pub fn with_allowed_contexts(mut self, contexts: Option<BTreeSet<ContextId>>) -> Self {
        self.allowed_contexts = AllowedContexts::new(contexts);
        self
    }

    /// Shares a live-updatable Context allow-list handle across HTTP, MCP, and ACP routes.
    #[must_use]
    pub fn with_shared_allowed_contexts(mut self, allowed: AllowedContexts) -> Self {
        self.allowed_contexts = allowed;
        self
    }
}

pub(crate) fn apply_layer(router: axum::Router, allowed: AllowedContexts) -> axum::Router {
    router.layer(axum::middleware::from_fn_with_state(
        allowed,
        resolve_request_context_with_allowed,
    ))
}

fn bad_context(message: impl Into<String>) -> Refusal {
    Refusal::new(Code::Failed, SW_REQUEST_CONTEXT, message)
}

/// Validates that `context` is listed in `allowed` when an allow-list is configured.
pub fn check_allowed_context(
    context: &ContextId,
    allowed: Option<&BTreeSet<ContextId>>,
) -> Result<(), Refusal> {
    if let Some(set) = allowed
        && !set.contains(context)
    {
        return Err(bad_context(format!(
            "context {:?} is not configured in config.toml",
            context.as_str()
        )));
    }
    Ok(())
}

/// Unified Context resolution and validation shared across HTTP, MCP, and ACP.
///
/// Combines an optional outer [`ExplicitContext`] (e.g. `X-Sw-Context` / `?context=`),
/// an optional inner selector (e.g. MCP `_context`, `_meta` context, URI `context`, or ACP
/// payload `context`), and an optional session-bound Context (ACP). Rejects invalid syntax,
/// mismatches between any specified sources, and any Context outside `allowed`.
pub fn resolve_and_validate_context(
    outer: &ExplicitContext,
    inner: Option<&str>,
    session: Option<&ContextId>,
    allowed: Option<&BTreeSet<ContextId>>,
) -> Result<(ContextId, ExplicitContext), Refusal> {
    let inner_ctx = inner.map(parse_context).transpose()?;
    let explicit = match (&outer.0, inner_ctx) {
        (Some(o), Some(i)) if *o != i => {
            return Err(bad_context(format!(
                "conflicting context: request context is {:?} but argument context is {:?}",
                o.as_str(),
                i.as_str()
            )));
        }
        (Some(o), _) => Some(o.clone()),
        (None, Some(i)) => Some(i),
        (None, None) => None,
    };
    if let (Some(bound), Some(req)) = (session, &explicit)
        && bound != req
    {
        return Err(bad_context(format!(
            "session is bound to context {:?} and cannot be used from context {:?}",
            bound.as_str(),
            req.as_str()
        )));
    }
    if let Some(ctx) = &explicit {
        check_allowed_context(ctx, allowed)?;
    }
    let resolved = explicit
        .clone()
        .or_else(|| session.cloned())
        .unwrap_or_default();
    if session.is_some() {
        check_allowed_context(&resolved, allowed)?;
    }
    Ok((resolved, ExplicitContext(explicit)))
}

/// Extracts and removes an optional `"_context"` member from MCP tool arguments, validating
/// it against both `explicit` (refusing conflicts with `X-Sw-Context` / `_meta` context) and
/// `allowed` (refusing unconfigured Contexts).
pub(crate) fn extract_mcp_context(
    arguments: &mut Value,
    explicit: &ExplicitContext,
    allowed: Option<&BTreeSet<ContextId>>,
) -> Result<ContextId, Refusal> {
    let raw_arg = match arguments.as_object_mut().and_then(|m| m.remove("_context")) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err(bad_context("_context must be a string")),
    };
    let (resolved, _) = resolve_and_validate_context(explicit, raw_arg.as_deref(), None, allowed)?;
    Ok(resolved)
}

/// Parses and validates a single raw Context identifier.
pub fn parse_context(raw: &str) -> Result<ContextId, Refusal> {
    ContextId::from_str(raw.trim())
        .map_err(|e| bad_context(format!("invalid context {raw:?}: {e}")))
}

/// Resolves the Context from optional HTTP header, query, and body values.
///
/// Rejects invalid syntax and mismatches between any two specified sources.
pub fn resolve_context(
    header: Option<&str>,
    query: Option<&str>,
    body: Option<&str>,
) -> Result<ExplicitContext, Refusal> {
    let mut chosen: Option<(&'static str, ContextId)> = None;
    for (source, raw) in [
        (CONTEXT_HEADER, header),
        ("query context", query),
        ("body context", body),
    ] {
        let Some(raw) = raw else {
            continue;
        };
        let parsed = parse_context(raw)?;
        if let Some((prev_src, prev_ctx)) = &chosen {
            if *prev_ctx != parsed {
                return Err(bad_context(format!(
                    "conflicting context: {prev_src} is {:?} but {source} is {:?}",
                    prev_ctx.as_str(),
                    parsed.as_str()
                )));
            }
        } else {
            chosen = Some((source, parsed));
        }
    }
    Ok(ExplicitContext(chosen.map(|(_, ctx)| ctx)))
}

/// Merges an optional HTTP-level [`ExplicitContext`], an optional payload `"context"`, and an
/// optional session-bound Context (e.g. an ACP session).
pub fn merge_context(
    http: &ExplicitContext,
    payload: Option<&str>,
    session: Option<&ContextId>,
) -> Result<ContextId, Refusal> {
    resolve_and_validate_context(http, payload, session, None).map(|(ctx, _)| ctx)
}

/// Parses a boolean `all_contexts` selector (`true`/`1` or `false`/`0`).
pub(crate) fn parse_all_contexts_flag(raw: &str) -> Result<bool, Refusal> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" | "" => Ok(false),
        other => Err(bad_context(format!(
            "all_contexts must be true/false or 1/0, got {other:?}"
        ))),
    }
}

/// Extracts and strips `context=` and `all_contexts=` from `uri`'s query string so generated
/// `#[serde(deny_unknown_fields)]` query extractors accept them cleanly.
pub fn strip_query_context(
    uri: &axum::http::Uri,
) -> Result<(Option<String>, Option<axum::http::Uri>), Refusal> {
    strip_query_context_and_all(uri).map(|(ctx, _, u)| (ctx, u))
}

fn strip_query_context_and_all(
    uri: &axum::http::Uri,
) -> Result<(Option<String>, bool, Option<axum::http::Uri>), Refusal> {
    let Some(raw_query) = uri.query() else {
        return Ok((None, false, None));
    };
    let mut found: Option<String> = None;
    let mut all_contexts = false;
    let mut kept: Vec<(String, String)> = Vec::new();
    let mut stripped = false;
    for (k, v) in form_urlencoded::parse(raw_query.as_bytes()) {
        if k == "context" {
            stripped = true;
            let value = v.into_owned();
            if let Some(prev) = &found {
                if prev != &value {
                    return Err(bad_context(format!(
                        "conflicting context query parameters: {prev:?} and {value:?}"
                    )));
                }
            } else {
                found = Some(value);
            }
        } else if k == "all_contexts" {
            stripped = true;
            all_contexts |= parse_all_contexts_flag(&v)?;
        } else {
            kept.push((k.into_owned(), v.into_owned()));
        }
    }
    if !stripped {
        return Ok((None, false, None));
    }
    let path = uri.path();
    let target = if kept.is_empty() {
        path.to_owned()
    } else {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        ser.extend_pairs(kept);
        format!("{path}?{}", ser.finish())
    };
    let parsed = target
        .parse::<axum::http::Uri>()
        .map_err(|e| bad_context(format!("invalid URI after stripping context: {e}")))?;
    Ok((found, all_contexts, Some(parsed)))
}

fn is_intent_post(method: &Method, path: &str) -> bool {
    *method == Method::POST
        && (path == "/v1/intents"
            || (path.starts_with("/v1/operations/") && path.ends_with("/intents")))
}

#[derive(serde::Deserialize)]
struct ContextPeek {
    #[serde(default)]
    context: Option<ContextField>,
}

enum ContextField {
    String(String),
    Other,
}

impl<'de> serde::Deserialize<'de> for ContextField {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldVisitor;
        impl<'de> serde::de::Visitor<'de> for FieldVisitor {
            type Value = ContextField;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value for Intent context")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ContextField::String(v.to_owned()))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(ContextField::String(v))
            }
            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ContextField::Other)
            }
            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ContextField::Other)
            }
            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ContextField::Other)
            }
            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ContextField::Other)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ContextField::Other)
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ContextField::Other)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(ContextField::Other)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(ContextField::Other)
            }
        }
        deserializer.deserialize_any(FieldVisitor)
    }
}

/// Peeks the top-level `"context"` field of a JSON Intent object without building a DOM.
fn peek_intent_context(bytes: &[u8]) -> Result<Option<String>, Refusal> {
    let Ok(peek) = serde_json::from_slice::<ContextPeek>(bytes) else {
        return Ok(None);
    };
    match peek.context {
        None => Ok(None),
        Some(ContextField::String(s)) => Ok(Some(s)),
        Some(ContextField::Other) => Err(bad_context("Intent context must be a string")),
    }
}

/// Axum middleware that resolves `X-Sw-Context`, optional `?context=`, and optional JSON
/// `"context"` on Intent POST bodies, storing the validated [`ContextId`] on [`Caller`] and
/// [`ExplicitContext`] in request extensions.
pub async fn resolve_request_context(request: Request, next: Next) -> Response {
    resolve_request_context_with_allowed(State(AllowedContexts::default()), request, next).await
}

/// Same as [`resolve_request_context`], additionally refusing explicit Context names that are
/// not listed in `allowed` when the daemon configured a fixed set of known Contexts.
pub(crate) async fn resolve_request_context_with_allowed(
    State(allowed): State<AllowedContexts>,
    mut request: Request,
    next: Next,
) -> Response {
    let header_ctx = match request.headers().get(CONTEXT_HEADER) {
        None => None,
        Some(value) => match value.to_str() {
            Ok(s) => Some(s.to_owned()),
            Err(_) => {
                return errors::raw(
                    StatusCode::BAD_REQUEST,
                    &bad_context(format!("{CONTEXT_HEADER} must be valid ASCII/UTF-8")),
                );
            }
        },
    };
    let header_all = match request.headers().get(ALL_CONTEXTS_HEADER) {
        None => false,
        Some(value) => match value.to_str().map(parse_all_contexts_flag) {
            Ok(Ok(v)) => v,
            Ok(Err(refusal)) => return errors::raw(StatusCode::BAD_REQUEST, &refusal),
            Err(_) => {
                return errors::raw(
                    StatusCode::BAD_REQUEST,
                    &bad_context(format!("{ALL_CONTEXTS_HEADER} must be valid ASCII/UTF-8")),
                );
            }
        },
    };
    let (query_ctx, query_all, new_uri) = match strip_query_context_and_all(request.uri()) {
        Ok(res) => res,
        Err(refusal) => return errors::raw(StatusCode::BAD_REQUEST, &refusal),
    };
    let all_contexts = header_all || query_all;
    if let Some(uri) = new_uri {
        *request.uri_mut() = uri;
    }

    let intent_post = is_intent_post(request.method(), request.uri().path());
    if all_contexts && intent_post {
        return errors::raw(
            StatusCode::BAD_REQUEST,
            &bad_context(
                "all_contexts is only valid for read Views and event streams, never Intents",
            ),
        );
    }

    let mut body_ctx: Option<String> = None;
    if intent_post {
        let (parts, body) = request.into_parts();
        let bytes = match axum::body::to_bytes(body, crate::extract::MAX_REQUEST_BODY).await {
            Ok(bytes) => bytes,
            Err(e) => {
                let why = e.to_string();
                // axum names the limit only in its text, and an unread body has no other fault
                // than the limit or a client that went away.
                let refusal = if why.contains("length limit") {
                    crate::extract::body_too_large()
                } else {
                    Refusal::new(Code::Failed, crate::extract::reason::SW_REQUEST_BODY, why)
                };
                return errors::raw(StatusCode::BAD_REQUEST, &refusal);
            }
        };
        match peek_intent_context(&bytes) {
            Ok(ctx) => body_ctx = ctx,
            Err(refusal) => return errors::raw(StatusCode::BAD_REQUEST, &refusal),
        }
        request = Request::from_parts(parts, Body::from(bytes));
    }

    let explicit = match resolve_context(
        header_ctx.as_deref(),
        query_ctx.as_deref(),
        body_ctx.as_deref(),
    ) {
        Ok(explicit) => explicit,
        Err(refusal) => return errors::raw(StatusCode::BAD_REQUEST, &refusal),
    };
    let resolved = explicit.0.clone().unwrap_or_default();
    let allowed_snapshot = allowed.snapshot();
    if let Some(explicit_ctx) = &explicit.0
        && let Err(refusal) = check_allowed_context(explicit_ctx, allowed_snapshot.as_deref())
    {
        return errors::raw(StatusCode::BAD_REQUEST, &refusal);
    }
    if all_contexts && explicit.0.is_some() {
        return errors::raw(
            StatusCode::BAD_REQUEST,
            &bad_context("all_contexts cannot be combined with an explicit context selector"),
        );
    }
    // An enrolled client device acts only in the Contexts its enrolment allows.
    if let Some(refusal) = request
        .extensions()
        .get::<Caller>()
        .and_then(|caller| crate::client_devices::context_refusal(caller, &resolved, all_contexts))
    {
        return errors::raw(StatusCode::FORBIDDEN, &refusal);
    }
    if let Some(caller) = request.extensions_mut().get_mut::<Caller>() {
        caller.context = resolved;
        caller.all_contexts = all_contexts;
    }
    request.extensions_mut().insert(explicit);
    next.run(request).await
}

/// An event stream's two spellings of one cursor: a reconnecting `EventSource` sends
/// `Last-Event-ID`, which becomes the `after` query when the request names none.
pub(crate) async fn last_event_id(mut request: Request) -> Request {
    let path = request.uri().path();
    let stream =
        path == "/v1/events" || (path.starts_with("/v1/operations/") && path.ends_with("/events"));
    let has_after = request
        .uri()
        .query()
        .is_some_and(|q| q.split('&').any(|p| p.starts_with("after=")));
    let Some(after) = request
        .headers()
        .get("Last-Event-ID")
        .and_then(|v| v.to_str().ok())
        .filter(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
        })
        .map(str::to_owned)
    else {
        return request;
    };
    if !stream || has_after {
        return request;
    }
    let query = match request.uri().query() {
        Some(q) if !q.is_empty() => format!("{q}&after={after}"),
        _ => format!("after={after}"),
    };
    let target = format!("{}?{query}", request.uri().path());
    if let Ok(uri) = target.parse() {
        *request.uri_mut() = uri;
    }
    request
}

/// Whether an Operation record is visible in `context`: either it belongs to `context` or it
/// is a default-context daemon-owned Operation.
pub(crate) fn operation_visible(record: &sw_kernel::Operation, context: &ContextId) -> bool {
    (matches!(record.principal, sw_kernel::Principal::Daemon(_)) && record.context.is_default())
        || &record.context == context
}

/// Whether a remote/replicated Operation is visible in `context`.
pub(crate) fn remote_visible(remote: &sw_core::Remote, context: &ContextId) -> bool {
    match remote {
        sw_core::Remote::Replicated { read, .. } => operation_visible(&read.record, context),
        sw_core::Remote::Answered {
            context: answered_context,
            ..
        } => answered_context == context,
    }
}

/// Maps a remote/replicated Operation to its wire type after enforcing `context` isolation.
///
/// Forward the requested ceiling to the catalogue. Remote references belong to
/// their authority and must never be resolved through the local journal.
pub(crate) async fn remote_wire(
    daemon: &sw_core::Daemon,
    id: sw_kernel::OperationId,
    context: &ContextId,
    hydrate_max_bytes: Option<usize>,
) -> Option<Result<sw_contract::Operation, serde_json::Error>> {
    let remote = daemon.remote_with_hydrate(id, hydrate_max_bytes).await?;
    if !remote_visible(&remote, context) {
        return None;
    }
    match remote {
        sw_core::Remote::Replicated {
            authority,
            epoch,
            read,
        } => {
            let info = sw_core::DaemonInfo {
                id: authority,
                epoch,
                ..daemon.info().clone()
            };
            Some(crate::mapping::operation(&read, &info, &|name| {
                daemon.schema(name).map(|s| s.class)
            }))
        }
        sw_core::Remote::Answered { operation, .. } => Some(serde_json::from_value(operation)),
    }
}

/// Verifies that a local Operation exists and is visible in `context`, returning a
/// `SW_OPERATION_UNKNOWN` refusal when absent or owned by another Context.
pub(crate) async fn require_operation_visible(
    daemon: &sw_core::Daemon,
    target: sw_kernel::OperationId,
    context: &ContextId,
) -> Result<(), Refusal> {
    let found = daemon
        .operation(target)
        .await
        .map_err(|e| errors::refusal_of(&e))?;
    if found.is_some_and(|existing| operation_visible(&existing.record, context)) {
        Ok(())
    } else {
        Err(Refusal::new(
            Code::Failed,
            sw_kernel::reason::SW_OPERATION_UNKNOWN,
            format!("no Operation {target}"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_context_validates_and_detects_mismatches() {
        assert_eq!(resolve_context(None, None, None).unwrap().0, None);
        assert_eq!(
            resolve_context(Some("work"), None, None).unwrap().0,
            Some("work".parse().unwrap())
        );
        assert_eq!(
            resolve_context(Some("work"), Some("work"), Some("work"))
                .unwrap()
                .0,
            Some("work".parse().unwrap())
        );
        assert!(resolve_context(Some("work"), Some("personal"), None).is_err());
        assert!(resolve_context(Some("work"), None, Some("personal")).is_err());
        assert!(resolve_context(Some("BAD_CTX"), None, None).is_err());
        assert!(resolve_context(None, Some(""), None).is_err());
    }

    #[test]
    fn strip_query_context_preserves_other_query_params() {
        let uri: axum::http::Uri = "/v1/views/operations?context=work&rows=10".parse().unwrap();
        let (ctx, rebuilt) = strip_query_context(&uri).unwrap();
        assert_eq!(ctx.as_deref(), Some("work"));
        assert_eq!(rebuilt.unwrap().to_string(), "/v1/views/operations?rows=10");

        let only: axum::http::Uri = "/v1/events?context=personal".parse().unwrap();
        let (ctx, rebuilt) = strip_query_context(&only).unwrap();
        assert_eq!(ctx.as_deref(), Some("personal"));
        assert_eq!(rebuilt.unwrap().to_string(), "/v1/events");
    }

    #[test]
    fn merge_context_enforces_session_binding() {
        let work: ContextId = "work".parse().unwrap();
        let personal: ContextId = "personal".parse().unwrap();
        assert_eq!(
            merge_context(&ExplicitContext(None), None, Some(&work)).unwrap(),
            work
        );
        assert_eq!(
            merge_context(
                &ExplicitContext(Some(work.clone())),
                Some("work"),
                Some(&work)
            )
            .unwrap(),
            work
        );
        assert!(merge_context(&ExplicitContext(Some(personal)), None, Some(&work)).is_err());
        assert!(merge_context(&ExplicitContext(None), Some("personal"), Some(&work)).is_err());
    }

    #[test]
    fn resolve_and_validate_context_enforces_allow_list_and_conflicts() {
        let work: ContextId = "work".parse().unwrap();
        let personal: ContextId = "personal".parse().unwrap();
        let allowed = BTreeSet::from([ContextId::default(), work.clone()]);

        // Unconfigured context is rejected when allow-list is set.
        let err = resolve_and_validate_context(
            &ExplicitContext(None),
            Some("personal"),
            None,
            Some(&allowed),
        )
        .unwrap_err();
        assert_eq!(err.reason, SW_REQUEST_CONTEXT);
        assert!(err.message.contains("not configured"), "{}", err.message);

        // Conflicting outer header vs inner argument is rejected even if both are allowed.
        let both = BTreeSet::from([ContextId::default(), work.clone(), personal.clone()]);
        let err = resolve_and_validate_context(
            &ExplicitContext(Some(work.clone())),
            Some("personal"),
            None,
            Some(&both),
        )
        .unwrap_err();
        assert_eq!(err.reason, SW_REQUEST_CONTEXT);
        assert!(err.message.contains("conflicting"), "{}", err.message);

        // Matching outer header + inner argument in allow-list succeeds.
        let (ctx, explicit) = resolve_and_validate_context(
            &ExplicitContext(Some(work.clone())),
            Some("work"),
            None,
            Some(&allowed),
        )
        .unwrap();
        assert_eq!(ctx, work);
        assert_eq!(explicit, ExplicitContext(Some(work.clone())));

        // extract_mcp_context strips `_context` and enforces both rules.
        let mut args = serde_json::json!({"message": "hi", "_context": "work"});
        let extracted = extract_mcp_context(
            &mut args,
            &ExplicitContext(Some(work.clone())),
            Some(&allowed),
        )
        .unwrap();
        assert_eq!(extracted, work);
        assert!(args.get("_context").is_none());

        let mut bad_args = serde_json::json!({"message": "hi", "_context": "rogue"});
        let err =
            extract_mcp_context(&mut bad_args, &ExplicitContext(None), Some(&allowed)).unwrap_err();
        assert_eq!(err.reason, SW_REQUEST_CONTEXT);
    }

    #[test]
    fn peek_intent_context_preserves_object_rules_without_dom() {
        assert_eq!(
            peek_intent_context(br#"{"context":"work","arguments":{"big":[1,2,3]}}"#).unwrap(),
            Some("work".to_owned())
        );
        assert_eq!(
            peek_intent_context(br#"{"context":"\u0077ork","arguments":{}}"#).unwrap(),
            Some("work".to_owned())
        );
        assert_eq!(peek_intent_context(br#"{"context":null}"#).unwrap(), None);
        assert_eq!(peek_intent_context(br#"{"arguments":{}}"#).unwrap(), None);
        // Non-object and malformed JSON fall through so the handler reports the body error.
        for raw in [
            b"[]".as_slice(),
            b"\"work\"",
            b"123",
            b"null",
            b"{bad",
            br#"{"context":123,"arguments":"#,
        ] {
            assert_eq!(peek_intent_context(raw).unwrap(), None);
        }
        // Non-string non-null values in a valid object produce the exact refusal.
        for raw in [
            br#"{"context":123}"#.as_slice(),
            br#"{"context":true}"#,
            br#"{"context":[1,2]}"#,
            br#"{"context":{"a":1}}"#,
        ] {
            let err = peek_intent_context(raw).unwrap_err();
            assert_eq!(err.reason, SW_REQUEST_CONTEXT);
            assert_eq!(err.message, "Intent context must be a string");
        }
    }
}

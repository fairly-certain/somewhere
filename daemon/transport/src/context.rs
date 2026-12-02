//! Request-scoped [`ContextId`] extraction and validation for HTTP, SSE, MCP, and ACP routes.
//!
//! Callers may select a Context via the `X-Sw-Context` HTTP header, an optional `?context=<id>`
//! query parameter, or an optional JSON `"context"` field on Intent/ACP payloads. When more than
//! one source names a Context and they disagree, or when any value fails [`ContextId`] syntax
//! validation, the request is refused with `400 Bad Request` (`SW_REQUEST_CONTEXT`).

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::Arc;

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

/// Refusal reason for invalid or conflicting Context selectors.
pub const SW_REQUEST_CONTEXT: Reason = Reason::new("SW_REQUEST_CONTEXT");

/// Maximum JSON body inspected for an optional top-level `"context"` field.
const MAX_INSPECT_BODY: usize = 8 << 20;

/// Whether the HTTP request explicitly named a Context (via header, query, or Intent body).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExplicitContext(pub Option<ContextId>);

impl crate::Transport {
    /// Restricts explicit request Contexts to `contexts` (always including `"default"`) when `Some`.
    #[must_use]
    pub fn with_allowed_contexts(mut self, contexts: Option<BTreeSet<ContextId>>) -> Self {
        self.allowed_contexts = contexts.map(|mut set| {
            set.insert(ContextId::default());
            Arc::new(set)
        });
        self
    }
}

pub(crate) fn apply_layer(
    router: axum::Router,
    allowed: Option<Arc<BTreeSet<ContextId>>>,
) -> axum::Router {
    router.layer(axum::middleware::from_fn_with_state(
        allowed,
        resolve_request_context_with_allowed,
    ))
}

fn bad_context(message: impl Into<String>) -> Refusal {
    Refusal::new(Code::Failed, SW_REQUEST_CONTEXT, message)
}

/// Extracts and removes an optional `"_context"` member from MCP tool arguments, defaulting
/// to `default` when absent.
pub(crate) fn extract_mcp_context(
    arguments: &mut Value,
    default: &ContextId,
) -> Result<ContextId, Refusal> {
    let Some(raw) = arguments.as_object_mut().and_then(|m| m.remove("_context")) else {
        return Ok(default.clone());
    };
    if raw.is_null() {
        return Ok(default.clone());
    }
    let Some(s) = raw.as_str() else {
        return Err(bad_context("_context must be a string"));
    };
    parse_context(s)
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
    let payload_ctx = payload.map(parse_context).transpose()?;
    let explicit = match (&http.0, payload_ctx) {
        (Some(h), Some(p)) if *h != p => {
            return Err(bad_context(format!(
                "conflicting context: request context is {:?} but payload context is {:?}",
                h.as_str(),
                p.as_str()
            )));
        }
        (Some(h), _) => Some(h.clone()),
        (None, Some(p)) => Some(p),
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
    Ok(explicit.or_else(|| session.cloned()).unwrap_or_default())
}

/// Extracts and strips any `context=` parameter from `uri`'s query string so generated
/// `#[serde(deny_unknown_fields)]` query extractors accept `?context=<id>` cleanly.
pub fn strip_query_context(
    uri: &axum::http::Uri,
) -> Result<(Option<String>, Option<axum::http::Uri>), Refusal> {
    let Some(raw_query) = uri.query() else {
        return Ok((None, None));
    };
    let mut found: Option<String> = None;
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
        } else {
            kept.push((k.into_owned(), v.into_owned()));
        }
    }
    if !stripped {
        return Ok((None, None));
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
    Ok((found, Some(parsed)))
}

fn is_intent_post(method: &Method, path: &str) -> bool {
    *method == Method::POST
        && (path == "/v1/intents"
            || (path.starts_with("/v1/operations/") && path.ends_with("/intents")))
}

/// Axum middleware that resolves `X-Sw-Context`, optional `?context=`, and optional JSON
/// `"context"` on Intent POST bodies, storing the validated [`ContextId`] on [`Caller`] and
/// [`ExplicitContext`] in request extensions.
pub async fn resolve_request_context(request: Request, next: Next) -> Response {
    resolve_request_context_with_allowed(State(None), request, next).await
}

/// Same as [`resolve_request_context`], additionally refusing explicit Context names that are
/// not listed in `allowed` when the daemon configured a fixed set of known Contexts.
pub(crate) async fn resolve_request_context_with_allowed(
    State(allowed): State<Option<Arc<BTreeSet<ContextId>>>>,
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
    let (query_ctx, new_uri) = match strip_query_context(request.uri()) {
        Ok(res) => res,
        Err(refusal) => return errors::raw(StatusCode::BAD_REQUEST, &refusal),
    };
    if let Some(uri) = new_uri {
        *request.uri_mut() = uri;
    }

    let mut body_ctx: Option<String> = None;
    if is_intent_post(request.method(), request.uri().path()) {
        let (parts, body) = request.into_parts();
        let bytes = match axum::body::to_bytes(body, MAX_INSPECT_BODY).await {
            Ok(bytes) => bytes,
            Err(e) => {
                return errors::raw(
                    StatusCode::BAD_REQUEST,
                    &Refusal::new(
                        Code::Failed,
                        crate::extract::reason::SW_REQUEST_BODY,
                        e.to_string(),
                    ),
                );
            }
        };
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&bytes)
            && let Some(raw) = map.get("context")
            && !raw.is_null()
        {
            match raw.as_str() {
                Some(s) => body_ctx = Some(s.to_owned()),
                None => {
                    return errors::raw(
                        StatusCode::BAD_REQUEST,
                        &bad_context("Intent context must be a string"),
                    );
                }
            }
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
    if let (Some(set), Some(explicit_ctx)) = (&allowed, &explicit.0)
        && !set.contains(explicit_ctx)
    {
        return errors::raw(
            StatusCode::BAD_REQUEST,
            &bad_context(format!(
                "context {:?} is not configured in config.toml",
                explicit_ctx.as_str()
            )),
        );
    }
    if let Some(caller) = request.extensions_mut().get_mut::<Caller>() {
        caller.context = resolved;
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
pub(crate) async fn remote_wire(
    daemon: &sw_core::Daemon,
    id: sw_kernel::OperationId,
    context: &ContextId,
) -> Option<Result<sw_contract::Operation, serde_json::Error>> {
    let remote = daemon.remote(id).await?;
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
}

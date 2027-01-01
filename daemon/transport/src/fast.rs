//! Reads served outside any Operation (fast-agent-workspace-plan.md, section 4.4, decision
//! 3): a repeatable read the composition hands the transport, such as the workspace family's
//! `workspace.read.v1`, answered straight from its provider with nothing committed to the
//! log, so a read costs the machine's round trip rather than an Operation's transactions.
//!
//! A call is served here only when every check an Intent of it would pass first holds: the
//! peer guard admitted the request, no other daemon owns the machine it names (an Intent of
//! it would be carried there), and the policy's preview of the Decision, under the
//! delegation's ceiling, is `allow` for a repeatable read. The preview first checks the call
//! as admission checks a new Intent (sw_kernel::Kernel::preview): the arguments against
//! the capability's schema and its own check of them, a module withholding it, the grant
//! taking a new Intent with its admission bucket, and the principal's admission budget; a
//! call it refuses is refused here as admission would refuse its Intent. A machine another
//! daemon owns, an ask or a denial goes through an Intent as before, where it is carried,
//! decided and recorded. A delegated run's fast read is recorded on its grant and charged to
//! the run's admission bucket as its Intent would be: one entry on the grant's Operation
//! naming the capability, its arguments' digest and the bytes answered. Its answer is
//! withheld when the grant no longer takes the entry, as when the delegation expired or its
//! bucket emptied during the read. A person's fast read commits nothing.
//!
//! It is served on `tools/call` of the MCP export and on `POST /v1/workspace/{verb}`, whose
//! body is the capability's arguments and whose answer is `{capability, output, summary}`.
//! That route answers 409 with `SW_FAST_READ_DECLINED` for a call it does not serve, so a
//! client submits the Intent instead.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_core::Daemon;
use sw_kernel::delegation::{Acting, Read};
use sw_kernel::policy::Effect;
use sw_kernel::{
    CapabilityName, Code, ContextId, DaemonIdentity, Delegation, EffectClass, EffectError,
    EffectFuture, Reason, Refusal,
};

use crate::errors;
use crate::extract::Query;
use crate::guard::Caller;
use crate::server::Transport;
use crate::views::{self, Reader};

/// Records `answer`, a delegated run's fast read of `capability`, on the grant that
/// delegated to it, charged to the run's admission bucket.
async fn meter(
    daemon: &Daemon,
    reader: &Reader,
    capability: &str,
    arguments: &Value,
    answer: &FastAnswer,
) -> Result<(), Refusal> {
    let Some(delegation) = &reader.delegation else {
        return Ok(());
    };
    let failed =
        |message: String| Refusal::new(Code::Failed, Reason::new("SW_DAEMON_ERROR"), message);
    let asked = json!({"capability": capability, "arguments": arguments});
    let arguments_digest =
        sw_digest::digest_value::<sw_digest::Payload>(&asked).map_err(|e| failed(e.to_string()))?;
    let bytes = serde_json::to_vec(&answer.output).map_or(0, |b| b.len() as u64);
    let cursor = match daemon.feed().newest() {
        Some(cursor) => cursor,
        None => daemon
            .log_reader()
            .await
            .map_err(|e| errors::refusal_of(&e))?
            .last()
            .map_err(|e| failed(e.to_string()))?
            .ok_or_else(|| failed("the log holds no entry to read at".into()))?,
    };
    let read = Read {
        run: reader.principal.clone(),
        delegation: delegation.clone(),
        acting: Acting::Sending,
        view: capability.to_owned(),
        arguments_digest,
        bytes,
        cursor,
    };
    daemon
        .record_read(read)
        .await
        .map_err(|e| errors::refusal_of(&e))
}

/// A call of a read served outside any Operation.
#[derive(Debug, Clone)]
pub struct FastCall {
    pub capability: CapabilityName,
    pub arguments: Value,
    /// The daemon the read runs for.
    pub daemon: DaemonIdentity,
    pub now: Timestamp,
}

/// What a fast read answered: the output its capability's result would carry, and one
/// sentence for a person.
#[derive(Debug, Clone, PartialEq)]
pub struct FastAnswer {
    pub output: Map<String, Value>,
    pub summary: String,
}

/// The reads the composition serves outside any Operation.
pub trait FastReads: Send + Sync + std::fmt::Debug {
    /// Whether `capability` is one served here.
    fn serves(&self, capability: &str) -> bool;

    /// Serves one call, refused as the capability's effect would refuse it.
    fn call(&self, call: FastCall) -> EffectFuture<'_, Result<FastAnswer, EffectError>>;

    /// Serves one call in `context` under optional `delegation`, refused as the capability's
    /// effect would refuse it. Defaults to [`Self::call`] for source compatibility.
    fn call_in_context(
        &self,
        _context: &ContextId,
        _delegation: Option<&Delegation>,
        call: FastCall,
    ) -> EffectFuture<'_, Result<FastAnswer, EffectError>> {
        self.call(call)
    }
}

/// How a call fared on the fast path.
#[derive(Debug)]
pub(crate) enum Fast {
    Answered(FastAnswer),
    Refused(Refusal),
    /// Not served here: submit it as an Intent.
    Declined,
}

/// The reason a fast route declines a call.
const DECLINED: &str = "SW_FAST_READ_DECLINED";

/// The refusal an effect's error is, with its reason's next action.
fn refusal_of(daemon: &Daemon, error: EffectError) -> Refusal {
    let hint = daemon.hints().get(error.reason.as_str()).map(str::to_owned);
    let refusal = Refusal::new(error.code, error.reason, error.message);
    match hint {
        Some(hint) => refusal.with_hint(hint),
        None => refusal,
    }
}

/// Serves `capability` for `reader` through `fast` when every check an Intent of it would
/// pass first holds; declines it otherwise.
pub(crate) async fn serve(
    daemon: &Daemon,
    fast: &dyn FastReads,
    reader: &Reader,
    context: &ContextId,
    capability: &str,
    arguments: &Value,
) -> Fast {
    let Ok(name) = CapabilityName::new(capability) else {
        return Fast::Declined;
    };
    if !fast.serves(capability) {
        return Fast::Declined;
    }
    // An Intent of a machine another daemon owns is carried there: so is this read.
    match daemon.owner_of_call(&name, arguments).await {
        Ok(None) => {}
        Ok(Some(_)) => return Fast::Declined,
        Err(refusal) => return Fast::Refused(refusal),
    }
    let preview = daemon
        .preview_read(
            reader.principal.clone(),
            reader.delegation.clone(),
            name.clone(),
            arguments.clone(),
            context.clone(),
        )
        .await;
    let bound = match preview {
        Ok((Effect::Allow, EffectClass::RepeatableRead, bound)) => bound,
        Ok(_) => return Fast::Declined,
        Err(error) => return Fast::Refused(errors::refusal_of(&error)),
    };
    let call = FastCall {
        capability: name,
        arguments: bound,
        daemon: DaemonIdentity::alone(daemon.info().id),
        now: daemon.now(),
    };
    match fast
        .call_in_context(context, reader.delegation.as_ref(), call)
        .await
    {
        Ok(answer) => match meter(daemon, reader, capability, arguments, &answer).await {
            Ok(()) => Fast::Answered(answer),
            Err(refusal) => Fast::Refused(refusal),
        },
        Err(error) => Fast::Refused(refusal_of(daemon, error)),
    }
}

impl Transport {
    /// The routes serving `fast`'s reads outside any Operation, on `tools/call` and on
    /// `POST /v1/workspace/{verb}`.
    #[must_use]
    pub fn with_fast_reads(mut self, fast: Arc<dyn FastReads>) -> Self {
        self.fast = Some(fast);
        self
    }
}

/// What the fast route serves over.
#[derive(Debug)]
struct Routes {
    daemon: Daemon,
    fast: Arc<dyn FastReads>,
}

/// Optional query parameters for fast-read routes (`POST /v1/workspace/{verb}` and
/// `POST /v1/fast/{capability}`).
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FastReadQuery {
    hydrate_max_bytes: Option<i64>,
}

/// `POST /v1/workspace/{verb}`: `workspace.<verb>.v1` with the body as its arguments.
async fn post_read(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
    Path(verb): Path<String>,
    Query(query): Query<FastReadQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let capability = format!("workspace.{verb}.v1");
    post_capability(routes, caller, capability, query, headers, body).await
}

/// `POST /v1/fast/{capability}`: serves any fast-read capability with optional
/// `?hydrate_max_bytes=<N>` query validation.
async fn post_fast(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
    Path(capability): Path<String>,
    Query(query): Query<FastReadQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    post_capability(routes, caller, capability, query, headers, body).await
}

async fn post_capability(
    routes: Arc<Routes>,
    caller: Caller,
    capability: String,
    query: FastReadQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(refusal) = errors::parse_hydrate_max_bytes(query.hydrate_max_bytes) {
        return errors::raw(errors::status_of(&refusal), &refusal);
    }
    let arguments: Value = match serde_json::from_slice(&body) {
        Ok(value @ Value::Object(_)) => value,
        _ => {
            let refusal = Refusal::new(
                Code::Failed,
                Reason::new("SW_INTENT_ARGUMENTS"),
                "the body is the capability's arguments, a JSON object",
            );
            return errors::raw(StatusCode::BAD_REQUEST, &refusal);
        }
    };
    let context = match headers.get(crate::context::CONTEXT_HEADER) {
        None => caller.context.clone(),
        Some(value) => match value.to_str() {
            Ok(raw) => match crate::context::parse_context(raw) {
                Ok(parsed) => {
                    if !caller.context.is_default() && caller.context != parsed {
                        let refusal = Refusal::new(
                            Code::Failed,
                            crate::context::SW_REQUEST_CONTEXT,
                            format!(
                                "conflicting context: request context is {:?} but {} is {:?}",
                                caller.context.as_str(),
                                crate::context::CONTEXT_HEADER,
                                parsed.as_str()
                            ),
                        );
                        return errors::raw(StatusCode::BAD_REQUEST, &refusal);
                    }
                    parsed
                }
                Err(refusal) => return errors::raw(StatusCode::BAD_REQUEST, &refusal),
            },
            Err(_) => {
                let refusal = Refusal::new(
                    Code::Failed,
                    crate::context::SW_REQUEST_CONTEXT,
                    format!(
                        "{} must be valid ASCII/UTF-8",
                        crate::context::CONTEXT_HEADER
                    ),
                );
                return errors::raw(StatusCode::BAD_REQUEST, &refusal);
            }
        },
    };
    let delegation = headers
        .get(crate::mcp::HEADER_DELEGATION)
        .and_then(|v| v.to_str().ok());
    let reader = match views::reader(&routes.daemon, &caller, delegation).await {
        Ok(reader) => reader,
        Err(refusal) => return errors::raw(errors::status_of(&refusal), &refusal),
    };
    match serve(
        &routes.daemon,
        routes.fast.as_ref(),
        &reader,
        &context,
        &capability,
        &arguments,
    )
    .await
    {
        Fast::Answered(answer) => (
            StatusCode::OK,
            axum::Json(json!({
                "capability": capability,
                "output": answer.output,
                "summary": answer.summary,
            })),
        )
            .into_response(),
        Fast::Refused(refusal) => errors::raw(StatusCode::UNPROCESSABLE_ENTITY, &refusal),
        Fast::Declined => {
            let refusal = Refusal::new(
                Code::Failed,
                Reason::new(DECLINED),
                format!("{capability} is not served outside an Operation for this call"),
            )
            .with_hint(format!(
                "Submit {capability} as an Intent, which the policy decides and records."
            ));
            errors::raw(StatusCode::CONFLICT, &refusal)
        }
    }
}

/// The fast routes, when the composition serves fast reads.
pub(crate) fn router(daemon: Daemon, fast: Option<Arc<dyn FastReads>>) -> Router {
    let Some(fast) = fast else {
        return Router::new();
    };
    Router::new()
        .route("/v1/workspace/{verb}", post(post_read))
        .route("/v1/fast/{capability}", post(post_fast))
        .with_state(Arc::new(Routes { daemon, fast }))
}

//! A refusal on the wire: the contract's `ErrorResponse` with its code, reason, message,
//! hint, actions and Generation mismatch, and the HTTP status that says what kind of refusal
//! it is (Go's `statusOf`, as the contract's operations list them).

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};
use sw_contract as wire;
use sw_core::CoreError;
use sw_kernel::next::{Hint, hint};
use sw_kernel::{Code, Refusal};

/// The HTTP status of a refusal: a conflict with what the log holds is 409, an unknown name
/// 404, a capability its binding cannot do 422, an empty admission bucket or a full queue
/// 429, a View that cannot fit 413, an authority that cannot answer 503, a timeout 504 and a
/// request the kernel cannot read 400.
pub fn status_of(refusal: &Refusal) -> StatusCode {
    let reason = refusal.reason.as_str();
    match refusal.code {
        Code::DecisionDenied if reason.starts_with("SW_CLIENT_DEVICE_") => StatusCode::FORBIDDEN,
        Code::IntentConflict
        | Code::StaleGeneration
        | Code::LeaseHeld
        | Code::DecisionDenied
        | Code::DecisionPending
        | Code::AttemptSuperseded
        | Code::RestartLimit
        | Code::OutcomeUnknown
        | Code::NoCompensation
        | Code::DelegationExpired
        | Code::DuplicateIdentity
        | Code::WhenBusyRejected => StatusCode::CONFLICT,
        Code::UnknownCapability => StatusCode::NOT_FOUND,
        Code::CapabilityUnsupported => StatusCode::UNPROCESSABLE_ENTITY,
        Code::BudgetExceeded if reason == "SW_VIEW_BUDGET" => StatusCode::PAYLOAD_TOO_LARGE,
        Code::BudgetExceeded => StatusCode::TOO_MANY_REQUESTS,
        Code::AuthorityUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        Code::Timeout => StatusCode::GATEWAY_TIMEOUT,
        Code::AuthenticationFailed => StatusCode::UNAUTHORIZED,
        Code::GatewayUnreachable | Code::GatewayIncompatible | Code::CodeRequired => {
            StatusCode::BAD_GATEWAY
        }
        Code::Failed if reason.ends_with("_UNKNOWN") => StatusCode::NOT_FOUND,
        Code::Failed
            if matches!(
                reason,
                "SW_OPERATION_STATE" | "SW_OPERATION_FINISHED" | "SW_OPERATION_UNSETTLED"
            ) =>
        {
            StatusCode::CONFLICT
        }
        Code::Failed if reason == "SW_CONTEXT_BOUNDARY_VIOLATION" => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        Code::Failed if reason.starts_with("SW_INTENT_") || reason.starts_with("SW_REQUEST_") => {
            StatusCode::BAD_REQUEST
        }
        Code::Failed => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// The next action of each reason the transport writes (sw_kernel::next).
pub const HINTS: &[Hint] = &[
    hint(
        "SW_REQUEST_DELEGATION",
        "Name the granted_by Decision sw agent grant printed, dec_ followed by 26 characters.",
    ),
    hint(
        "SW_REQUEST_PRINCIPAL",
        "Send it as the person the run acts for, through sw mcp with the --delegation sw agent grant printed.",
    ),
    hint(
        "SW_REQUEST_HEADER",
        "Send it through sw mcp, which sets the X-Sw-API header.",
    ),
    hint(
        "SW_REQUEST_CONTEXT",
        "Read the contexts View for valid context names, and send a single lowercase context identifier in X-Sw-Context or ?context=.",
    ),
    hint(
        "SW_REQUEST_PATH",
        "Name the Operation by the op_ ID a tool result names, as sw://views/operation?operation=<op_ID> reads it.",
    ),
    hint(
        "SW_REQUEST_BODY",
        "Read sw://views/registry?capability=<capability> for the arguments and an example, and send them as one JSON object.",
    ),
    hint(
        "SW_REQUEST_BODY_LIMIT",
        "Send the files apart from the call: sw machine cp or sw fs sync copies them in chunks, and sw exec reads a large stdin as a stream.",
    ),
    hint(
        "SW_REQUEST_QUERY",
        "Read sw mcp read --help for the arguments a View read takes, each as name=value.",
    ),
    hint(
        "SW_REQUEST_CURSOR",
        "Read on with cursor= the omissions' continuation of the page before, as sw mcp read <view> --arg cursor=<continuation> does.",
    ),
    hint(
        "SW_REQUEST_ROUTE_UNKNOWN",
        "Reach swd through sw mcp serve, call or read, which speak its routes.",
    ),
    hint(
        "SW_INTENT_OTHER_AUTHORITY",
        "Retry the same call with the same key at the daemon that accepted it, which the daemon View names.",
    ),
    hint(
        "SW_INTENT_PAYLOAD_DIGEST",
        "Send the call through sw mcp call, which digests the arguments itself.",
    ),
    hint(
        "SW_INTENT_PRINCIPAL",
        "Send it as yourself, or as the run with the --delegation sw agent grant printed.",
    ),
    hint(
        "SW_ARTIFACT_UNKNOWN",
        "Read sw://views/operations or run sw offload to check the artifact_id and active Context, or rerun the offload if the artefact expired.",
    ),
    hint(
        "SW_DAEMON_ERROR",
        "Retry the same call with the same key; if it fails again, the daemon View names the log to report it from.",
    ),
    hint(
        "SW_EXPORT_BUDGET",
        "Read sw://views/resume?operation=<op_ID> for the summary, or the export of a child Operation, which is smaller.",
    ),
    hint(
        "SW_OUTPUT_READ_TIMEOUT",
        "Read the machine's facts with facts.observe.v1, or retry the same call with the same key.",
    ),
    hint(
        "SW_BUDGET_EMPTY",
        "End a sw logs that is still following, then retry the same call with the same key.",
    ),
    hint(
        "SW_FAST_READ_DECLINED",
        "Send the call through sw mcp call, which submits it as an Intent.",
    ),
    hint(
        "SW_SCHEMA_UNKNOWN",
        "Read sw://views/registry?capability=<capability> for the schema digest each capability holds now.",
    ),
    hint(
        "SW_TERMINAL_FORBIDDEN",
        "Connect as the principal that started the machine.exec.v1 Operation.",
    ),
    hint(
        "SW_TERMINAL_UNAVAILABLE",
        "Check sw daemon status and retry machine.exec.v1 once the daemon terminal hub is enabled.",
    ),
    hint(
        "SW_CLIENT_DEVICE_UNKNOWN",
        "Read the client_devices View on the host for the enrolled device keys; the host's owner enrols this device over the local socket, then retry the same call with the same key.",
    ),
    hint(
        "SW_CLIENT_DEVICE_REVOKED",
        "Read the client_devices View on the host: its owner revoked this device, and only enrolling it again over the host's local socket restores it.",
    ),
    hint(
        "SW_CLIENT_DEVICE_CONTEXT_FORBIDDEN",
        "Read the client_devices View for the Contexts this device is enrolled for; call in one of them, or the host's owner enrols it again with the Context it needs.",
    ),
    hint(
        "SW_CLIENT_DEVICE_FORBIDDEN",
        "Only the socket's owner reaches this route, never a client device or a delegated run: the owner calls it on the host's local socket, and the client_devices View lists the enrolled devices.",
    ),
    hint(
        "SW_CLIENT_DEVICE_INVALID",
        "Read the client_devices View for the record the request conflicts with, fix the field the message names, then send the enrolment or revocation again.",
    ),
    hint(
        "SW_CLIENT_DEVICE_UNSUPPORTED",
        "This daemon has no client device store attached: read the daemon View for its build, and send the call to an swd that serves the client_devices View.",
    ),
    hint(
        "SW_BRIDGE_OUTDATED",
        "Read the providers View and redeploy the outdated provider bridge, then retry the same call with the same key.",
    ),
];

/// `refusal` with its reason's next action when the site that raised it named none, from
/// the kernel's, core's and the transport's own lists. A family's reason has its hint from
/// the composition before it reaches the transport: core's driver completes it.
pub fn complete(refusal: &Refusal) -> std::borrow::Cow<'_, Refusal> {
    if refusal.hint.is_some() {
        return std::borrow::Cow::Borrowed(refusal);
    }
    let reason = refusal.reason.as_str();
    let next = sw_kernel::next::KERNEL
        .iter()
        .flat_map(|list| list.iter())
        .chain(sw_core::reason::HINTS)
        .chain(HINTS)
        .find(|h| h.reason == reason);
    match next {
        Some(h) => std::borrow::Cow::Owned(refusal.clone().with_hint(h.next)),
        None => std::borrow::Cow::Borrowed(refusal),
    }
}

/// The `ErrorDetail` members a refusal carries, as JSON.
fn detail(refusal: &Refusal) -> Value {
    let refusal = &*complete(refusal);
    let mut error = Map::new();
    error.insert("code".into(), json!(refusal.code));
    error.insert("message".into(), json!(refusal.message));
    error.insert("reason".into(), json!(refusal.reason));
    if let Some(hint) = &refusal.hint {
        error.insert("hint".into(), json!(hint));
    }
    if !refusal.actions.is_empty() {
        error.insert("actions".into(), json!(refusal.actions));
    }
    if let Some(mismatch) = &refusal.generation {
        let mut generation = Map::new();
        generation.insert("subject".into(), json!(mismatch.subject.to_string()));
        if let Some(id) = &mismatch.id {
            generation.insert("id".into(), json!(id));
        }
        generation.insert("expected".into(), json!(mismatch.expected));
        generation.insert("current".into(), json!(mismatch.current));
        error.insert("generation".into(), Value::Object(generation));
    }
    if let Some(busy) = refusal.when_busy() {
        error.insert(
            "when_busy".into(),
            json!({
                "operation": busy.operation.to_string(),
                "capability": busy.capability,
                "declared": busy.declared,
                "refused": busy.refused,
            }),
        );
    }
    if let Some(undo) = refusal.undo() {
        error.insert(
            "undo".into(),
            json!({
                "operation": undo.operation.to_string(),
                "capability": undo.capability,
                "remaining_effect": undo.remaining_effect,
            }),
        );
    }
    Value::Object(error)
}

/// The refusal as the contract's `ErrorResponse`, with `extra` members on its detail, such as
/// an intent conflict's `intent` block.
pub fn error_response(
    refusal: &Refusal,
    extra: Map<String, Value>,
) -> Result<wire::ErrorResponse, serde_json::Error> {
    let mut error = detail(refusal);
    if let Value::Object(members) = &mut error {
        members.extend(extra);
    }
    serde_json::from_value(json!({
        "contract_version": wire::CONTRACT_VERSION,
        "error": error,
    }))
}

/// A refusal written straight to a response, for the guard and the extractors, which have no
/// generated type to answer with.
pub fn raw(status: StatusCode, refusal: &Refusal) -> Response {
    let body = json!({
        "contract_version": wire::CONTRACT_VERSION,
        "error": detail(refusal),
    });
    (status, axum::Json(body)).into_response()
}

/// A core error as a refusal: the kernel's own, or the daemon's failure as `failed`.
pub fn refusal_of(error: &CoreError) -> Refusal {
    match error {
        CoreError::Refused(refusal) => (**refusal).clone(),
        CoreError::Failed { reason, message } => Refusal::new(
            Code::Failed,
            sw_kernel::Reason::read(reason.clone()),
            message.clone(),
        ),
    }
}

pub(crate) async fn unknown_route() -> Response {
    raw(
        StatusCode::NOT_FOUND,
        &Refusal::new(
            Code::Failed,
            sw_kernel::Reason::new("SW_REQUEST_ROUTE_UNKNOWN"),
            "the socket serves only the contract's kernel routes",
        ),
    )
}

pub(crate) fn unmapped(error: serde_json::Error) -> Response {
    tracing::error!(%error, "an answer did not map onto its contract type");
    raw(
        StatusCode::INTERNAL_SERVER_ERROR,
        &Refusal::new(
            Code::Failed,
            sw_kernel::Reason::new("SW_DAEMON_ERROR"),
            format!("the daemon's answer does not fit the contract: {error}"),
        ),
    )
}

pub(crate) fn parse_after(
    after: Option<&wire::Cursor>,
) -> Result<Option<sw_kernel::Cursor>, Refusal> {
    after
        .map(|c| {
            c.to_string()
                .parse()
                .map_err(|e: sw_kernel::ParseCursorError| {
                    Refusal::new(
                        Code::Failed,
                        sw_kernel::Reason::new("SW_REQUEST_QUERY"),
                        format!("after: {e}"),
                    )
                })
        })
        .transpose()
}

pub(crate) fn parse_operation(id: &str) -> Result<sw_kernel::OperationId, Refusal> {
    id.parse().map_err(|e: sw_kernel::ParseIdError| {
        Refusal::new(
            Code::Failed,
            sw_kernel::Reason::new("SW_REQUEST_PATH"),
            e.to_string(),
        )
    })
}

pub(crate) fn parse_hydrate_max_bytes(raw: Option<i64>) -> Result<Option<usize>, Refusal> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let max = sw_kernel::MAX_HYDRATE_BYTES as i64;
    if !(0..=max).contains(&value) {
        return Err(Refusal::new(
            Code::Failed,
            sw_kernel::Reason::new("SW_REQUEST_QUERY"),
            format!("hydrate_max_bytes must be between 0 and {max}"),
        ));
    }
    Ok(usize::try_from(value).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_follow_the_contract() {
        let r =
            |code, reason: &'static str| Refusal::new(code, sw_kernel::Reason::new(reason), "x");
        assert_eq!(
            status_of(&r(Code::IntentConflict, "SW_INTENT_PAYLOAD_MISMATCH")),
            StatusCode::CONFLICT
        );
        assert_eq!(
            status_of(&r(Code::UnknownCapability, "SW_CAPABILITY_UNKNOWN")),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status_of(&r(Code::BudgetExceeded, "SW_DAEMON_BUSY")),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            status_of(&r(Code::Failed, "SW_OPERATION_UNKNOWN")),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status_of(&r(Code::AuthorityUnavailable, "SW_DAEMON_GIVING_WAY")),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let error = error_response(&r(Code::LeaseHeld, "SW_LEASE_HELD"), Map::new()).unwrap();
        assert_eq!(error.error.code, wire::ErrorCode::LeaseHeld);
    }

    #[test]
    fn transport_hints_use_somewhere_and_swd_branding() {
        for h in HINTS {
            assert!(
                !h.next.contains("Forge") && !h.next.contains("forged"),
                "stale branding in hint for {}: {}",
                h.reason,
                h.next
            );
        }
    }
}

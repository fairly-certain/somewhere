//! Live terminal stream and control channel for `machine.exec.v1` Operations
//! (`/v1/terminal/{operation}`, Phase P4 of `provisioning-on-verbs.md`).

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use sw_contract as wire;
use sw_core::Daemon;
use sw_kernel::{
    Code, ContextId, OperationId, Principal, Reason, Refusal, reason as kernel_reason,
};

use crate::errors;

const TERMINAL_UNAVAILABLE: Reason = Reason::new("SW_TERMINAL_UNAVAILABLE");
const TERMINAL_FORBIDDEN: Reason = Reason::new("SW_TERMINAL_FORBIDDEN");

/// Pull stream of terminal output frames for one running `machine.exec.v1` Operation.
pub trait TerminalStream: Send {
    /// Returns the next encoded [`wire::TerminalFrame`], or `None` once the session has ended.
    fn next(&mut self) -> Pin<Box<dyn Future<Output = Option<wire::TerminalFrame>> + Send + '_>>;
}

/// Composition-root registry of active interactive terminal sessions.
pub trait TerminalHost: Send + Sync + std::fmt::Debug {
    /// Attaches a reader to `operation`'s terminal output stream.
    fn attach(&self, operation: OperationId) -> Result<Box<dyn TerminalStream>, Refusal>;

    /// Delivers `input` (`stdin`, `resize`, or `eof`) to `operation`'s running command.
    fn write<'a>(
        &'a self,
        operation: OperationId,
        input: wire::TerminalInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + Send + 'a>>;
}

async fn authorize(
    daemon: &Daemon,
    raw_id: &str,
    caller: &Principal,
    context: &ContextId,
) -> Result<OperationId, Refusal> {
    let id: OperationId = raw_id.parse().map_err(|e: sw_kernel::ParseIdError| {
        Refusal::new(Code::Failed, Reason::new("SW_REQUEST_PATH"), e.to_string())
    })?;
    let read = daemon
        .operation(id)
        .await
        .map_err(|e| errors::refusal_of(&e))?
        .ok_or_else(|| {
            Refusal::new(
                Code::Failed,
                kernel_reason::SW_OPERATION_UNKNOWN,
                format!("no Operation {id}"),
            )
        })?;
    if !(matches!(read.record.principal, Principal::Daemon(_)) && read.record.context.is_default())
        && &read.record.context != context
    {
        return Err(Refusal::new(
            Code::Failed,
            kernel_reason::SW_OPERATION_UNKNOWN,
            format!("no Operation {id}"),
        ));
    }
    if &read.record.principal != caller {
        return Err(Refusal::new(
            Code::DecisionDenied,
            TERMINAL_FORBIDDEN,
            format!("terminal session for {id} belongs to another principal"),
        ));
    }
    Ok(id)
}

pub(crate) async fn stream_body(
    daemon: &Daemon,
    host: Option<&Arc<dyn TerminalHost>>,
    raw_id: &str,
    caller: &Principal,
    context: &ContextId,
) -> Result<Body, Refusal> {
    let id = authorize(daemon, raw_id, caller, context).await?;
    let Some(host) = host else {
        return Err(Refusal::new(
            Code::Failed,
            TERMINAL_UNAVAILABLE,
            "this daemon serves no interactive terminal channel",
        ));
    };
    let stream = host.attach(id)?;
    let body = futures_util::stream::unfold(stream, |mut stream| async move {
        let frame = stream.next().await?;
        let mut line = serde_json::to_vec(&frame).unwrap_or_default();
        line.push(b'\n');
        Some((Ok::<Bytes, Infallible>(Bytes::from(line)), stream))
    });
    Ok(Body::from_stream(body))
}

pub(crate) async fn write_input(
    daemon: &Daemon,
    host: Option<&Arc<dyn TerminalHost>>,
    raw_id: &str,
    caller: &Principal,
    context: &ContextId,
    input: wire::TerminalInput,
) -> Result<(), Refusal> {
    let id = authorize(daemon, raw_id, caller, context).await?;
    let Some(host) = host else {
        return Err(Refusal::new(
            Code::Failed,
            TERMINAL_UNAVAILABLE,
            "this daemon serves no interactive terminal channel",
        ));
    };
    host.write(id, input).await
}

//! The tasks extension (`io.modelcontextprotocol/tasks`, SEP-2663): a task is the Operation,
//! its ID the Operation's, read from the log on every `tasks/get`, so it outlives any process.

use serde_json::{Map, Value, json};
use sw_core::OperationRead;
use sw_kernel::{IntentKey, OperationId};

use super::results::operation_link;
use super::{META_DECISION, META_KEY, META_OPERATION, Mcp, Request, RpcError, internal};
use crate::errors;

/// The interval a task suggests between polls, a hypothesis Go shares.
const POLL_MS: u64 = 1000;

/// Where a task stands, from its Operation.
enum TaskAt {
    Working,
    InputRequired,
    Completed,
    Cancelled,
}

impl TaskAt {
    fn status(&self) -> &'static str {
        match self {
            TaskAt::Working => "working",
            TaskAt::InputRequired => "input_required",
            TaskAt::Completed => "completed",
            TaskAt::Cancelled => "cancelled",
        }
    }
}

impl Mcp {
    /// The Operation as a task.
    pub(super) async fn task(&self, r: &Request, read: &OperationRead) -> Result<Value, RpcError> {
        let record = &read.record;
        let id = record.id;
        let updated = read.journal.last().map_or(record.accepted_at, |e| e.at);
        let mut meta = Map::new();
        meta.insert(META_KEY.into(), json!(record.key.as_str()));
        meta.insert(META_OPERATION.into(), json!(id.to_string()));
        let mut out = json!({
            "taskId": id.to_string(),
            "createdAt": record.accepted_at.to_string(),
            "lastUpdatedAt": updated.to_string(),
            "ttlMs": null,
            "pollIntervalMs": POLL_MS,
        });
        let at = match &record.state {
            sw_kernel::OperationState::Settled(sw_kernel::Terminal::Cancelled) => {
                out["statusMessage"] = json!(format!("{id} was cancelled."));
                TaskAt::Cancelled
            }
            _ if super::tools::answered(record) => {
                out["result"] = self.call_result(read, record.key.as_str(), r.profile).await;
                out["statusMessage"] = if record.settled() {
                    json!(format!("{id} ended {}.", record.state.as_str()))
                } else {
                    json!(format!(
                        "{id} read once and reads again on its own schedule."
                    ))
                };
                TaskAt::Completed
            }
            _ => match self.pending_ask(id, &record.context).await? {
                Some(ask) if self.answerable(r, &ask) => {
                    out["statusMessage"] = json!(ask.waiting());
                    out["inputRequests"] = ask.input_requests();
                    TaskAt::InputRequired
                }
                Some(ask) => {
                    out["statusMessage"] = json!(ask.waiting());
                    meta.insert(META_DECISION.into(), ask.decision_meta());
                    TaskAt::Working
                }
                None => {
                    out["statusMessage"] = json!(running(read));
                    TaskAt::Working
                }
            },
        };
        out["status"] = json!(at.status());
        out["_meta"] = self.meta(meta);
        Ok(out)
    }

    /// `CreateTaskResult`: the Operation as a task handle the client polls. One that settled
    /// while the call read it is its result.
    pub(super) async fn create_task(
        &self,
        r: &Request,
        read: &OperationRead,
        key: &str,
    ) -> Result<Value, RpcError> {
        let mut task = self.task(r, read).await?;
        if task["status"] == "completed" {
            return Ok(task["result"].take());
        }
        task["resultType"] = json!("task");
        task["_meta"][META_KEY] = json!(key);
        if let Some(members) = task.as_object_mut() {
            members.remove("result");
        }
        Ok(task)
    }

    /// The Operation a task names, which must be the caller's own, or, for a person, one a
    /// run acting for them started; any other is unknown.
    async fn task_of(&self, r: &Request) -> Result<OperationRead, RpcError> {
        let id: OperationId = r
            .params
            .get("taskId")
            .and_then(Value::as_str)
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| RpcError::invalid("the params name a taskId, the Operation's op_ ID"))?;
        let read = self
            .daemon
            .operation(id)
            .await
            .map_err(|e| super::core_error(&e))?
            .ok_or_else(|| RpcError::invalid(format!("Unknown task: {id}")))?;
        let principal = &r.reader.principal;
        let mine = &read.record.principal == principal
            || (r.reader.delegation.is_none()
                && read
                    .record
                    .delegation
                    .as_ref()
                    .is_some_and(|d| &d.for_person == principal));
        let same_context = matches!(read.record.principal, sw_kernel::Principal::Daemon(_))
            || read.record.context == r.context;
        if !mine || !same_context {
            return Err(RpcError::invalid(format!("Unknown task: {id}")));
        }
        Ok(read)
    }

    /// `tasks/get`: the task's state, read from the log.
    pub(crate) async fn get_task(&self, r: &Request) -> Result<Value, RpcError> {
        let read = self.task_of(r).await?;
        let mut task = self.task(r, &read).await?;
        task["resultType"] = json!("complete");
        Ok(task)
    }

    /// `tasks/update`: the responses to the task's input request, applied as the answer to
    /// its open ask. Responses for anything else are ignored.
    pub(crate) async fn update_task(&self, r: &Request) -> Result<Value, RpcError> {
        let read = self.task_of(r).await?;
        if let Some(responses) = r.params.get("inputResponses").and_then(Value::as_object) {
            self.answer(r, read.record.id, &read.record.context, responses)
                .await?;
        }
        Ok(json!({"resultType": "complete", "_meta": self.meta(Map::new())}))
    }

    /// `tasks/cancel`: `kernel.operation.cancel.v1` to the Operation, keyed so a repeated
    /// cancel is the same Intent. Cancellation is cooperative.
    pub(crate) async fn cancel_task(&self, r: &Request) -> Result<Value, RpcError> {
        let read = self.task_of(r).await?;
        let key = IntentKey::new("mcp-cancel").map_err(|e| internal(e.to_string()))?;
        self.daemon
            .deliver_read(
                read.record.id,
                sw_kernel::OperationIntent::Cancel { key },
                r.reader.principal.clone(),
            )
            .await
            .map_err(|e| RpcError::refused(&errors::refusal_of(&e)))?;
        Ok(json!({
            "resultType": "complete",
            "content": [operation_link(read.record.id)],
            "_meta": self.meta(Map::new()),
        }))
    }
}

/// What a running Operation is doing, for a task's status message.
fn running(read: &OperationRead) -> String {
    let record = &read.record;
    let id = record.id;
    if let Some(progress) = &record.progress {
        return format!(
            "{id} is {}: {}, {} of {}.",
            record.state.as_str(),
            progress.stage,
            progress.completed,
            progress.total
        );
    }
    if let Some(waiting) = &record.waiting {
        let subjects: Vec<String> = waiting
            .subjects
            .iter()
            .filter(|s| !s.satisfied)
            .map(|s| s.subject.to_string())
            .collect();
        if !subjects.is_empty() {
            return format!("{id} waits on {}.", subjects.join(", "));
        }
    }
    format!("{id} is {}.", record.state.as_str())
}

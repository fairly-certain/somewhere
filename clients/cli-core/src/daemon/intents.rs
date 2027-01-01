//! Intent submission, reconciliation, Operation intents, and F205 output hydration.

use sw_client_core::exec_output::{ExecOutput, ExecOutputError};
use sw_client_core::{CancelStatus, IntentRecord, OperationRecord, ReconcileResult, Submission};

use super::{DaemonClient, core_err_to_cli};
use crate::error::{CliError, CliResult};

pub use sw_client_core::is_valid_intent_key;

impl DaemonClient {
    /// Submits a root Intent via `sw-client-core`, persisting it in SQLite before send
    /// and reconciling by key when retried.
    pub fn submit_intent(
        &self,
        capability: &str,
        args_json: &str,
        key: Option<&str>,
        context: Option<&str>,
    ) -> CliResult<Submission> {
        if let Some(k) = key
            && !is_valid_intent_key(k)
        {
            return Err(CliError::new(
                "SW_INTENT_KEY",
                "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit",
            ));
        }
        self.core()?
            .submit_in_context(
                capability.to_owned(),
                args_json.to_owned(),
                key.map(str::to_owned),
                context.map(str::to_owned),
            )
            .map_err(core_err_to_cli)
    }

    /// Submits a statically typed root Intent via `sw-client-core`, taking the capability name
    /// from [`sw_intent_types::TypedIntent::CAPABILITY`].
    pub fn submit_typed<T: sw_intent_types::TypedIntent>(
        &self,
        args: &T,
        key: Option<&str>,
        context: Option<&str>,
    ) -> CliResult<Submission> {
        if let Some(k) = key
            && !is_valid_intent_key(k)
        {
            return Err(CliError::new(
                "SW_INTENT_KEY",
                "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit",
            ));
        }
        self.core()?
            .submit_typed_in_context(args, key.map(str::to_owned), context.map(str::to_owned))
            .map_err(core_err_to_cli)
    }

    /// Reads an Operation using `sw-client-core`'s conservative F205 hydrator
    /// (`core.operation(id)`): bounded 4 MiB server-side hydration plus evidence fallback
    /// that checks coverage, omissions, chunk contiguity, and envelope collisions, leaving
    /// unresolved or partial `output_artifact` pointers intact.
    pub fn hydrated_operation(&self, id: &str) -> CliResult<OperationRecord> {
        self.core()?
            .operation(id.to_owned())
            .map_err(core_err_to_cli)
    }

    /// Reads an Operation record without requesting output hydration.
    pub fn operation_raw(&self, id: &str) -> CliResult<OperationRecord> {
        self.core()?
            .operation_raw(id.to_owned())
            .map_err(core_err_to_cli)
    }

    /// Looks up a persisted Intent by key, reconciling it first when still `sent`.
    pub fn lookup_intent(&self, key: &str) -> CliResult<Option<IntentRecord>> {
        self.core()?.lookup(key.to_owned()).map_err(core_err_to_cli)
    }

    /// Reconciles all persisted `sent` Intents by key at their recorded authority.
    pub fn reconcile_intents(&self) -> CliResult<Vec<ReconcileResult>> {
        self.core()?.reconcile().map_err(core_err_to_cli)
    }

    /// Requests cancellation of an in-flight Operation.
    pub fn cancel_operation(&self, op_id: &str) -> CliResult<CancelStatus> {
        self.core()?
            .cancel(op_id.to_owned())
            .map_err(core_err_to_cli)
    }

    /// Answers a waiting Operation's open interaction attempt.
    pub fn answer_operation(
        &self,
        op_id: &str,
        attempt: &str,
        args_json: &str,
    ) -> CliResult<Submission> {
        self.core()?
            .answer(op_id.to_owned(), attempt.to_owned(), args_json.to_owned())
            .map_err(core_err_to_cli)
    }

    /// Reverses a settled Operation through its declared compensation.
    pub fn undo_operation(&self, op_id: &str) -> CliResult<Submission> {
        self.core()?.undo(op_id.to_owned()).map_err(core_err_to_cli)
    }

    /// Fails an in-flight Operation, recording its consequence.
    pub fn abandon_operation(&self, op_id: &str, consequence: &str) -> CliResult<Submission> {
        self.core()?
            .abandon(op_id.to_owned(), consequence.to_owned())
            .map_err(core_err_to_cli)
    }

    /// Triggers a recurring Operation to run its next read now.
    pub fn trigger_operation(&self, op_id: &str) -> CliResult<Submission> {
        self.core()?
            .trigger(op_id.to_owned())
            .map_err(core_err_to_cli)
    }
}

/// `machine.exec.v1`'s settled output from `record`, through the canonical hydrator.
///
/// Free-standing so a caller that already holds the record (an `OperationRecord` from
/// [`DaemonClient::hydrated_operation`], or one it read itself) needs no client handle.
pub fn exec_output_of(record: &OperationRecord) -> CliResult<ExecOutput> {
    let body: serde_json::Value = serde_json::from_str(&record.body).map_err(|e| {
        CliError::new(
            "SW_EXEC_OUTPUT_INVALID",
            format!("the Operation record is not JSON: {e}"),
        )
    })?;
    exec_result(&body).map(|(_, output)| output)
}

/// Borrow the structured result and read both streams from an already parsed Operation.
/// The workspace commands receive that body from their submit-and-follow call.
pub fn exec_result(body: &serde_json::Value) -> CliResult<(&serde_json::Value, ExecOutput)> {
    let result = body.get("result").unwrap_or(&serde_json::Value::Null);
    let output = sw_client_core::exec_output::hydrate_exec_output(result, None)
        .map_err(exec_output_err_to_cli)?;
    Ok((result, output))
}

/// Maps a hydrator error to the CLI's refusal, keeping the artifact and field it names.
fn exec_output_err_to_cli(error: ExecOutputError) -> CliError {
    let code = match &error {
        ExecOutputError::UnhydratedBulkStub { .. } => "SW_EXEC_OUTPUT_UNHYDRATED",
        ExecOutputError::HydrationFailed { .. } => "SW_EXEC_OUTPUT_UNREADABLE",
        ExecOutputError::InvalidStreamField { .. }
        | ExecOutputError::InvalidExitStatus { .. }
        | ExecOutputError::ResultNotAnObject { .. } => "SW_EXEC_OUTPUT_INVALID",
    };
    CliError::new(code, error.to_string())
}

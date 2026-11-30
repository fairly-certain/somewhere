//! Durable per-`(context_id, bundle_id, stream_name)` monotonic consumer cursors stored in
//! an auxiliary SQLite table beside the journal (`consumer_cursors`).
//!
//! External observer bundles run inside read-only `bwrap` / `sandbox-exec` boxes with zero
//! local cursor files; they persist contiguous-prefix watermarks (`min(open_seqs) - 1`) here
//! through Bundle Protocol 2's `host.cursor.read` / `host.cursor.ack` callbacks so cursors
//! survive process crashes, `bwrap` read-only rootfs, and `kernel.module.upgrade.v1` hot-swaps.

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_store::{Full, Store, StoreError, Txn};

use crate::context::ContextId;
use crate::error::{Code, KernelError, Refusal};
use crate::id::OperationId;
use crate::kernel::Kernel;
use crate::principal::{CapabilityName, Principal};
use crate::reason;

/// Auxiliary SQLite table holding monotonic per-`(context_id, bundle_id, stream_name)` cursors.
pub(crate) const CONSUMER_CURSORS_TABLE: &str = "consumer_cursors";

/// Maximum length of a bundle or stream identifier stored in `consumer_cursors`.
pub(crate) const MAX_CURSOR_NAME_LEN: usize = 128;

pub(crate) const CONSUMER_CURSORS_DDL: &str = "CREATE TABLE IF NOT EXISTS consumer_cursors (
    context_id TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    stream_name TEXT NOT NULL,
    seq INTEGER NOT NULL,
    cursor TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (context_id, bundle_id, stream_name)
) STRICT;";

/// One durable monotonic consumer cursor persisted by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumerCursor {
    pub context: ContextId,
    pub bundle: String,
    pub stream: String,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub updated_at: Timestamp,
}

/// Ensures the additive `consumer_cursors` table exists on `store`.
pub(crate) fn ensure_consumer_cursors(store: &mut Store) -> Result<(), KernelError> {
    store.ensure_auxiliary(CONSUMER_CURSORS_TABLE, CONSUMER_CURSORS_DDL, |_| Ok(()))?;
    Ok(())
}

fn validate_name(kind: &str, name: &str) -> Result<(), Refusal> {
    if name.trim().is_empty() || name.len() > MAX_CURSOR_NAME_LEN {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_ARGUMENTS_INVALID,
            format!("{kind} must be 1..={MAX_CURSOR_NAME_LEN} non-blank bytes"),
        ));
    }
    Ok(())
}

/// Reads the persisted cursor for `(context, bundle, stream)` if one has been acknowledged.
pub(crate) fn read_conn(
    conn: &Connection,
    context: &ContextId,
    bundle: &str,
    stream: &str,
) -> Result<Option<ConsumerCursor>, StoreError> {
    let row: Option<(i64, Option<String>, String)> = conn
        .query_row(
            "SELECT seq, cursor, updated_at FROM consumer_cursors
             WHERE context_id = ?1 AND bundle_id = ?2 AND stream_name = ?3",
            (context.as_str(), bundle, stream),
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((seq, cursor, updated_at_str)) = row else {
        return Ok(None);
    };
    let updated_at = updated_at_str.parse::<Timestamp>().map_err(|e| {
        StoreError::Statement(rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            Box::new(e),
        ))
    })?;
    Ok(Some(ConsumerCursor {
        context: context.clone(),
        bundle: bundle.to_owned(),
        stream: stream.to_owned(),
        seq: u64::try_from(seq).unwrap_or(0),
        cursor,
        updated_at,
    }))
}

/// Atomically advances the cursor for `(context, bundle, stream)` to `seq`, refusing backward
/// regressions unless `reset` is `true`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ack_tx(
    tx: &mut Txn<'_, Full>,
    context: &ContextId,
    bundle: &str,
    stream: &str,
    seq: u64,
    cursor: Option<String>,
    reset: bool,
    now: Timestamp,
) -> Result<Result<ConsumerCursor, Refusal>, StoreError> {
    if let Err(refusal) =
        validate_name("bundle", bundle).and_then(|()| validate_name("stream", stream))
    {
        return Ok(Err(refusal));
    }
    let existing: Option<i64> = tx
        .query_row(
            "SELECT seq FROM consumer_cursors
             WHERE context_id = ?1 AND bundle_id = ?2 AND stream_name = ?3",
            (context.as_str(), bundle, stream),
            |r| r.get(0),
        )
        .optional()?;
    if let Some(current_i64) = existing {
        let current = u64::try_from(current_i64).unwrap_or(0);
        if seq < current && !reset {
            return Ok(Err(Refusal::new(
                Code::Failed,
                reason::SW_ARGUMENTS_INVALID,
                format!(
                    "consumer cursor for {bundle}/{stream} in context {context} cannot regress from {current} to {seq} without reset=true"
                ),
            )));
        }
    }
    let updated_at = crate::entry::to_millisecond(now);
    let updated_str = crate::entry::print_at(updated_at);
    tx.execute(
        "INSERT INTO consumer_cursors (context_id, bundle_id, stream_name, seq, cursor, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (context_id, bundle_id, stream_name) DO UPDATE SET
            seq = excluded.seq,
            cursor = excluded.cursor,
            updated_at = excluded.updated_at",
        (
            context.as_str(),
            bundle,
            stream,
            crate::log::int(seq),
            cursor.as_deref(),
            updated_str.as_str(),
        ),
    )?;
    Ok(Ok(ConsumerCursor {
        context: context.clone(),
        bundle: bundle.to_owned(),
        stream: stream.to_owned(),
        seq,
        cursor,
        updated_at,
    }))
}

impl Kernel {
    /// Reads the persisted monotonic consumer cursor for `(context, bundle, stream)`.
    pub fn read_consumer_cursor(
        &self,
        context: &ContextId,
        bundle: &str,
        stream: &str,
    ) -> Result<Option<ConsumerCursor>, KernelError> {
        let reader = self.store.reader()?;
        Ok(read_conn(&reader, context, bundle, stream)?)
    }

    /// Atomically advances the durable consumer cursor for `(context, bundle, stream)` to
    /// `seq`, refusing regressions unless `reset` is `true`.
    #[allow(clippy::too_many_arguments)]
    pub fn ack_consumer_cursor(
        &mut self,
        context: &ContextId,
        bundle: &str,
        stream: &str,
        seq: u64,
        cursor: Option<String>,
        reset: bool,
        now: Timestamp,
    ) -> Result<Result<ConsumerCursor, Refusal>, KernelError> {
        Ok(self
            .store
            .full(|tx| ack_tx(tx, context, bundle, stream, seq, cursor, reset, now))?)
    }

    /// Enforces the leaf write-Lease rule before a subprocess `host.invoke` submits an
    /// effectful child capability under `parent`.
    pub fn check_host_invoke_lease(
        &self,
        parent: OperationId,
        capability: &CapabilityName,
        arguments: &Value,
        context: &ContextId,
        principal: &Principal,
    ) -> Result<(), String> {
        crate::pipeline::check_host_invoke_lease(
            &self.core, parent, capability, arguments, context, principal,
        )
    }
}

//! Bundle-change admission over committed and in-transaction live Operations.

use std::collections::BTreeMap;

use crate::entry::Entry;
use crate::id::OperationId;
use crate::intent::Intent;
use crate::kernel::{Abort, Core};
use crate::operation::Operation;

/// Validates a bundle-change Intent against committed records overlaid with any uncommitted
/// live Operations staged earlier in the same transaction (for example earlier items in a
/// `submit_batch` group-commit transaction). Savepoint-rolled-back items are already truncated
/// from `core.pending`.
pub(super) fn admit(core: &Core, intent: &Intent) -> Result<(), Abort> {
    let mut pending_ops: BTreeMap<OperationId, Operation> = BTreeMap::new();
    for (_, entry) in &core.pending {
        let op_id = entry.operation;
        if pending_ops.contains_key(&op_id) {
            continue;
        }
        let mut journal: Vec<Entry> = core
            .records
            .journal(&op_id)
            .map(<[Entry]>::to_vec)
            .unwrap_or_default();
        journal.extend(
            core.pending
                .iter()
                .filter(|(_, e)| e.operation == op_id)
                .map(|(_, e)| e.clone()),
        );
        if let Ok(record) = crate::operation::fold(&journal) {
            pending_ops.insert(op_id, record);
        }
    }
    crate::bundle::admit(
        &core.modules,
        &core.registry,
        core.records
            .values()
            .filter(|r| !pending_ops.contains_key(&r.id))
            .chain(pending_ops.values()),
        intent,
    )
    .map_err(|r| Abort::Refused(Box::new(r)))
}

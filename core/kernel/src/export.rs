//! The export View (kernel.md, View: "the journal is also the trajectory"): an Operation
//! tree's journal as one value, which the transport's adapters write as an agent trajectory
//! and as OpenTelemetry spans without a second recording. Evaluation, replay and
//! attribution read the same entries a production run wrote.
//!
//! The tree is the root Operation and every child at this authority beneath it, depth first
//! in child order, with all their entries in sequence order and the evidence each result
//! references with its size. It reads only the log: the same tree exports the same value
//! every time and after a restart. A grant's tree carries the reads its run made, recorded on
//! it, so an export counts what the run read.

use std::collections::BTreeMap;

use sw_digest::{Digest, Payload};

use crate::entry::Entry;
use crate::error::{Code, Refusal};
use crate::id::{DaemonId, EvidenceId, OperationId};
use crate::kernel::Core;
use crate::operation::Operation;
use crate::reason;

/// The formats the adapters write.
pub const FORMAT_ATIF: &str = "atif";
pub const FORMAT_OTLP_JSON: &str = "otlp-json";

/// An evidence reference as an export names it: never its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub reference: EvidenceId,
    pub operation: OperationId,
    pub selector: String,
    pub content: Digest<Payload>,
    pub bytes: u64,
}

/// One Operation tree, as its journal holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct Tree {
    /// The authority whose log it is.
    pub daemon: DaemonId,
    /// The root first, then its children at this authority, depth first in child order.
    pub operations: Vec<Operation>,
    /// Every entry of the tree, in sequence order.
    pub entries: Vec<Entry>,
    /// The evidence each Operation's result references.
    pub evidence: BTreeMap<OperationId, Vec<Evidence>>,
}

impl Tree {
    /// The record of the Operation an entry belongs to.
    pub fn operation(&self, id: OperationId) -> Option<&Operation> {
        self.operations.iter().find(|o| o.id == id)
    }

    /// The root Operation.
    pub fn root(&self) -> Option<&Operation> {
        self.operations.first()
    }
}

/// The tree under `id`.
pub(crate) fn tree(core: &Core, id: OperationId) -> Result<Tree, Refusal> {
    let mut operations = Vec::new();
    let mut entries = Vec::new();
    let mut evidence = BTreeMap::new();
    let mut stack = vec![id];
    while let Some(next) = stack.pop() {
        let record = core.operation_of_cow(next).ok_or_else(|| {
            Refusal::new(
                Code::Failed,
                reason::SW_OPERATION_UNKNOWN,
                format!("no Operation {next} in this log"),
            )
            .with_hint("Name the op_ ID a tool result or the operation View gives.")
        })?;
        entries.extend(core.journal_of_cow(next).iter().cloned());
        let refs: Vec<Evidence> = crate::resume::evidence_of(core, record.as_ref())
            .into_iter()
            .map(|r| {
                let bytes = record
                    .result
                    .as_ref()
                    .and_then(|res| res.artifacts.iter().find(|a| a.reference == r.reference))
                    .map_or(0, |a| a.bytes);
                Evidence {
                    reference: r.reference,
                    operation: r.operation,
                    selector: r.selector,
                    content: r.content,
                    bytes,
                }
            })
            .collect();
        if !refs.is_empty() {
            evidence.insert(next, refs);
        }
        // Depth first in child order: the first child is visited next.
        for child in record.children.iter().rev() {
            if let Some(child) = child.id
                && core.has_operation(child)
            {
                stack.push(child);
            }
        }
        operations.push(record.into_owned());
    }
    entries.sort_by_key(|e| e.seq);
    Ok(Tree {
        daemon: core.daemon,
        operations,
        entries,
        evidence,
    })
}

//! The stateless fast path for the family's reads (fast-agent-workspace-plan.md, section
//! 4.4, decision 3): `workspace.read.v1`, `workspace.search.v1`, `workspace.list.v1`,
//! `workspace.outline.v1` and `workspace.capsule.v1` served straight through the machine's workspace calls, outside any
//! Operation, so a read commits nothing to the log. The composition root hands this to the
//! transport, which serves a call here only after the policy's preview of its Decision
//! allows it; anything else goes through an Intent as before.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::Timestamp;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use sw_compute::OperationContext;
use sw_kernel_types::{CapabilityName, DaemonIdentity, EffectError, OperationId};
use sw_verb::{Ran, Unreadable};

use super::{READ_TIMEOUT, capsule, outline, read};
use crate::Instances;
use crate::failure::WorkspaceFailure;

/// The capabilities the fast path serves.
pub const SERVED: [&str; 5] = [
    crate::READ,
    crate::SEARCH,
    crate::LIST,
    crate::OUTLINE,
    crate::CAPSULE,
];

/// What a fast read answered: its output, as the capability's result would carry it, and
/// one sentence for a person.
#[derive(Debug, Clone, PartialEq)]
pub struct FastAnswer {
    pub output: Map<String, Value>,
    pub summary: String,
}

/// The family's reads, served outside any Operation.
#[derive(Clone)]
pub struct FastReads {
    instances: Instances,
    calls: Arc<AtomicU64>,
}

impl std::fmt::Debug for FastReads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FastReads")
            .field("instances", &self.instances.all.len())
            .finish_non_exhaustive()
    }
}

fn decode<T: DeserializeOwned>(arguments: Value) -> Result<T, WorkspaceFailure> {
    serde_json::from_value(arguments).map_err(|e| WorkspaceFailure::Unreadable(Unreadable(e)))
}

fn answered<T: Serialize>(ran: Ran<T>) -> Result<FastAnswer, WorkspaceFailure> {
    match serde_json::to_value(ran.output) {
        Ok(Value::Object(output)) => Ok(FastAnswer {
            output,
            summary: ran.summary,
        }),
        Ok(_) => Err(WorkspaceFailure::Snapshot("an output is an object".into())),
        Err(e) => Err(WorkspaceFailure::Snapshot(e.to_string())),
    }
}

impl FastReads {
    pub(crate) fn new(instances: Instances) -> Self {
        Self {
            instances,
            calls: Arc::default(),
        }
    }

    /// Whether `capability` is one the fast path serves.
    pub fn serves(&self, capability: &str) -> bool {
        SERVED.contains(&capability)
    }

    /// Serves one read for `daemon` at `now`, as the capability's effect would, with
    /// nothing recorded. A machine that is not running is refused with its state, as the
    /// capability is; nothing starts it.
    pub async fn call(
        &self,
        capability: &CapabilityName,
        arguments: Value,
        daemon: DaemonIdentity,
        now: Timestamp,
    ) -> Result<FastAnswer, EffectError> {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        let op = OperationContext::unleased(
            OperationId::from_parts(now, u128::from(n)),
            daemon,
            capability.clone(),
            now.checked_add(READ_TIMEOUT).ok(),
        );
        let instances = &self.instances;
        let answer = match capability.as_str() {
            crate::READ => answered(read::read(instances, &op, decode(arguments)?).await?),
            crate::SEARCH => answered(read::search(instances, &op, decode(arguments)?).await?),
            crate::LIST => answered(read::list(instances, &op, decode(arguments)?).await?),
            crate::OUTLINE => answered(outline::outline(instances, &op, decode(arguments)?).await?),
            crate::CAPSULE => answered(capsule::capsule(instances, &op, decode(arguments)?).await?),
            other => Err(WorkspaceFailure::Arguments(format!(
                "{other} is not served outside an Operation"
            ))),
        };
        answer.map_err(EffectError::from)
    }
}

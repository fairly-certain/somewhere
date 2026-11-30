//! `pool.observe.v1`: the daemon's recurring read that folds the pool View from the
//! Operations, and names each reset due, which the kernel dispatches as the read's background
//! child keyed `pool-reset:<borrow>`. The key makes a repeated reading a no-op: the same
//! reset is the same Operation however often the read runs.

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_kernel_types::{ChildSpec, EffectCall, IntentKey};
use sw_verb::{Described, NoArguments, Plain, Ran, RepeatableRead, Verb};

use crate::failure::PoolFailure;
use crate::output::Observed;
use crate::standing::ResetDue;
use crate::{ADAPTER, Family};

/// How often the read runs when nothing triggers it. A fill, a borrow, a return and a reset
/// each trigger it as they settle.
pub(crate) const INTERVAL: SignedDuration = SignedDuration::from_secs(60);

/// The read takes no arguments: its input is [`NoArguments`], whose decoder accepts anything,
/// because the handler never decoded its arguments before it was typed, and a call that
/// reaches it directly must behave as it did (tests/failures.json, "observe, members it
/// ignores"); its schema's `"additionalProperties": false` is what admission enforces.
pub(crate) struct Observe {
    pub(crate) family: Arc<Family>,
}

impl Verb for Observe {
    const NAME: &'static str = "pool.observe.v1";
    type Input = NoArguments;
    type Output = Observed;
    type Class = RepeatableRead;
    type Failure = PoolFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Fold the pool View from the pools' Operations, each member free, leased, resetting or broken, and submit each reset due.",
            "Never directly: the daemon reads it on its schedule and after each fill, borrow, return and reset; read sw://views/pool.",
        )
        .example(json!({}))
    }

    async fn run(
        &self,
        _args: NoArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Observed>, PoolFailure> {
        let daemon = self.family.daemon()?;
        let ledger = self.family.ledger(daemon).await?;
        let (rows, due) = ledger.rows(&self.family.pools);
        let members = rows.iter().filter(|r| r["kind"] == "member").count();
        let summary = format!(
            "{} pools with {members} members read; {} resets due.",
            self.family.pools.iter().count(),
            due.len()
        );
        let output = Observed {
            source: ADAPTER,
            rows,
            resets: due,
        };
        Ok(Ran::new(output, json!({}), summary))
    }
}

/// The key of the reset that follows `borrow`.
pub(crate) fn reset_key(borrow: &str) -> String {
    format!("pool-reset:{borrow}")
}

/// The resets a read's result names, each the read's background child.
pub(crate) fn resets(output: &Map<String, Value>) -> Vec<ChildSpec> {
    output
        .get("resets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|due| serde_json::from_value::<ResetDue>(due.clone()).ok())
        .filter_map(|due| {
            Some(ChildSpec {
                key: Some(IntentKey::new(reset_key(&due.borrow)).ok()?),
                capability: sw_kernel_types::CapabilityName::new(crate::RESET).ok()?,
                arguments: json!({
                    "pool": due.pool,
                    "member": due.member,
                    "instance": due.instance,
                    "checkpoint": due.checkpoint,
                    "borrow": due.borrow,
                    "run": due.run,
                }),
                background: true,
                after: Vec::new(),
                authority: None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_reset_due_is_a_background_child_keyed_by_its_borrow() {
        let output = json!({"resets": [{"pool": "eval", "member": "docker/eval-1", "instance": "docker", "checkpoint": "op_seal", "borrow": "op_b1", "run": "agent:claude/r"}]});
        let children = resets(output.as_object().expect("an object"));
        assert_eq!(children.len(), 1);
        assert_eq!(
            children[0].key.as_ref().map(IntentKey::as_str),
            Some("pool-reset:op_b1")
        );
        assert!(children[0].background);
        assert_eq!(children[0].arguments["checkpoint"], "op_seal");
    }
}

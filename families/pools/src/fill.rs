//! `pool.fill.v1`: makes the members a pool lacks from its source, each with a clean
//! checkpoint of its own.
//!
//! Its children, one after another: `pool.fill.read.v1`, which names the members missing;
//! one `machine.fork.v1` of the source into all of them, from the pool's seal when it names
//! one; then for each copy a `machine.stop.v1`, a `machine.checkpoint.v1`, the member's clean
//! checkpoint, and a `machine.start.v1`. A copy's own seal is what its reset reverts it to: a
//! revert takes only a seal of the machine it reverts (D1).

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_kernel_types::{ChildOutcome, Dispatched, EffectCall, Planned};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, RepeatableRead, Verb};

use crate::failure::PoolFailure;
use crate::output::{FillRead, Filled, Made};
use crate::standing::Member;
use crate::{Family, child, rows_of, succeeded};

/// Its Rust name is part of a refusal a client reads: serde names the struct when the
/// arguments are a sequence of the wrong length ("expected struct PoolArguments with ..."),
/// and that text is the SW_INTENT_ARGUMENTS message. Renaming it changes the message
/// (tests/failures.json).
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct PoolArguments {
    #[schemars(length(min = 1))]
    pool: String,
}

/// A member the pool lacks: its bare name, which the fork takes, and its machine as the
/// machines View will name it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Missing {
    pub(crate) name: String,
    pub(crate) machine: String,
}

/// What the read finds, which the fill's plan reads from its output under `fill`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Found {
    pub(crate) pool: String,
    pub(crate) instance: String,
    pub(crate) source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) checkpoint: Option<String>,
    pub(crate) members: usize,
    pub(crate) missing: Vec<Missing>,
}

impl Found {
    fn of(output: &Map<String, Value>) -> Option<Self> {
        serde_json::from_value(output.get("fill")?.clone()).ok()
    }
}

/// `pool.fill.read.v1`.
pub(crate) struct Read {
    pub(crate) family: Arc<Family>,
}

impl Verb for Read {
    const NAME: &'static str = "pool.fill.read.v1";
    type Input = PoolArguments;
    type Output = FillRead;
    type Class = RepeatableRead;
    type Failure = PoolFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Read which members a pool lacks and the names they take: the first child of pool.fill.v1.",
            "Never directly: pool.fill.v1 runs it.",
        )
        .example(json!({"pool": "eval"}))
        .arguments(&[("pool", "The pool's name.")])
    }

    async fn run(
        &self,
        args: PoolArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<FillRead>, PoolFailure> {
        let pool = self.family.pool(&args.pool)?.clone();
        let daemon = self.family.daemon()?;
        let members = self.family.ledger(daemon).await?.members(&pool.name);
        let listed: Vec<String> = rows_of(daemon, "machines")
            .await?
            .unwrap_or_default()
            .iter()
            .filter_map(|row| {
                row.get("machine")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect();
        let wanted = usize::try_from(pool.size)
            .unwrap_or(0)
            .saturating_sub(members.len());
        let mut missing = Vec::new();
        for n in 1..=crate::MAX_SIZE * 8 {
            if missing.len() >= wanted {
                break;
            }
            let name = format!("{}-{n}", pool.name);
            let machine = self.family.qualified(&pool.instance, &name);
            let taken = members.iter().any(|m| m.machine == machine) || listed.contains(&machine);
            if !taken {
                missing.push(Missing { name, machine });
            }
        }
        let found = Found {
            pool: pool.name.clone(),
            instance: pool.instance.clone(),
            source: pool.source.clone(),
            checkpoint: pool.checkpoint.clone(),
            members: members.len(),
            missing,
        };
        let summary = format!(
            "{} holds {} of {} members; {} to make.",
            found.pool,
            found.members,
            pool.size,
            found.missing.len()
        );
        let native = json!({"pool": found.pool});
        Ok(Ran::new(FillRead { fill: found }, native, summary))
    }
}

fn on(machine: &str, instance: &str) -> Value {
    json!({"machine": machine, "instance": instance})
}

/// The fill's children so far.
pub(crate) fn plan(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let Ok(args) = serde_json::from_value::<PoolArguments>(arguments.clone()) else {
        return Planned::default();
    };
    let mut children = vec![child("read", crate::FILL_READ, json!({"pool": args.pool}))];
    let found = succeeded(dispatched, "read").and_then(|d| Found::of(&d.output));
    if let Some(found) = found.filter(|f| !f.missing.is_empty()) {
        let mut fork = json!({
            "machine": found.source,
            "instance": found.instance,
            "copies": found.missing.iter().map(|m| m.name.clone()).collect::<Vec<_>>(),
        });
        if let Some(checkpoint) = &found.checkpoint {
            fork["checkpoint"] = json!(checkpoint);
        }
        children.push(child("fork", crate::FORK, fork));
        let mut ready = succeeded(dispatched, "fork").is_some();
        for copy in &found.missing {
            if !ready {
                break;
            }
            let stop = format!("stop-{}", copy.name);
            let seal = format!("seal-{}", copy.name);
            let start = format!("start-{}", copy.name);
            children.push(child(
                &stop,
                crate::STOP,
                on(&copy.machine, &found.instance),
            ));
            if succeeded(dispatched, &stop).is_none() {
                break;
            }
            children.push(child(
                &seal,
                crate::CHECKPOINT,
                on(&copy.machine, &found.instance),
            ));
            if succeeded(dispatched, &seal).is_none() {
                break;
            }
            children.push(child(
                &start,
                crate::START,
                on(&copy.machine, &found.instance),
            ));
            ready = succeeded(dispatched, &start).is_some();
        }
    }
    children.into_iter().flatten().collect::<Vec<_>>().into()
}

fn outcome<'a>(children: &'a [ChildOutcome], key: &str) -> Option<&'a ChildOutcome> {
    children.iter().find(|c| c.key.as_str() == key)
}

/// The fill's own effect: the members it made, each with its clean checkpoint.
pub(crate) struct Compose;

impl Verb for Compose {
    const NAME: &'static str = "pool.fill.v1";
    type Input = PoolArguments;
    type Output = Filled;
    type Class = IdempotentWrite;
    type Failure = PoolFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Make the members a pool lacks: fork the pool's source into each, then seal each member's own clean checkpoint and start it.",
            "A pool was configured or grown in pools.yaml, or a broken member was deleted, and the pool View shows fewer members than its size.",
        )
        .prerequisite("a stopped source, or a seal of it", Some("The pool's source machine is stopped, or pools.yaml names a seal of it as the pool's checkpoint."))
        .example(json!({"pool": "eval"}))
        .arguments(&[("pool", "The pool's name in pools.yaml, such as eval.")])
    }

    async fn run(
        &self,
        args: PoolArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Filled>, PoolFailure> {
        let found = outcome(call.children, "read")
            .and_then(|c| Found::of(&c.output))
            .ok_or_else(|| PoolFailure::FillReadNoPool {
                pool: args.pool.clone(),
            })?;
        let members: Vec<Member> = found
            .missing
            .iter()
            .filter_map(|copy| {
                let seal = outcome(call.children, &format!("seal-{}", copy.name))?;
                Some(Member {
                    pool: found.pool.clone(),
                    machine: copy.machine.clone(),
                    instance: found.instance.clone(),
                    checkpoint: seal.operation.to_string(),
                })
            })
            .collect();
        let summary = if members.is_empty() {
            format!("{} already holds every member it keeps.", found.pool)
        } else {
            format!(
                "{} made {}, each running from a clean checkpoint of its own.",
                found.pool,
                members
                    .iter()
                    .map(|m| m.machine.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        let made = members.len();
        let fill = Made {
            pool: found.pool,
            members,
            made,
        };
        let native = json!({"children": call.children.len()});
        Ok(Ran::new(Filled { fill }, native, summary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_kernel_types::{IntentKey, TerminalKind};

    fn settled(key: &str, output: Value) -> Dispatched {
        let mut d = Dispatched::new(
            IntentKey::new(key).expect("a key"),
            Some(TerminalKind::Succeeded),
        );
        d.output = output.as_object().cloned().unwrap_or_default();
        d
    }

    fn keys(planned: &Planned) -> Vec<&str> {
        planned
            .children
            .iter()
            .filter_map(|c| c.key.as_ref().map(IntentKey::as_str))
            .collect()
    }

    #[test]
    fn a_fill_forks_then_stops_seals_and_starts_each_copy_in_turn() {
        let args = json!({"pool": "eval"});
        assert_eq!(keys(&plan(&args, &[])), ["read"]);
        let read = settled(
            "read",
            json!({"fill": {"pool": "eval", "instance": "docker", "source": "docker/seed", "members": 0, "missing": [
                {"name": "eval-1", "machine": "docker/eval-1"}, {"name": "eval-2", "machine": "docker/eval-2"}]}}),
        );
        let planned = plan(&args, std::slice::from_ref(&read));
        assert_eq!(keys(&planned), ["read", "fork"]);
        assert_eq!(
            planned.children[1].arguments["copies"],
            json!(["eval-1", "eval-2"])
        );
        assert!(planned.children[1].arguments.get("checkpoint").is_none());
        let mut done = vec![read, settled("fork", json!({}))];
        assert_eq!(keys(&plan(&args, &done)), ["read", "fork", "stop-eval-1"]);
        for key in [
            "stop-eval-1",
            "seal-eval-1",
            "start-eval-1",
            "stop-eval-2",
            "seal-eval-2",
        ] {
            done.push(settled(key, json!({})));
        }
        assert_eq!(
            keys(&plan(&args, &done)),
            [
                "read",
                "fork",
                "stop-eval-1",
                "seal-eval-1",
                "start-eval-1",
                "stop-eval-2",
                "seal-eval-2",
                "start-eval-2"
            ]
        );
    }

    #[test]
    fn a_full_pool_makes_nothing() {
        let args = json!({"pool": "eval"});
        let read = settled(
            "read",
            json!({"fill": {"pool": "eval", "instance": "docker", "source": "docker/seed", "members": 2, "missing": []}}),
        );
        assert_eq!(keys(&plan(&args, &[read])), ["read"]);
    }
}

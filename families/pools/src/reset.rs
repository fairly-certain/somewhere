//! `pool.reset.v1`: a member put back as the pool lends it, after a borrow settled.
//!
//! A composite that holds no Lease on the member, as a revert holds none, since its children
//! take the member's sub-Lease each in turn. Its children: `pool.grants.read.v1`, which reads
//! every grant in force for the member from the `access` View; one `access.revoke.v1` for
//! each, so the broker refuses the member's next request; then `machine.revert.v1` to the
//! member's clean checkpoint, started. The revoke comes first: a member reverted keeps its
//! channel, so it keeps its grants until they are revoked (D2). A child that fails fails the
//! reset, and the member stays broken.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};
use sw_kernel_types::{ChildOutcome, Dispatched, EffectCall, Planned};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, RepeatableRead, Verb};

use crate::failure::PoolFailure;
use crate::output::{Granted, GrantsRead, Reset, ResetDone};
use crate::{Family, child, rows_of, succeeded};

/// Its Rust name is part of a refusal a client reads: serde names the struct when the
/// arguments are a sequence of the wrong length ("expected struct GrantsArguments with ..."),
/// and that text is the SW_INTENT_ARGUMENTS message. Renaming it changes the message
/// (tests/failures.json).
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantsArguments {
    #[schemars(length(min = 1))]
    machine: String,
}

/// `pool.grants.read.v1`.
pub(crate) struct Grants {
    pub(crate) family: Arc<Family>,
}

/// The destinations the `access` View's rows grant `machine` now.
pub(crate) fn granted(rows: &[Value], machine: &str) -> Vec<String> {
    let principal = format!("machine:{machine}");
    let mut destinations: Vec<String> = rows
        .iter()
        .filter(|r| r.get("kind").and_then(Value::as_str) == Some("grant"))
        .filter(|r| r.get("principal").and_then(Value::as_str) == Some(principal.as_str()))
        .filter(|r| r.get("state").and_then(Value::as_str) == Some("active"))
        .filter_map(|r| {
            r.get("destination")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    destinations.sort();
    destinations.dedup();
    destinations
}

impl Verb for Grants {
    const NAME: &'static str = "pool.grants.read.v1";
    type Input = GrantsArguments;
    type Output = GrantsRead;
    type Class = RepeatableRead;
    type Failure = PoolFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Read the grants in force for a machine from the access View: the first child of pool.reset.v1.",
            "Never directly: pool.reset.v1 runs it.",
        )
        .example(json!({"machine": "docker/eval-1"}))
        .arguments(&[("machine", "The machine, as the machines View names it.")])
    }

    async fn run(
        &self,
        args: GrantsArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<GrantsRead>, PoolFailure> {
        let daemon = self.family.daemon()?;
        let rows = rows_of(daemon, "access").await?.unwrap_or_default();
        let destinations = granted(&rows, &args.machine);
        let summary = if destinations.is_empty() {
            format!("{} holds no grant.", args.machine)
        } else {
            format!(
                "{} holds grants of {}.",
                args.machine,
                destinations.join(", ")
            )
        };
        let native = json!({"machine": args.machine});
        let grants = Granted {
            machine: args.machine,
            destinations,
        };
        Ok(Ran::new(GrantsRead { grants }, native, summary))
    }
}

/// Its Rust name is part of a refusal a client reads: serde names the struct when the
/// arguments are a sequence of the wrong length ("expected struct ResetArguments with ..."),
/// and that text is the SW_INTENT_ARGUMENTS message. Renaming it changes the message
/// (tests/failures.json).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ResetArguments {
    pool: String,
    member: String,
    instance: String,
    checkpoint: String,
    borrow: String,
    // Optional, and a string when given: null is refused at admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    run: Option<String>,
}

fn destinations(dispatched: &[Dispatched]) -> Option<Vec<String>> {
    let grants = succeeded(dispatched, "grants")?;
    Some(
        grants
            .output
            .get("grants")
            .and_then(|g| g.get("destinations"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|d| d.as_str().map(str::to_owned))
            .collect(),
    )
}

/// The revokes a reset dispatches for the grants its read found. The planted bug dispatches
/// none, so the next run reaches the last run's destinations.
fn revokes(found: &[String]) -> &[String] {
    if cfg!(feature = "planted") {
        &[]
    } else {
        found
    }
}

/// The reset's children so far.
pub(crate) fn plan(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let Ok(args) = serde_json::from_value::<ResetArguments>(arguments.clone()) else {
        return Planned::default();
    };
    let mut children = vec![child(
        "grants",
        crate::GRANTS,
        json!({"machine": args.member}),
    )];
    if let Some(found) = destinations(dispatched) {
        let mut revoked = true;
        for destination in revokes(&found) {
            let key = format!("revoke-{destination}");
            children.push(child(
                &key,
                crate::REVOKE,
                json!({"machine": args.member, "destination": destination}),
            ));
            revoked &= succeeded(dispatched, &key).is_some();
        }
        if revoked {
            children.push(child(
                "revert",
                crate::REVERT,
                json!({"machine": args.member, "instance": args.instance, "checkpoint": args.checkpoint, "start": true}),
            ));
        }
    }
    children.into_iter().flatten().collect::<Vec<_>>().into()
}

fn outcome<'a>(children: &'a [ChildOutcome], key: &str) -> Option<&'a ChildOutcome> {
    children.iter().find(|c| c.key.as_str() == key)
}

/// The reset's own effect.
pub(crate) struct Compose;

impl Verb for Compose {
    const NAME: &'static str = "pool.reset.v1";
    type Input = ResetArguments;
    type Output = ResetDone;
    type Class = IdempotentWrite;
    type Failure = PoolFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Put a member back after a borrow: revoke every grant it holds, then revert it to its clean checkpoint and start it.",
            "Never directly: the pool's recurring read submits it, keyed by the borrow it follows.",
        )
        .example(
            json!({"pool": "eval", "member": "docker/eval-1", "instance": "docker", "checkpoint": "op_01JBQB3C4D5E6F7G8H9J0K1M2N", "borrow": "op_01JBQB3C4D5E6F7G8H9J0K1M2P"}),
        )
        .arguments(&[
            ("pool", "The pool."),
            ("member", "The member, as the machines View names it."),
            ("instance", "The member's instance."),
            ("checkpoint", "The member's clean checkpoint."),
            ("borrow", "The borrow the reset follows."),
            ("run", "The run that borrowed it."),
        ])
    }

    async fn run(
        &self,
        args: ResetArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ResetDone>, PoolFailure> {
        let revoked: Vec<String> = call
            .children
            .iter()
            .filter_map(|c| c.key.as_str().strip_prefix("revoke-").map(str::to_owned))
            .collect();
        let revert = outcome(call.children, "revert");
        let reverted = revert.is_some();
        let grants = if revoked.is_empty() {
            "it held no grant".to_owned()
        } else {
            format!("its grants of {} are revoked", revoked.join(", "))
        };
        let summary = format!(
            "{} is back at its clean checkpoint {} and running, and {grants}; {} lends it again.",
            args.member, args.checkpoint, args.pool
        );
        let output = ResetDone {
            // The revert's own result, which names the capture the member runs from again.
            revert: revert.and_then(|c| c.output.get("revert")).cloned(),
            reset: Reset {
                pool: args.pool,
                member: args.member,
                borrow: args.borrow,
                run: args.run,
                checkpoint: args.checkpoint,
                revoked,
                reverted,
            },
        };
        let native = json!({"children": call.children.len()});
        Ok(Ran::new(output, native, summary))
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
    fn the_access_view_names_only_the_members_grants_in_force() {
        let rows = vec![
            json!({"kind": "grant", "principal": "machine:docker/eval-1", "destination": "gitlab", "state": "active"}),
            json!({"kind": "grant", "principal": "machine:docker/eval-1", "destination": "model", "state": "revoked"}),
            json!({"kind": "grant", "principal": "machine:docker/eval-2", "destination": "tracker", "state": "active"}),
            json!({"kind": "usage", "principal": "machine:docker/eval-1", "destination": "proget"}),
        ];
        assert_eq!(granted(&rows, "docker/eval-1"), ["gitlab"]);
    }

    #[test]
    fn a_reset_revokes_every_grant_before_it_reverts() {
        let args = json!({"pool": "eval", "member": "docker/eval-1", "instance": "docker", "checkpoint": "op_seal", "borrow": "op_b"});
        assert_eq!(keys(&plan(&args, &[])), ["grants"]);
        let grants = settled(
            "grants",
            json!({"grants": {"destinations": ["gitlab", "model"]}}),
        );
        let planned = plan(&args, std::slice::from_ref(&grants));
        if cfg!(feature = "planted") {
            // The planted bug reverts with the grants still in force.
            assert_eq!(keys(&planned), ["grants", "revert"]);
            return;
        }
        assert_eq!(keys(&planned), ["grants", "revoke-gitlab", "revoke-model"]);
        let one = settled("revoke-gitlab", json!({}));
        assert_eq!(
            keys(&plan(&args, &[grants.clone(), one.clone()])),
            ["grants", "revoke-gitlab", "revoke-model"],
            "the revert waits for every revoke"
        );
        let planned = plan(&args, &[grants, one, settled("revoke-model", json!({}))]);
        assert_eq!(
            keys(&planned),
            ["grants", "revoke-gitlab", "revoke-model", "revert"]
        );
        assert_eq!(planned.children[3].arguments["checkpoint"], "op_seal");
        assert_eq!(planned.children[3].arguments["start"], true);
        let none = settled("grants", json!({"grants": {"destinations": []}}));
        assert_eq!(keys(&plan(&args, &[none])), ["grants", "revert"]);
    }
}

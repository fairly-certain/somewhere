//! `pool.borrow.v1` and `pool.return.v1`.
//!
//! A borrow holds the member's exclusive sub-Lease under the machine's owner Lease, the
//! environment owner Lease, from its admission until it settles. Its first run refuses a
//! member that is not free; otherwise it lends the member and waits on the return's
//! settlement subject (`capability:pool.return.v1:<borrow>:settled`), or [`LOOK_AGAIN`] at
//! most. Each wake runs it again, which renews its Lease, and settles once a return of it
//! succeeded. A borrow ends in one of three ways, each of which settles it and lets its
//! Lease go:
//!
//! - the run, or a person, returns it with `pool.return.v1`;
//! - the run's delegation ends: the kernel fails every Operation that still waits under the
//!   run, with no client connected and nothing waiting on the Lease;
//! - a person cancels it.
//!
//! Lease expiry alone never returns a member: a Lease is fenced on expiry only when something
//! waits for it, and the borrow renews its own long before it expires.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::json;
use sw_kernel_types::{Await, EffectCall, InteractionReply, WaitSubject};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Answer, Asks, Described, IdempotentWrite, Interactive, Plain, Ran, Verb};

use crate::Family;
use crate::failure::PoolFailure;
use crate::output::{BorrowEnded, Borrowed, ReturnDone, Returned};
use crate::standing::{Member, MemberAt};

/// The longest a lent borrow waits before it runs again and renews its 30-minute Lease.
pub(crate) const LOOK_AGAIN: SignedDuration = SignedDuration::from_mins(20);

/// Its Rust name is part of a refusal a client reads: serde names the struct when the
/// arguments are a sequence of the wrong length ("expected struct BorrowArguments with ..."),
/// and that text is the SW_INTENT_ARGUMENTS message. Renaming it changes the message
/// (tests/failures.json).
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct BorrowArguments {
    #[schemars(length(min = 1))]
    pool: String,
    #[schemars(length(min = 1))]
    member: String,
}

/// `pool.borrow.v1`.
pub(crate) struct Borrow {
    pub(crate) family: Arc<Family>,
}

fn borrowed(member: &Member, run: &str, returned: &str, by: &str) -> Ran<BorrowEnded> {
    let native = json!({"member": member.machine, "return": returned});
    let summary = format!(
        "{} is back in {}: {by} returned it, and the pool resets it to its clean checkpoint before it lends it again.",
        member.machine, member.pool
    );
    let borrow = Borrowed {
        pool: member.pool.clone(),
        member: member.machine.clone(),
        run: run.to_owned(),
        returned_by: returned.to_owned(),
    };
    Ran::new(BorrowEnded { borrow }, native, summary)
}

impl Verb for Borrow {
    const NAME: &'static str = "pool.borrow.v1";
    type Input = BorrowArguments;
    type Output = BorrowEnded;
    type Class = IdempotentWrite;
    type Failure = PoolFailure;
    type Mode = Asks;

    fn describe() -> Described {
        Described::new(
            "Borrow a warm machine from a pool for a delegated agent run: the run holds the member alone until it returns it or its delegation ends, and the pool then resets it to its clean checkpoint with every grant revoked.",
            "An agent run needs a clean, running machine now: read sw://views/pool for a member whose state is free, and borrow it under the run's delegation. The Operation stays waiting while the member is lent.",
        )
        .avoid_when("The work needs a machine of its own for longer than the run: make one with machine.create.v1 or machine.fork.v1.")
        .prerequisite("a filled pool", Some("pools.yaml beside config.toml configures the pool, and pool.fill.v1 made its members; sw://views/pool shows each member's state."))
        .example(json!({"pool": "eval", "member": "docker/eval-1"}))
        .arguments(&[
            ("pool", "The pool's name in pools.yaml, such as eval."),
            (
                "member",
                "The member, as the pool View names it, such as docker/eval-1.",
            ),
        ])
    }

    /// A caller outside the kernel's driver is answered only once the member is back: a
    /// borrow waits while it lends its member, which only the driver runs.
    async fn run(
        &self,
        args: BorrowArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<BorrowEnded>, PoolFailure> {
        match self.step(args, call, None).await? {
            Answer::Done(ran) => Ok(ran),
            _ => Err(PoolFailure::OnlyTheDriver),
        }
    }
}

impl Interactive for Borrow {
    async fn step(
        &self,
        args: BorrowArguments,
        call: EffectCall<'_>,
        _latest: Option<&InteractionReply>,
    ) -> Result<Answer<BorrowEnded>, PoolFailure> {
        let pool = self.family.pool(&args.pool)?.clone();
        let daemon = self.family.daemon()?;
        let ledger = self.family.ledger(daemon).await?;
        let me = call.attempt.operation.to_string();
        let qualified = self.family.qualified(&pool.instance, &args.member);
        let member = ledger
            .member(&pool.name, &args.member)
            .or_else(|| ledger.member(&pool.name, &qualified))
            .ok_or_else(|| {
                let members = ledger
                    .members(&pool.name)
                    .into_iter()
                    .map(|m| m.machine)
                    .collect::<Vec<_>>();
                PoolFailure::NotAMember {
                    member: args.member.clone(),
                    pool: pool.name.clone(),
                    members: if members.is_empty() {
                        "none until pool.fill.v1 makes them".to_owned()
                    } else {
                        members.join(", ")
                    },
                }
            })?;
        let borrower = ledger
            .borrows
            .iter()
            .find(|b| b.id == me)
            .map_or_else(String::new, |b| b.principal.clone());
        if let Some(returned) = ledger.returned(&me) {
            return Ok(Answer::Done(borrowed(
                &member,
                &borrower,
                &returned.id,
                &returned.principal,
            )));
        }
        match ledger.at(&member, Some(&me)) {
            MemberAt::Free => {}
            MemberAt::Leased { borrow, run, .. } => {
                return Err(PoolFailure::Leased {
                    machine: member.machine,
                    run,
                    borrow,
                });
            }
            MemberAt::Resetting { borrow, .. } => {
                return Err(PoolFailure::Resetting {
                    machine: member.machine,
                    borrow,
                });
            }
            MemberAt::Broken { reset, reason, .. } => {
                return Err(PoolFailure::Broken {
                    machine: member.machine,
                    reset,
                    why: reason,
                    pool: pool.name,
                });
            }
        }
        let now = daemon.now();
        let mut until = now.checked_add(LOOK_AGAIN).unwrap_or(now);
        // A run's delegation that ended ends its borrow, even one that was running, not
        // waiting, when the kernel ended what waited under the run: the kernel fails only
        // what waits.
        let delegation = daemon
            .operation(call.attempt.operation)
            .await
            .ok()
            .flatten()
            .and_then(|op| op.delegation);
        if let Some(delegation) = delegation {
            let holds = daemon
                .grant_holds(delegation.granted_by)
                .await
                .map(|holds| holds && now < delegation.expires);
            if !matches!(holds, Ok(true)) {
                return Err(PoolFailure::DelegationEnded {
                    revoked: holds.is_err() || now < delegation.expires,
                    borrower,
                    machine: member.machine,
                    pool: pool.name,
                });
            }
            until = until.min(delegation.expires);
        }
        let on = format!("capability:{}:{me}:settled", crate::RETURN)
            .parse::<WaitSubject>()
            .unwrap_or(WaitSubject::Time(until));
        Ok(Answer::Await(Await {
            on,
            until,
            purpose: Some(format!(
                "{} is lent to {borrower} until pool.return.v1 returns it or the run's delegation ends",
                member.machine
            )),
        }))
    }
}

/// Its Rust name is part of a refusal a client reads: serde names the struct when the
/// arguments are a sequence of the wrong length ("expected struct ReturnArguments with ..."),
/// and that text is the SW_INTENT_ARGUMENTS message. Renaming it changes the message
/// (tests/failures.json).
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct ReturnArguments {
    #[schemars(length(min = 1))]
    borrow: String,
}

/// `pool.return.v1`.
pub(crate) struct Return {
    pub(crate) family: Arc<Family>,
}

impl Verb for Return {
    const NAME: &'static str = "pool.return.v1";
    type Input = ReturnArguments;
    type Output = ReturnDone;
    type Class = IdempotentWrite;
    type Failure = PoolFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Give a borrowed pool member back: its borrow settles, and the pool revokes the member's grants and reverts it to its clean checkpoint before it lends it again.",
            "The run is done with the member it borrowed. A run's delegation that ends returns it too.",
        )
        .prerequisite("a borrow the run made", Some("The pool.borrow.v1 Operation is the run's own and still waits with the member lent; sw://views/pool shows the member leased. A return of another run's borrow is refused."))
        .example(json!({"borrow": "op_01JBQB3C4D5E6F7G8H9J0K1M2N"}))
        .arguments(&[(
            "borrow",
            "The pool.borrow.v1 Operation that lent the member.",
        )])
    }

    async fn run(
        &self,
        args: ReturnArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ReturnDone>, PoolFailure> {
        let daemon = self.family.daemon()?;
        let ledger = self.family.ledger(daemon).await?;
        let borrow = ledger
            .borrows
            .iter()
            .find(|b| b.id == args.borrow)
            .ok_or_else(|| PoolFailure::NotBorrowed {
                borrow: args.borrow.clone(),
            })?;
        let returning = daemon
            .operation(call.attempt.operation)
            .await
            .ok()
            .flatten()
            .map(|op| op.principal.to_string())
            .unwrap_or_default();
        if returning.starts_with("agent:") && returning != borrow.principal {
            return Err(PoolFailure::NotBorrower {
                returning,
                borrow: borrow.id.clone(),
                borrower: borrow.principal.clone(),
            });
        }
        let raw_member = borrow.arguments.get("member").cloned().unwrap_or_default();
        let pool = borrow.arguments.get("pool").cloned().unwrap_or_default();
        let member = match (pool.as_str(), raw_member.as_str()) {
            (Some(pool_name), Some(member_name)) => ledger
                .member(pool_name, member_name)
                .map(|m| serde_json::Value::String(m.machine))
                .unwrap_or(raw_member),
            _ => raw_member,
        };
        let settled = borrow.ended.is_some();
        let summary = if settled {
            format!(
                "{} had already settled; its member is reset or being reset.",
                borrow.id
            )
        } else {
            format!(
                "{} is returned: the borrow settles at the pool's next read, and the member is reset before it is lent again.",
                borrow.id
            )
        };
        let native = json!({"borrow": borrow.id});
        let output = ReturnDone {
            r#return: Returned {
                borrow: borrow.id.clone(),
                pool,
                member,
                run: borrow.principal.clone(),
                settled_before: settled,
            },
        };
        Ok(Ran::new(output, native, summary))
    }
}

//! The fake world the pools family's failures table and class laws run in: stand-ins for the
//! machines and access families' capabilities, which record each call and answer it, the
//! pool they fill, and the policy that approves a person's and a delegated run's work.
#![allow(dead_code, reason = "each test binary uses part of the world")]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use serde_json::{Map, json};
use sw_family_pools::{Pool, Pools};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, LeaseDecl, Mode, Principal, Receipt, SchemaDoc,
};

/// The stand-ins' calls, in order: each one's capability and its arguments.
pub(crate) type Calls = Arc<Mutex<Vec<String>>>;

/// A stand-in for another family's capability: it records each call and answers it, but a
/// revert of the machine `fails` names, which fails.
struct Stub {
    capability: &'static str,
    calls: Calls,
    fails: Option<&'static str>,
}

impl Execute for Stub {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("{} {}", self.capability, call.arguments));
            if self.capability == "machine.revert.v1"
                && self.fails.is_some_and(|m| call.arguments["machine"] == m)
            {
                return Err(EffectError::new(
                    Code::Failed,
                    sw_kernel::Reason::new("SW_STUB_REVERT"),
                    "the stand-in's revert fails",
                ));
            }
            Ok(Receipt {
                provider: "stub".into(),
                native: json!({}),
                output: Map::new(),
                summary: format!("{} ran.", self.capability),
                resource_generation: None,
            })
        })
    }
}

/// A stand-in for another family's capability, as the family's own tests declare it: each
/// machine verb but the fork acts under the machine's owner, waiting its turn. Its calls go
/// to `calls`, and a revert of the machine `fails` names fails.
pub(crate) fn stand_in(
    capability: &'static str,
    calls: &Calls,
    fails: Option<&'static str>,
) -> CapabilityDecl {
    let stub = Arc::new(Stub {
        capability,
        calls: calls.clone(),
        fails,
    });
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(capability).expect("a name"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        Effect::IdempotentWrite(stub),
        "stub",
    );
    if capability != "machine.fork.v1" && !capability.starts_with("access.") {
        decl.leases = vec![
            LeaseDecl::machine(
                Mode::ExclusiveWrite,
                "/machine",
                SignedDuration::from_mins(10),
            )
            .owned()
            .waiting(),
        ];
        decl.resource = Some("/machine".into());
    }
    decl
}

const CEILING: &str = "layer: ceiling\nversion: 1\nstatements:\n  - {id: pool-runs, when: {action: ['pool.borrow.v1', 'pool.return.v1', 'access.grant.v1']}, effect: allow}\n";

/// A person's pool, machine, access and kernel work approved, and a delegated run's pool and
/// access work under the ceiling `pool-runs`.
pub(crate) fn policy() -> Policy {
    let saved = |principal: &str, action: &str| SavedPattern {
        scope: LayerName::User,
        principal: principal.into(),
        action: action.into(),
        resources: vec!["*".into()],

        context: Default::default(),
    };
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::from([(
            "pool-runs".to_owned(),
            Layer::parse("ceilings/pool-runs.yaml", CEILING).expect("the ceiling"),
        )]),
        saved: Saved::new(
            "approvals",
            ["pool.*", "machine.*", "access.*", "kernel.*"]
                .into_iter()
                .map(|a| saved("*@*", a))
                .chain(["pool.*", "access.*"].map(|a| saved("agent:*", a)))
                .collect(),
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("a digest"),
    }
}

/// The pool `eval` of `size` members on `docker`, forked from `seed`.
pub(crate) fn pools(size: u32) -> Pools {
    let pool = Pool {
        name: "eval".into(),
        instance: "docker".into(),
        source: "seed".into(),
        checkpoint: None,
        size,
    };
    Pools::new(vec![pool], &|_| true).expect("the pools")
}

pub(crate) fn person() -> Principal {
    "example@gate".parse().expect("a principal")
}

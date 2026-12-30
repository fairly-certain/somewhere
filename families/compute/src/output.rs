//! What each capability's result carries beside its state. The schemas admission pins name
//! only each member's JSON type, so every member is opaque here and none is required: a
//! typed output that said more would change its digest. Each serialises to the members its
//! handler built by hand before it was typed (the tests below), with no member left out and
//! a null where there was one.

use serde::Serialize;
use sw_verb::schema::{array, object, open};
use sw_verb::schemars::JsonSchema;

use crate::placement::{Apply, Candidate, Ledger, Plan, ReasonCode, Reservation, Target};
use crate::providers::ProviderRow;

/// `providers.observe.v1`'s output: every instance's row of the `providers` View.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Observed {
    #[schemars(schema_with = "array")]
    pub(crate) providers: Vec<ProviderRow>,
}

/// `placement.plan.v1`'s output. A plan too large for its entry keeps the brief members in
/// its result, and the whole plan as its evidence: what each instance was judged, and the
/// apply arguments of the selection, which an agent sends unchanged. `selected` and `apply`
/// are null when nothing fits.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct PlanMade {
    #[schemars(schema_with = "object")]
    pub(crate) read: PlanNote,
    #[schemars(schema_with = "crate::schema::object_or_null")]
    // ast-grep-ignore: no-null-optional-on-wire-output -- contract(openapi): nullable: true when nothing fits
    pub(crate) selected: Option<Target>,
    #[schemars(schema_with = "array")]
    pub(crate) judged: Vec<Judged>,
    #[schemars(schema_with = "crate::schema::object_or_null")]
    // ast-grep-ignore: no-null-optional-on-wire-output -- contract(openapi): nullable: true when nothing fits
    pub(crate) apply: Option<Apply>,
    #[schemars(schema_with = "object")]
    pub(crate) plan: Plan,
}

impl PlanMade {
    /// The output of `plan`, which it records whole.
    pub(crate) fn of(plan: Plan) -> PlanMade {
        PlanMade {
            read: PlanNote {
                kind: "placement-plan",
                source: crate::PROVIDERS_SOURCE,
                status: "checked",
                detail: format!("Plan {}.", plan.plan_digest),
            },
            selected: plan.selected.clone(),
            judged: plan.candidates.iter().map(Judged::of).collect(),
            apply: plan.apply.clone(),
            plan,
        }
    }
}

/// What a plan read: the plan's digest, in the words of a read's note.
#[derive(Debug, Serialize)]
pub(crate) struct PlanNote {
    pub(crate) kind: &'static str,
    pub(crate) source: &'static str,
    pub(crate) status: &'static str,
    pub(crate) detail: String,
}

/// One instance as a plan judged it, briefly.
#[derive(Debug, Serialize)]
pub(crate) struct Judged {
    pub(crate) instance: String,
    pub(crate) accepted: bool,
    pub(crate) available_mib: u64,
    pub(crate) reasons: Vec<ReasonCode>,
}

impl Judged {
    fn of(c: &Candidate) -> Judged {
        Judged {
            instance: c.instance.clone(),
            accepted: c.accepted,
            available_mib: c.available_mib,
            reasons: c.reasons.iter().map(|r| r.code).collect(),
        }
    }
}

/// What an apply or a release records: the placement, whether it was released, and the
/// instance's ledger after it, which the `placements` View folds.
#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct Placed {
    #[schemars(schema_with = "object")]
    pub(crate) placement: Reservation,
    pub(crate) released: bool,
    #[schemars(schema_with = "object")]
    pub(crate) ledger: Ledger,
}

#[cfg(test)]
mod tests {
    //! Each output serialises to the value the handler built by hand before it was typed.
    //! The hand-built side is the handlers' code as it was.
    use std::collections::BTreeMap;

    use serde_json::{Map, Value, json};
    use sw_compute::{Allocation, Constraints, Cost, Isolation, Persistence};

    use super::*;
    use crate::placement::{PoolMember, compose, prefer};
    use crate::providers::{Health, ProviderCapacity};
    use crate::requirements::Requirements;

    fn members<T: Serialize>(output: T) -> Map<String, Value> {
        match serde_json::to_value(output) {
            Ok(Value::Object(map)) => map,
            other => panic!("not an object: {other:?}"),
        }
    }

    fn text(map: &Map<String, Value>) -> String {
        serde_json::to_string(map).expect("text")
    }

    fn row(instance: &str, total: Option<u64>) -> ProviderRow {
        ProviderRow {
            instance: instance.into(),
            kind: "fake".into(),
            primary: false,
            configuration: Some("sha256:00".into()),
            capabilities: vec!["machine.start.v1".into()],
            constraints: Some(Constraints {
                architectures: vec!["arm64".into()],
                isolation: Isolation::Vm,
                persistence: Persistence::Persistent,
                max_memory_mib: Some(16384),
                allocation: Allocation::Allocate,
                hosts: Vec::new(),
                channel: false,
            }),
            health: Health::Ok,
            detail: None,
            resources: 1,
            capacity: ProviderCapacity {
                memory_mib: total.unwrap_or(0),
                known: total.is_some(),
                reserved_mib: 0,
                generation: 0,
            },
            cost: None,
            economics: None,
            data_locality: None,
            host_pressure: None,
            tags: Vec::new(),
            catalog_only: false,
            active: true,
        }
    }

    /// The plan's members as `placement.plan.v1`'s handler inserted them.
    fn plan_by_hand(plan: &Plan) -> Map<String, Value> {
        let mut output = Map::new();
        output.insert(
            "read".into(),
            json!({
                "kind": "placement-plan",
                "source": crate::PROVIDERS_SOURCE,
                "status": "checked",
                "detail": format!("Plan {}.", plan.plan_digest),
            }),
        );
        output.insert("selected".into(), json!(plan.selected));
        output.insert(
            "judged".into(),
            Value::Array(
                plan.candidates
                    .iter()
                    .map(|c| {
                        json!({
                            "instance": c.instance,
                            "accepted": c.accepted,
                            "available_mib": c.available_mib,
                            "reasons": c.reasons.iter().map(|r| r.code).collect::<Vec<_>>(),
                        })
                    })
                    .collect(),
            ),
        );
        output.insert("apply".into(), json!(plan.apply));
        output.insert("plan".into(), serde_json::to_value(plan).expect("a plan"));
        output
    }

    #[test]
    fn each_plan_output_is_the_value_built_by_hand() {
        let mut priced = row("priced", Some(8192));
        priced.cost = Some(Cost {
            per_hour: 0.25,
            currency: "EUR".into(),
        });
        let mut sick = row("sick", Some(8192));
        sick.health = Health::Unavailable;
        sick.detail = Some("No answer.".into());
        let rows = [row("unknown", None), sick, row("fits", Some(4096)), priced];
        let now = "2026-11-08T12:00:00Z".parse().expect("an instant");
        for asked in [
            json!({"memory_mib": 2048}),
            json!({"memory_mib": 2048, "budget_per_hour": 1.0, "architecture": "arm64"}),
            json!({"memory_mib": 65536}),
        ] {
            let requirements = Requirements::read(asked).expect("requirements");
            let plan = compose(
                requirements,
                &rows,
                "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
                &BTreeMap::new(),
                &BTreeMap::new(),
                now,
                7,
            )
            .expect("a plan");
            let member = PoolMember {
                pool: "eval".into(),
                machine: "fake/eval-1".into(),
                instance: "priced".into(),
            };
            for plan in [plan.clone(), prefer(plan, &[member]).expect("a plan")] {
                let hand = plan_by_hand(&plan);
                assert_eq!(text(&members(PlanMade::of(plan))), text(&hand));
            }
        }
    }

    #[test]
    fn each_observe_and_placement_output_is_the_value_built_by_hand() {
        let rows = vec![row("local", Some(4096)), row("spare", None)];
        let mut hand = Map::new();
        hand.insert(
            "providers".into(),
            serde_json::to_value(&rows).expect("rows"),
        );
        assert_eq!(
            text(&members(Observed {
                providers: rows.clone()
            })),
            text(&hand)
        );
        assert_eq!(
            text(&members(Observed {
                providers: Vec::new()
            })),
            text(&Map::from_iter([("providers".to_owned(), json!([]))]))
        );

        let reservation = Reservation::new("op_01JBQ8M7A4C6E8G0J274N6Q8S0", 2048);
        for (released, placements) in [(false, vec![reservation.clone()]), (true, Vec::new())] {
            let ledger = Ledger {
                instance: "local".into(),
                generation: 3,
                reserved_mib: placements.iter().map(|p| p.memory_mib).sum(),
                placements,
                daily_spend_micro_usd: BTreeMap::new(),
            };
            let mut hand = Map::new();
            hand.insert("placement".into(), json!(reservation));
            hand.insert("released".into(), json!(released));
            hand.insert(
                "ledger".into(),
                serde_json::to_value(&ledger).expect("a ledger"),
            );
            let typed = Placed {
                placement: reservation.clone(),
                released,
                ledger,
            };
            assert_eq!(text(&members(typed)), text(&hand));
        }
    }
}

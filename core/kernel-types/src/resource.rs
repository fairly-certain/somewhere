//! The resource Generation fold (rust-r2.md, "The kernel pieces R1 left unbuilt"): the
//! daemon's own record of every resource its capabilities name, folded from its log and from
//! nothing else. A View whose rows name resources ([`ResourceRows`]) feeds it each
//! observation's Generation and state, and a settled write feeds it the Generation its
//! receipt left. The Pin stage reads a target's Generation here, never from a provider, and
//! a caller's `resource_generation` that no longer holds is refused as stale.
//!
//! The fold also knows which resources this daemon has written. A live resource it observed
//! but never wrote is unaccounted work (durability design, "Recover the actual execution"):
//! the empty store's first start lists every live machine that way until a person resolves
//! it, which adoption in R3 does.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Refusal;
use crate::generation::{GenerationMismatch, GenerationValue, Subject};

/// How a View's rows name resources: RFC 6901 pointers to the resource's name, its
/// Generation and its state, and the states in which it does no work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRows {
    /// The resource's name as a capability's arguments name it, such as `/machine`.
    pub name: String,
    pub generation: String,
    pub state: String,
    /// The states a resource rests in; any other state is live.
    pub at_rest: Vec<String>,
}

impl ResourceRows {
    /// The name, Generation and liveness one row states, when it names a resource.
    fn read(&self, row: &Value) -> Option<(String, Option<u64>, bool)> {
        let name = row.pointer(&self.name)?.as_str()?.to_owned();
        let generation = row.pointer(&self.generation).and_then(Value::as_u64);
        let live = row
            .pointer(&self.state)
            .and_then(Value::as_str)
            .is_some_and(|state| !self.at_rest.iter().any(|r| r == state));
        Some((name, generation, live))
    }
}

/// What the daemon holds about one resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourceRecord {
    /// The newest Generation an observation or a settled write recorded.
    pub generation: Option<u64>,
    /// A write of this daemon settled on it.
    pub written: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): written and live are independent: all four pairs are real
    /// The newest observation found it live.
    pub live: bool, // ast-grep-ignore: no-new-state-flag -- ok(flag): written and live are independent: all four pairs are real
}

impl ResourceRecord {
    /// Live work this daemon never started: unaccounted until a person resolves it.
    pub fn unaccounted(&self) -> bool {
        self.live && !self.written
    }
}

/// The fold, by resource name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resources(BTreeMap<String, ResourceRecord>);

impl Resources {
    /// Folds the rows an observation or a write's result returned under `rows`.
    pub fn observe(&mut self, rows: &ResourceRows, values: &[Value]) {
        for value in values {
            if let Some((name, generation, live)) = rows.read(value) {
                let record = self.0.entry(name).or_default();
                if generation.is_some() {
                    record.generation = generation;
                }
                record.live = live;
            }
        }
    }

    /// Folds a settled write's Generation.
    pub fn written(&mut self, name: String, generation: u64) {
        let record = self.0.entry(name).or_default();
        record.generation = Some(generation);
        record.written = true;
    }

    /// Clears `live` on every resource not in `live` (e.g. after a whole View replacement
    /// removed its row from every resource-naming View).
    pub fn reconcile_live(&mut self, live: &BTreeSet<&str>) {
        for (name, record) in &mut self.0 {
            if !live.contains(name.as_str()) {
                record.live = false;
            }
        }
    }

    /// Every resource the fold holds, by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &ResourceRecord)> {
        self.0.iter().map(|(name, record)| (name.as_str(), record))
    }

    pub fn get(&self, name: &str) -> Option<&ResourceRecord> {
        self.0.get(name)
    }

    /// Every resource's Generation the fold holds, by name.
    pub fn generations(&self) -> BTreeMap<String, u64> {
        self.0
            .iter()
            .filter_map(|(name, r)| Some((name.clone(), r.generation?)))
            .collect()
    }

    /// The Generation the fold holds for `name`.
    pub fn generation(&self, name: &str) -> Option<u64> {
        self.get(name)?.generation
    }

    /// Checks a caller's `resource_generation` in `arguments` against the fold's Generation
    /// of `name`: a value the fold no longer holds is `stale-generation` naming both. A
    /// resource the fold has not observed has nothing to be stale against.
    pub fn precondition(&self, name: &str, arguments: &Value) -> Result<(), Refusal> {
        let (Some(claimed), Some(held)) = (
            arguments.get("resource_generation").and_then(Value::as_u64),
            self.generation(name),
        ) else {
            return Ok(());
        };
        if claimed == held {
            return Ok(());
        }
        let mut refusal = Refusal::stale(GenerationMismatch {
            subject: Subject::Resource,
            id: Some(name.to_owned()),
            expected: GenerationValue::Counter(claimed),
            current: Some(GenerationValue::Counter(held)),
        })
        .with_hint(
            "Nothing was changed: read the machines View again and send the call under a new key.",
        );
        refusal.message =
            format!("{name} is at Generation {held}, not the {claimed} this request read");
        Err(refusal)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::error::Code;

    fn rows() -> ResourceRows {
        ResourceRows {
            name: "/machine".into(),
            generation: "/resource/generation".into(),
            state: "/observed".into(),
            at_rest: vec!["stopped".into(), "suspended".into()],
        }
    }

    #[test]
    fn an_observation_and_a_settled_write_move_the_generation_and_the_account() {
        let mut fold = Resources::default();
        fold.observe(
            &rows(),
            &[
                json!({"machine": "firecracker/int-7961", "resource": {"generation": 7}, "observed": "running"}),
                json!({"machine": "firecracker/int-8153", "resource": {"generation": 3}, "observed": "stopped"}),
                json!({"name": "not a machine row"}),
            ],
        );
        let live = fold.get("firecracker/int-7961").copied().unwrap();
        assert_eq!(live.generation, Some(7));
        assert!(live.unaccounted(), "live and never written");
        assert!(!fold.get("firecracker/int-8153").unwrap().unaccounted());
        fold.written("firecracker/int-7961".into(), 8);
        let written = fold.get("firecracker/int-7961").copied().unwrap();
        assert_eq!(written.generation, Some(8));
        assert!(!written.unaccounted(), "this daemon wrote it");
    }

    #[test]
    fn a_resource_generation_the_fold_no_longer_holds_is_stale() {
        let mut fold = Resources::default();
        fold.observe(
            &rows(),
            &[json!({"machine": "fake/int-9313", "resource": {"generation": 14}, "observed": "stopped"})],
        );
        let same = json!({"machine": "fake/int-9313", "resource_generation": 14});
        assert!(fold.precondition("fake/int-9313", &same).is_ok());
        let stale = fold
            .precondition(
                "fake/int-9313",
                &json!({"machine": "fake/int-9313", "resource_generation": 13}),
            )
            .unwrap_err();
        assert_eq!(stale.code, Code::StaleGeneration);
        let mismatch = stale.generation.unwrap();
        assert_eq!(mismatch.subject, Subject::Resource);
        assert_eq!(mismatch.expected, GenerationValue::Counter(13));
        assert_eq!(mismatch.current, Some(GenerationValue::Counter(14)));
        assert!(
            fold.precondition("fake/int-0000", &same).is_ok(),
            "an unobserved resource has nothing to be stale against"
        );
        assert!(
            fold.precondition("fake/int-9313", &json!({"machine": "fake/int-9313"}))
                .is_ok()
        );
    }

    #[test]
    fn reconcile_live_clears_live_only_for_absent_resources() {
        let mut fold = Resources::default();
        fold.observe(
            &rows(),
            &[
                json!({"machine": "fake/int-9402", "resource": {"generation": 1}, "observed": "running"}),
                json!({"machine": "apple/int-9313", "resource": {"generation": 5}, "observed": "running"}),
            ],
        );
        fold.written("apple/int-9313".into(), 6);
        assert!(fold.get("fake/int-9402").unwrap().unaccounted());
        let live = BTreeSet::from(["apple/int-9313"]);
        fold.reconcile_live(&live);
        let gone = fold.get("fake/int-9402").copied().unwrap();
        assert!(!gone.live);
        assert!(!gone.unaccounted());
        assert_eq!(gone.generation, Some(1));
        let kept = fold.get("apple/int-9313").copied().unwrap();
        assert!(kept.live);
        assert!(kept.written);
        assert_eq!(kept.generation, Some(6));
    }
}

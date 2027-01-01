use std::collections::BTreeMap;

use proptest::test_runner::{Config, RngSeed, TestCaseResult, TestRunner};
use serde_json::json;

use super::{ViewMachines, tests::machines};
use crate::registry::MachineNames;

static EMPTY: BTreeMap<String, String> = BTreeMap::new();

fn check_world(rows: &[(&str, &str)]) -> TestCaseResult {
    let fold = machines(
        rows.iter()
            .map(|(instance, bare)| {
                json!({
                    "resource": format!("id-{instance}"),
                    "machine": format!("{instance}/{bare}"),
                    "provider_instance": instance,
                    "fleet": {"provider": "shared"},
                })
            })
            .collect(),
    );
    let names = ViewMachines(Some(&fold), &EMPTY);

    // An exact resource ID selects its own row even when the bare name is shared.
    for (instance, bare) in rows {
        let canonical = format!("{instance}/{bare}");
        proptest::prop_assert_eq!(
            names.unique_machine(&format!("id-{instance}")),
            Ok(canonical),
            "exact id for {}",
            instance
        );
    }

    for bare in ["box", "node", "other", "ghost"] {
        let owners: Vec<String> = rows
            .iter()
            .filter(|(_, row_bare)| *row_bare == bare)
            .map(|(instance, row_bare)| format!("{instance}/{row_bare}"))
            .collect();
        match owners.as_slice() {
            [] => proptest::prop_assert_eq!(
                names.unique_machine(bare),
                Ok(bare.to_owned()),
                "no row for {}",
                bare
            ),
            [owner] => proptest::prop_assert_eq!(
                names.unique_machine(bare),
                Ok(owner.clone()),
                "unique owner for {}",
                bare
            ),
            ambiguous => {
                let result = names.unique_machine(bare);
                proptest::prop_assert!(
                    result.is_err(),
                    "{} must be ambiguous, got {:?}",
                    bare,
                    result
                );
                let message = result.unwrap_err();
                let named = ambiguous
                    .iter()
                    .filter(|owner| message.contains(owner.as_str()))
                    .count();
                proptest::prop_assert!(
                    named >= 2,
                    "ambiguity for {} must list both canonical refs {:?}: {}",
                    bare,
                    ambiguous,
                    message
                );
            }
        }
    }
    Ok(())
}

#[test]
fn unique_machine_resolves_owner_rejects_ambiguity_and_honours_exact_ids() {
    check_world(&[]).unwrap();
    check_world(&[("a", "box"), ("b", "box")]).unwrap();

    let seed = 12_345_678;
    let mut runner = TestRunner::new(Config {
        cases: 1000,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..Config::default()
    });
    let worlds = proptest::collection::vec((0u8..4, 0u8..4), 0..=4);
    runner
        .run(&worlds, |pairs| {
            let mut seen = std::collections::BTreeSet::new();
            let rows: Vec<(&str, &str)> = pairs
                .into_iter()
                .filter_map(|(instance, bare)| {
                    let instance = ["a", "b", "c", "d"][usize::from(instance)];
                    let bare = ["box", "node", "other", "ghost"][usize::from(bare)];
                    seen.insert(instance).then_some((instance, bare))
                })
                .collect();
            check_world(&rows)
        })
        .unwrap_or_else(|e| {
            panic!(
                "seed {seed}, cargo test -p sw-kernel --lib unique_machine_resolves_owner_rejects_ambiguity_and_honours_exact_ids: {e}"
            )
        });
}

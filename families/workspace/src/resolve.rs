//! Resolve a workspace target consistently for admission,
//! the writer Lease, policy and the effect itself. Exact instance IDs win over kinds; an
//! explicit `instance` may pair with its instance's legacy kind qualifier even when that
//! qualifier is another instance's ID; and a kind shared by two instances fails closed.

use std::sync::Arc;

use serde_json::Value;
use sw_kernel_types::{DeriveLease, MachineNames, ResourceAt};

use crate::{Instances, Reach};

/// Why a call does not resolve to one instance.
pub(crate) enum Rejection {
    /// A qualifier contradicts the explicit instance.
    Contradictory(String),
    /// A kind without a matching instance ID names more than one instance.
    Ambiguous(String),
    /// No instance has the ID or kind named.
    Unknown,
}

impl Rejection {
    pub(crate) fn arguments(self) -> Option<String> {
        match self {
            Rejection::Contradictory(message) | Rejection::Ambiguous(message) => Some(message),
            Rejection::Unknown => None,
        }
    }
}

fn exact<'a>(instances: &'a Instances, id: &str) -> Option<&'a Reach> {
    instances.all.iter().find(|r| r.id.as_str() == id)
}

/// The explicit instance selects the provider. A qualifier beside it must
/// name either that instance or its kind. Only a bare request uses the host.
pub(super) fn resolve<'r, 'm>(
    instances: &'r Instances,
    machine: &'m str,
    instance: Option<&str>,
) -> Result<(&'r Reach, &'m str), Rejection> {
    let (qualifier, name) = machine
        .rsplit_once('/')
        .map_or((None, machine), |(q, n)| (Some(q), n));
    let Some(want) = instance.or(qualifier) else {
        let host = instances.host.as_ref().ok_or(Rejection::Unknown)?;
        return exact(instances, host.as_str())
            .map(|r| (r, name))
            .ok_or(Rejection::Unknown);
    };
    let reach = if let Some(r) = exact(instances, want) {
        r
    } else {
        let mut candidates = instances.all.iter().filter(|r| r.kind.as_str() == want);
        let first = candidates.next().ok_or(Rejection::Unknown)?;
        if let Some(second) = candidates.next() {
            let mut ids: Vec<_> = [first, second]
                .into_iter()
                .chain(candidates)
                .map(|r| r.id.as_str())
                .collect();
            ids.sort_unstable();
            return Err(Rejection::Ambiguous(format!(
                "the machine {machine} names the kind {want} shared by {}. Name one instance by ID",
                ids.join(", ")
            )));
        }
        first
    };
    if let Some(q) = qualifier
        && q != reach.id.as_str()
        && q != reach.kind.as_str()
    {
        let kind = reach.kind.as_str();
        return Err(Rejection::Contradictory(format!(
            "the machine {machine} is qualified by {q}, but the instance argument names {want} ({kind}); name the instance once, or name the same one in both"
        )));
    }
    Ok((reach, name))
}

/// The machine spelling used before resolution, for a request whose instance is unknown or
/// contradictory; a resolved request uses its canonical instance name instead.
fn legacy(machine: &str, instance: Option<&str>, names: &dyn MachineNames) -> String {
    let qualified;
    let spelled = match (instance, machine.contains('/')) {
        (Some(instance), false) => {
            qualified = format!("{instance}/{machine}");
            qualified.as_str()
        }
        _ => machine,
    };
    names.machine(spelled)
}

/// Keep the spelling used by a bare workspace before its first poll. A
/// qualifier or explicit instance resolves independently of stale View rows.
fn canonical(
    instances: &Instances,
    machine: &str,
    instance: Option<&str>,
    names: &dyn MachineNames,
) -> Result<Option<String>, Rejection> {
    if machine.trim().is_empty() {
        return Ok(None);
    }
    if instance.is_none() && !machine.contains('/') {
        return Ok(Some(names.machine(machine)));
    }
    let (reach, name) = resolve(instances, machine, instance)?;
    Ok(Some(format!("{}/{name}", reach.id.as_str())))
}

/// Writer Leases on an unreachable instance retain their historical key.
/// Admission rejects a contradictory or ambiguous selector before any effect.
pub(crate) fn machine(
    instances: &Instances,
    machine: &str,
    instance: Option<&str>,
    names: &dyn MachineNames,
) -> Option<String> {
    match canonical(instances, machine, instance, names) {
        Ok(resolved) => resolved,
        Err(Rejection::Ambiguous(_)) => None,
        Err(Rejection::Contradictory(_) | Rejection::Unknown) => {
            Some(legacy(machine, instance, names))
        }
    }
}

/// A Decision on an unreachable target describes the submitted resource.
/// A reachable target uses the same canonical spelling as its writer.
pub(crate) fn decision(
    instances: &Instances,
    arguments: &Value,
    names: &dyn MachineNames,
) -> Option<String> {
    let machine = arguments.get("machine")?.as_str()?;
    let instance = arguments.get("instance").and_then(Value::as_str);
    match canonical(instances, machine, instance, names) {
        Ok(resolved) => resolved,
        Err(Rejection::Unknown) => Some(names.machine(machine)),
        Err(Rejection::Contradictory(_) | Rejection::Ambiguous(_)) => None,
    }
}

pub(crate) fn resource(instances: &Instances) -> ResourceAt {
    let instances = instances.clone();
    ResourceAt::Machine(DeriveLease(Arc::new(move |args, names| {
        decision(&instances, args, names)
    })))
}

#[cfg(test)]
pub(crate) fn instances(named: &[(&str, &str)], host: Option<&str>) -> Instances {
    Instances {
        all: named
            .iter()
            .map(|&(id, kind)| Reach {
                id: sw_compute::InstanceId::new(id).expect("id"),
                kind: sw_compute::ProviderKind::new(kind).expect("kind"),
                checkouts: None,
                fs: None,
                file_transfer: None,
                guest_cas: None,
                prefetch: None,
            })
            .collect(),
        host: host.map(|id| sw_compute::InstanceId::new(id).expect("host")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn found(result: Result<(&Reach, &str), Rejection>) -> Result<(String, String), &'static str> {
        match result {
            Ok((reach, name)) => Ok((reach.id.as_str().to_owned(), name.to_owned())),
            Err(Rejection::Contradictory(_)) => Err("Contradictory"),
            Err(Rejection::Ambiguous(_)) => Err("Ambiguous"),
            Err(Rejection::Unknown) => Err("Unknown"),
        }
    }

    #[test]
    fn explicit_instance_and_its_legacy_kind_choose_the_instance_not_the_sibling() {
        let world = instances(
            &[
                ("boat", "boat"),
                ("boat-android-emu", "boat"),
                ("local", "test"),
            ],
            Some("local"),
        );
        // The qualifier `boat` is both another instance's ID and boat-android-emu's kind.
        let resolved = found(resolve(&world, "boat/dup", Some("boat-android-emu"))).unwrap();
        assert_eq!(resolved, ("boat-android-emu".into(), "dup".into()));
        let canonical = machine(
            &world,
            "boat/dup",
            Some("boat-android-emu"),
            &sw_kernel_types::AsWritten,
        );
        assert_eq!(canonical.as_deref(), Some("boat-android-emu/dup"));
        // A contradictory qualifier is refused, and unknown instances stay unknown.
        assert!(matches!(
            resolve(&world, "local/dup", Some("boat-android-emu")),
            Err(Rejection::Contradictory(_))
        ));
        assert!(matches!(
            resolve(&world, "int-1", Some("nowhere")),
            Err(Rejection::Unknown)
        ));
    }

    #[test]
    fn ambiguous_kind_only_requests_fail_closed() {
        let world = instances(
            &[
                ("fc-a", "firecracker"),
                ("fc-b", "firecracker"),
                ("local", "test"),
            ],
            Some("local"),
        );
        assert!(matches!(
            resolve(&world, "firecracker/box", None),
            Err(Rejection::Ambiguous(_))
        ));
        assert!(matches!(
            resolve(&world, "box", Some("firecracker")),
            Err(Rejection::Ambiguous(_))
        ));
        // An exact instance ID wins even when another instance shares it as a kind.
        let ids = instances(
            &[("boat", "boat"), ("boat-android-emu", "boat")],
            Some("boat"),
        );
        assert_eq!(
            found(resolve(&ids, "boat/dup", None)).unwrap(),
            ("boat".into(), "dup".into())
        );
        // A unique kind resolves to its one instance.
        let unique = instances(&[("local", "test")], Some("local"));
        assert_eq!(
            found(resolve(&unique, "test/box", None)).unwrap(),
            ("local".into(), "box".into())
        );
    }

    const PROVIDERS: [(&str, &str); 5] = [
        ("boat", "boat"),
        ("boat-android-emu", "boat"),
        ("fc-a", "firecracker"),
        ("fc-b", "firecracker"),
        ("local", "test"),
    ];

    // Rank every candidate independently. Only a unique maximum can act.
    fn oracle<'a>(
        world: &[(&'a str, &str)],
        q: Option<&str>,
        explicit: Option<&str>,
        host: &str,
    ) -> Result<&'a str, &'static str> {
        let target = explicit.or(q).unwrap_or(host);
        let ranked: Vec<_> = world
            .iter()
            .map(|&(id, kind)| {
                let rank = if id == target {
                    2
                } else if (explicit.is_some() || q.is_some()) && kind == target {
                    1
                } else {
                    0
                };
                (rank, id, kind)
            })
            .collect();
        let best = ranked.iter().map(|row| row.0).max().unwrap_or_default();
        if best == 0 {
            return Err("Unknown");
        }
        let winners: Vec<_> = ranked.into_iter().filter(|row| row.0 == best).collect();
        match winners.as_slice() {
            [(_, id, kind)] if q.is_none_or(|name| name == *id || name == *kind) => Ok(*id),
            [_] => Err("Contradictory"),
            _ => Err("Ambiguous"),
        }
    }

    #[test]
    fn workspace_selectors_match_the_ranked_candidate_model() {
        use proptest::test_runner::{Config, RngSeed, TestRunner};
        let tokens = [
            "boat",
            "boat-android-emu",
            "firecracker",
            "fc-a",
            "fc-b",
            "local",
            "test",
            "ghost",
        ];
        let token = || prop::option::of(prop::sample::select(tokens.to_vec()));
        let worlds = (
            prop::array::uniform5(any::<bool>()),
            token(),
            token(),
            prop::sample::select(vec!["boat", "local", "ghost"]),
            any::<bool>(),
        );
        let seed = 12_345_678;
        let mut runner = TestRunner::new(Config {
            cases: 1000,
            rng_seed: RngSeed::Fixed(seed),
            failure_persistence: None,
            ..Config::default()
        });
        let check = |(states, qualifier, explicit, host, reverse): (
            [bool; 5],
            Option<&str>,
            Option<&str>,
            &str,
            bool,
        )| {
            let mut world: Vec<_> = PROVIDERS
                .into_iter()
                .zip(states)
                .filter_map(|(provider, active)| active.then_some(provider))
                .collect();
            let expected = oracle(&world, qualifier, explicit, host)
                .map(|id| (id.to_owned(), "box".to_owned()));
            if reverse {
                world.reverse();
            }
            let live = instances(&world, Some(host));
            let machine = qualifier.map_or_else(|| "box".to_owned(), |q| format!("{q}/box"));
            prop_assert_eq!(found(resolve(&live, &machine, explicit)), expected);
            Ok(())
        };
        runner.run(&worlds, check).unwrap_or_else(|e| {
            panic!("seed {seed}, cargo test -p sw-family-workspace --lib workspace_selectors_match_the_ranked_candidate_model: {e}")
        });
    }
}

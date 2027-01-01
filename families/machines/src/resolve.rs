//! Machine name resolution uses the last committed, reconciled inventory. A configured
//! instance ID is always exact, including when it also names a kind or has no rows yet.

use std::sync::Arc;

use serde_json::Value;
use sw_kernel_types::EffectError;

use crate::handlers::{Instances, refused};
use crate::reason;
use crate::row::{MachineName, canonical_ref};

/// Freeze only inventory-dependent selectors. Explicit instances are already bound.
/// Invalid selectors still reach the handler's ordinary typed failure, but ambiguity
/// must be refused now: a later inventory could otherwise make it look unambiguous.
pub(crate) fn machine_binding(instances: &Arc<Instances>) -> sw_kernel_types::MachineBinding {
    let instances = instances.clone();
    sw_kernel_types::MachineBinding(Arc::new(move |args, _| {
        let Some(machine) = args.get("machine").and_then(Value::as_str) else {
            return Ok(None);
        };
        if args.get("instance").and_then(Value::as_str).is_some()
            || machine
                .split_once('/')
                .is_some_and(|(id, _)| instances.by_id.keys().any(|key| key.as_str() == id))
        {
            return Ok(None);
        }
        match instances.target(machine, None) {
            Ok((id, _, name)) => Ok(Some(canonical_ref(id.as_str(), &name.name))),
            Err(error) if error.reason == reason::SW_MACHINE_AMBIGUOUS => Err(
                sw_kernel_types::SourceRefused::new(error.reason, error.message),
            ),
            Err(_) => Ok(None),
        }
    }))
}

/// Resolve to a configured ID. Only ambiguous results need a list of candidates.
pub(crate) fn resolve<'a>(
    providers: impl Iterator<Item = (&'a str, &'a str)> + Clone,
    machine: &MachineName,
    explicit: Option<&str>,
    host: &str,
    lists: impl Fn(&str) -> bool,
) -> Result<&'a str, EffectError> {
    let qualifier = machine.kind.as_deref();
    let unknown = |id: &str| {
        refused(
            reason::SW_MACHINE_INSTANCE_UNKNOWN,
            format!("this daemon has no provider instance {id}"),
        )
    };
    let exact = |id: &str| providers.clone().find(|(candidate, _)| *candidate == id);
    if let Some(id) = explicit {
        let (id, kind) = exact(id).ok_or_else(|| unknown(id))?;
        // Older callers pair an explicit instance with a kind-qualified machine.
        if let Some(q) = qualifier
            && q != id
            && q != kind
        {
            return Err(refused(
                reason::SW_MACHINE_NAME_INVALID,
                format!("{machine} names a {q} machine, and {id} is a {kind} instance"),
            ));
        }
        return Ok(id);
    }
    if let Some((id, _)) = qualifier.and_then(exact) {
        return Ok(id);
    }
    let eligible = providers
        .clone()
        .filter(|(_, kind)| qualifier.is_none_or(|q| *kind == q));
    let owners = eligible.clone().filter(|(id, _)| lists(id));
    let ambiguous = |mut candidates: Vec<String>| {
        candidates.sort_unstable();
        refused(
            reason::SW_MACHINE_AMBIGUOUS,
            format!(
                "choose an instance for {machine}: {}",
                candidates.join(", ")
            ),
        )
    };
    let candidate = |(id, _): (&str, &str)| canonical_ref(id, &machine.name);
    let mut matched = owners.clone();
    if let Some((id, _)) = matched.next() {
        return if matched.next().is_none() {
            Ok(id)
        } else {
            Err(ambiguous(owners.map(candidate).collect()))
        };
    }
    // A create has no inventory row. Only a bare name has a default instance.
    let Some(kind) = qualifier else {
        return exact(host).map(|(id, _)| id).ok_or_else(|| unknown(host));
    };
    let mut possible = eligible.clone();
    match (possible.next(), possible.next()) {
        (None, _) => Err(unknown(kind)),
        (Some((id, _)), None) => Ok(id),
        _ => Err(ambiguous(eligible.map(candidate).collect())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const PROVIDERS: [(&str, &str); 5] = [
        ("boat", "boat"),
        ("boat-android-emu", "boat"),
        ("daytona-a", "daytona"),
        ("daytona-b", "daytona"),
        ("local", "firecracker"),
    ];

    #[test]
    fn exact_instance_never_falls_through_to_a_sibling() {
        for (requested, other) in [("boat", "boat-android-emu"), ("boat-android-emu", "boat")] {
            let machine = MachineName::parse(&format!("{requested}/only-on-sibling")).unwrap();
            assert_eq!(
                resolve(PROVIDERS.into_iter(), &machine, None, "local", |id| id
                    == other)
                .unwrap(),
                requested
            );
        }
    }

    /// The reference model ranks all answers, independently of provider iteration order.
    /// Only a unique maximum is routable.
    fn oracle(
        world: &[(&str, &str, bool)],
        q: Option<&str>,
        explicit: Option<&str>,
        host: &str,
    ) -> Result<String, &'static str> {
        if let Some(want) = explicit {
            let (_, kind, _) = world
                .iter()
                .find(|(id, _, _)| *id == want)
                .ok_or("SW_MACHINE_INSTANCE_UNKNOWN")?;
            if q.is_some_and(|q| q != want && q != *kind) {
                return Err("SW_MACHINE_NAME_INVALID");
            }
        }
        let mut ranked: Vec<_> = world
            .iter()
            .filter_map(|&(id, kind, owns)| {
                let rank = match (explicit, q) {
                    (Some(e), _) if e == id => 5,
                    (None, Some(q)) if q == id => 4,
                    (None, Some(q)) if q == kind => {
                        if owns {
                            3
                        } else {
                            2
                        }
                    }
                    (None, None) if owns => 3,
                    (None, None) if id == host => 1,
                    _ => return None,
                };
                Some((rank, id))
            })
            .collect();
        ranked.sort_unstable_by(|a, b| b.cmp(a));
        match ranked.as_slice() {
            [] => Err("SW_MACHINE_INSTANCE_UNKNOWN"),
            [(a, _), (b, _), ..] if a == b => Err("SW_MACHINE_AMBIGUOUS"),
            [(_, id), ..] => Ok((*id).to_owned()),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]
        #[test]
        fn the_resolver_agrees_with_the_reference_oracle(
            states in prop::array::uniform5(0u8..3),
            qualifier in prop::option::of(prop::sample::select(vec!["boat","boat-android-emu","daytona","daytona-a","daytona-b","local","firecracker","ghost"])),
            explicit in prop::option::of(prop::sample::select(vec!["boat","boat-android-emu","daytona-a","daytona-b","local","ghost"])),
            host in prop::sample::select(vec!["boat","local","ghost"]),
            reverse in any::<bool>(),
        ) {
            let mut world: Vec<_> = PROVIDERS.into_iter().zip(states).filter_map(|((id,kind), state)| (state!=0).then_some((id,kind,state==2))).collect();
            if reverse { world.reverse(); }
            let machine = MachineName { kind: qualifier.map(str::to_owned), name: "box".into() };
            let result = resolve(world.iter().map(|&(id,kind,_)| (id,kind)), &machine, explicit, host,
                |id| world.iter().any(|&(candidate,_,owns)| id == candidate && owns));
            prop_assert_eq!(
                result.as_ref().map(|id| (*id).to_owned()).map_err(|error| error.reason.as_str()),
                oracle(&world, qualifier, explicit, host)
            );
        }
    }
}

//! Target resolution: a machine name resolves through the `machines` View to its owner,
//! provider instance and resource ID. An `instance` argument names a provider instance, the
//! host's own when absent. A target another daemon owns is answered with the owner's name,
//! so the client never acts on a stale guess.

use serde_json::Value;
use sw_compute::{InstanceId, ResourceId};
use sw_kernel::{Budget, Code, DaemonId, Refusal, ViewPage, ViewRequest};

use crate::error::reason;

/// Lookup must see all owners. A paginated result could hide a second match.
pub(crate) fn machines_request() -> ViewRequest {
    ViewRequest {
        view: "machines".into(),
        operation: None,
        budget: Budget {
            rows: None,
            bytes: None,
        },
        offset: 0,
        principal: None,
        delegation: None,
        arguments: Default::default(),
        context: Default::default(),
    }
}

/// Where a target is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// On this daemon, on `instance`.
    Local {
        name: String,
        instance: InstanceId,
        /// The provider's ID for it, when the View has read one.
        resource: Option<ResourceId>,
    },
    /// Another daemon owns it.
    Remote { name: String, owner: String },
}

/// A catalogue row's public key can be shared by two provider instances.
/// The row published before instance-qualified names used its kind as prefix.
#[derive(Clone, Copy)]
struct Listed<'a> {
    row: &'a Value,
    current: &'a Value,
    machine: &'a str,
    bare: &'a str,
    instance: Option<&'a str>,
    kind: Option<&'a str>,
}

impl<'a> Listed<'a> {
    fn read(row: &'a Value) -> Option<Self> {
        let current = row.get("current").unwrap_or(&Value::Null);
        let text = |member: &str| current.get(member).and_then(Value::as_str);
        let machine = text("machine").or_else(|| row.get("key")?.as_str())?;
        let (prefix, bare) = split(machine);
        Some(Self {
            row,
            current,
            machine,
            bare,
            instance: text("provider_instance").or_else(|| text("instance")),
            kind: current
                .pointer("/fleet/provider")
                .and_then(Value::as_str)
                .or_else(|| text("provider"))
                .or(prefix),
        })
    }

    fn owner(self) -> Option<&'a str> {
        self.row
            .get("owner")
            .and_then(Value::as_str)
            .or_else(|| self.current.get("owner")?.as_str())
    }

    fn canonical(self) -> String {
        match self.instance {
            Some(id) => format!("{id}/{}", self.bare),
            None => self.machine.to_owned(),
        }
    }

    fn target(self, host: &InstanceId, me: DaemonId) -> Result<Target, Refusal> {
        let listed = match self.instance {
            Some(id) => InstanceId::new(id).map_err(|e| {
                Refusal::new(Code::Failed, reason::SW_TARGET_UNKNOWN, e.to_string())
            })?,
            None => host.clone(),
        };
        if let Some(owner) = self.owner()
            && owner != me.to_string()
        {
            // Relay by the exact instance. Replaying a legacy kind could
            // select another machine if the peer has since added a sibling.
            return Ok(Target::Remote {
                name: self.canonical(),
                owner: owner.to_owned(),
            });
        }
        Ok(Target::Local {
            name: self.machine.to_owned(),
            instance: listed,
            resource: self
                .current
                .pointer("/resource/id")
                .and_then(Value::as_str)
                .or_else(|| self.current.get("id")?.as_str())
                .map(|id| ResourceId(id.to_owned())),
        })
    }
}

fn split(name: &str) -> (Option<&str>, &str) {
    name.split_once('/')
        .map_or((None, name), |(q, n)| (Some(q), n))
}

/// Resolves a canonical name, unique kind alias, bare name or resource key.
/// An explicit instance applies equally to local and replicated rows.
pub fn resolve(
    machines: &ViewPage,
    name: &str,
    instance: Option<&InstanceId>,
    host: &InstanceId,
    me: DaemonId,
) -> Result<Target, Refusal> {
    resolve_in(machines, name, instance, host, me, None)?.ok_or_else(|| unknown(name))
}

pub(crate) fn unknown(name: &str) -> Refusal {
    Refusal::new(
        Code::Failed,
        reason::SW_TARGET_UNKNOWN,
        format!("no machine is named {name}"),
    )
    .with_hint("Read the machines View and name one machine as instance/name.")
}

/// Configured instance IDs reserve their own prefix even before the first
/// inventory poll. Older peers only supply the IDs present on their rows.
pub(crate) fn resolve_in(
    machines: &ViewPage,
    name: &str,
    instance: Option<&InstanceId>,
    host: &InstanceId,
    me: DaemonId,
    registry: Option<&sw_kernel::Registry>,
) -> Result<Option<Target>, Refusal> {
    let (qualifier, bare) = split(name);
    let rows = || machines.rows.iter().filter_map(Listed::read);
    let exact = qualifier.is_some_and(|q| {
        registry.is_some_and(|r| r.has_machine_instance(q)) || rows().any(|r| r.instance == Some(q))
    });
    let mut matches = rows().filter(|r| {
        let id = r.instance.unwrap_or(host.as_str());
        if let Some(asked) = instance
            && asked.as_str() != id
        {
            return false;
        }
        if qualifier.is_none() && r.row.get("key").and_then(Value::as_str) == Some(name) {
            return true;
        }
        // A legacy row with no ID has only its literal prefix. The host
        // fallback chooses a reader, never an alias for a remote machine.
        if r.instance.is_none() && qualifier.is_some() {
            return r.machine == name;
        }
        r.bare == bare
            && qualifier
                .is_none_or(|q| q == id || (r.kind == Some(q) && (instance.is_some() || !exact)))
    });
    let Some(row) = matches.next() else {
        return Ok(None);
    };
    if let Some(second) = matches.next() {
        let mut candidates: Vec<_> = [row, second]
            .into_iter()
            .chain(matches)
            .map(|r| {
                format!(
                    "{} on {}",
                    r.canonical(),
                    r.owner().unwrap_or("this daemon")
                )
            })
            .collect();
        candidates.sort_unstable();
        return Err(Refusal::new(
            Code::Failed,
            sw_kernel::Reason::new("SW_MACHINE_AMBIGUOUS"),
            format!("multiple machines match {name}: {}", candidates.join(", ")),
        )
        .with_hint(
            "Read the machines View for the exact instance and contact its owner directly.",
        ));
    }
    row.target(host, me).map(Some)
}

/// A remote target as the refusal names it, for a caller that forwards.
impl Target {
    pub fn owner(&self) -> Option<&str> {
        match self {
            Target::Remote { owner, .. } => Some(owner),
            Target::Local { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sw_kernel::{Budget, Cursor, Epoch, FoldSpec, Omissions, Seq};

    fn page(rows: Vec<Value>) -> ViewPage {
        let me: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        ViewPage {
            view: "machines".into(),
            fold: FoldSpec {
                view: "machines".into(),
                key: "/name".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            }
            .digest()
            .unwrap(),
            cursor: Cursor {
                authority: me,
                epoch: Epoch::new(1),
                seq: Seq::ZERO,
            },
            budget: Budget::default(),
            rows,
            coverage: Vec::new(),
            omissions: Omissions::default(),
            skipped: Vec::new(),
            scope: None,
            current: None,
            contradictions: Vec::new(),
            evidence: Vec::new(),
            arguments: None,
        }
    }

    #[test]
    fn a_machine_resolves_to_its_instance_and_resource() {
        let me: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let host = InstanceId::new("apple").unwrap();
        let machines = page(vec![
            json!({"key": "apple/int-9313", "current": {"name": "apple/int-9313", "id": "res_1"}}),
            json!({"key": "boat/int-1", "current": {"owner": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R8", "instance": "boat-eu"}}),
            // A catalogue row: the owner is its label, beside its value.
            json!({"key": "fake/int-2", "owner": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R8", "current": {"machine": "fake/int-2", "provider_instance": "local"}}),
            json!({"key": "fake/int-3", "owner": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9", "current": {"machine": "fake/int-3", "provider_instance": "apple"}}),
        ]);
        assert_eq!(
            resolve(&machines, "apple/int-9313", None, &host, me),
            Ok(Target::Local {
                name: "apple/int-9313".into(),
                instance: host.clone(),
                resource: Some(ResourceId("res_1".into())),
            })
        );
        let owner = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R8";
        for name in ["boat/int-1", "fake/int-2"] {
            let remote = resolve(&machines, name, None, &host, me).unwrap();
            assert_eq!(remote.owner(), Some(owner), "{name}");
        }
        assert!(matches!(
            resolve(&machines, "fake/int-3", None, &host, me),
            Ok(Target::Local { .. })
        ));
        let unknown = resolve(&machines, "apple/int-0000", None, &host, me).unwrap_err();
        assert_eq!(unknown.reason, reason::SW_TARGET_UNKNOWN);
        let other = InstanceId::new("firecracker").unwrap();
        assert!(resolve(&machines, "apple/int-9313", Some(&other), &host, me).is_err());
    }

    #[test]
    fn a_contract_row_resolves_by_its_machine_and_names_its_instance_and_resource() {
        let me: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let host = InstanceId::new("local").unwrap();
        let machines = page(vec![json!({
            "key": "res_firecracker_int-7961",
            "current": {
                "machine": "firecracker/int-7961",
                "provider_instance": "local",
                "resource": {"id": "res_firecracker_int-7961", "generation": 7},
            },
        })]);
        assert_eq!(
            resolve(&machines, "firecracker/int-7961", None, &host, me),
            Ok(Target::Local {
                name: "firecracker/int-7961".into(),
                instance: host.clone(),
                resource: Some(ResourceId("res_firecracker_int-7961".into())),
            })
        );
        assert_eq!(
            resolve(&machines, "res_firecracker_int-7961", None, &host, me)
                .map(|t| matches!(t, Target::Local { name, .. } if name == "firecracker/int-7961")),
            Ok(true),
            "the key names the same machine"
        );
    }

    const OTHER: &str = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R8";

    fn sibling(id: &str, old: bool) -> Value {
        let qualifier = if old { "boat" } else { id };
        let mut row = json!({
            "key": "res_shared", "current": {
                "machine": format!("{qualifier}/dup"), "provider_instance": id,
                "fleet": {"provider": "boat"}, "resource": {"id": "res_shared"}
            }
        });
        if id == "emu" {
            row["owner"] = json!(OTHER);
        }
        row
    }

    #[test]
    fn catalogue_resolution_keeps_explicit_instances_ahead_of_legacy_names() {
        let host = InstanceId::new("boat").unwrap();
        let emu = InstanceId::new("emu").unwrap();
        for old in [false, true] {
            let machines = page(vec![sibling("emu", old), sibling("boat", false)]);
            let me = machines.cursor.authority;
            assert!(matches!(resolve(&machines, "boat/dup", None, &host, me),
                Ok(Target::Local {instance, ..}) if instance == host));
            for name in ["boat/dup", "emu/dup", "dup", "res_shared"] {
                assert_eq!(
                    resolve(&machines, name, Some(&emu), &host, me)
                        .unwrap()
                        .owner(),
                    Some(OTHER),
                    "{name}, old row = {old}"
                );
            }
            assert!(resolve(&machines, "third/dup", Some(&emu), &host, me).is_err());
            for name in ["dup", "res_shared"] {
                let err = resolve(&machines, name, None, &host, me).unwrap_err();
                assert_eq!(err.reason.as_str(), "SW_MACHINE_AMBIGUOUS");
                assert!(err.message.contains("boat/dup") && err.message.contains("emu/dup"));
            }
        }
    }

    #[test]
    fn catalogue_resolution_requires_one_owner_even_for_an_exact_name() {
        let host = InstanceId::new("local").unwrap();
        let mut second = sibling("emu", false);
        second.as_object_mut().unwrap().remove("owner");
        let machines = page(vec![sibling("emu", false), second]);
        let me = machines.cursor.authority;
        let err = resolve(&machines, "emu/dup", None, &host, me).unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_MACHINE_AMBIGUOUS");
        let alone = page(vec![sibling("emu", false)]);
        assert_eq!(
            resolve(&alone, "boat/dup", None, &host, me)
                .unwrap()
                .owner(),
            Some(OTHER)
        );
    }

    #[test]
    fn an_absent_instance_reserves_its_name_and_a_missing_id_does_not_alias_the_host() {
        let host = InstanceId::new("local").unwrap();
        let mut builder = sw_kernel::RegistryBuilder::new(1);
        builder.machine_instance("boat", "boat");
        let registry = builder.build().unwrap();
        let rows = page(vec![
            sibling("emu", true),
            json!({"key":"far/old","owner":OTHER,"current":{"machine":"far/old"}}),
        ]);
        let me = rows.cursor.authority;
        assert_eq!(
            resolve_in(&rows, "boat/dup", None, &host, me, Some(&registry)),
            Ok(None)
        );
        assert!(resolve(&rows, "local/old", None, &host, me).is_err());
        assert_eq!(
            resolve(&rows, "far/old", None, &host, me).unwrap().owner(),
            Some(OTHER)
        );
    }

    #[test]
    fn catalogue_selection_matches_the_instance_and_owner_model() {
        use proptest::test_runner::{Config, RngSeed, TestRunner};

        let providers = [
            ("boat", "boat"),
            ("emu", "boat"),
            ("east", "daytona"),
            ("west", "daytona"),
        ];
        let cases = [
            "box",
            "boat/box",
            "emu/box",
            "east/box",
            "daytona/box",
            "res_same",
            "none",
        ];
        let host = InstanceId::new("boat").unwrap();
        let seed = 12_345_678;
        let mut runner = TestRunner::new(Config {
            cases: 1000,
            rng_seed: RngSeed::Fixed(seed),
            failure_persistence: None,
            ..Config::default()
        });
        let worlds = (
            proptest::array::uniform4(0u8..3),
            0..cases.len(),
            0usize..6,
            proptest::bool::ANY,
        );
        let check = |(states, which, explicit, reverse): ([u8; 4], usize, usize, bool)| {
            let name = cases[which];
            let asked = providers.get(explicit).map(|p| p.0);
            let visible: Vec<_> = providers
                .into_iter()
                .zip(states)
                .filter(|(_, s)| *s != 0)
                .collect();
            // Derive every spelling of each visible owner, without reading its JSON.
            // A kind alias is available only in the absence of an exact instance
            // of that name, unless the caller also specified the instance.
            let expected: Vec<_> = visible
                .iter()
                .filter_map(|&((id, kind), _)| {
                    let alias =
                        asked.is_some() || !visible.iter().any(|((other, _), _)| *other == kind);
                    let named = name == "box"
                        || name == "res_same"
                        || name == format!("{id}/box")
                        || (alias && name == format!("{kind}/box"));
                    (named && asked.is_none_or(|a| a == id)).then_some(id)
                })
                .collect();
            let mut rows: Vec<_> = visible
                .into_iter()
                .map(|((id, kind), state)| {
                    let prefix = if state == 1 { kind } else { id };
                    let mut row = json!({"key":"res_same","current":{"provider_instance":id,
                    "machine":format!("{prefix}/box"),"fleet":{"provider":kind}}});
                    if id == "emu" {
                        row["owner"] = json!(OTHER);
                    }
                    row
                })
                .collect();
            if reverse {
                rows.reverse();
            }
            let view = page(rows);
            let explicit = asked.map(|id| InstanceId::new(id).unwrap());
            let got = resolve(&view, name, explicit.as_ref(), &host, view.cursor.authority);
            match expected.as_slice() {
                [] => proptest::prop_assert_eq!(got.unwrap_err().reason, reason::SW_TARGET_UNKNOWN),
                ["emu"] => proptest::prop_assert_eq!(
                    got,
                    Ok(Target::Remote {
                        name: "emu/box".to_owned(),
                        owner: OTHER.to_owned()
                    })
                ),
                [only] => {
                    let actual = match got {
                        Ok(Target::Local { instance, .. }) => Some(instance),
                        _ => None,
                    };
                    proptest::prop_assert_eq!(actual.as_ref().map(InstanceId::as_str), Some(*only));
                }
                _ => proptest::prop_assert_eq!(
                    got.unwrap_err().reason,
                    sw_kernel::Reason::new("SW_MACHINE_AMBIGUOUS")
                ),
            }
            Ok(())
        };
        runner.run(&worlds, check).unwrap_or_else(|e| {
            panic!("seed {seed}, cargo test -p sw-core --lib catalogue_selection_matches_the_instance_and_owner_model: {e}")
        });
    }
}

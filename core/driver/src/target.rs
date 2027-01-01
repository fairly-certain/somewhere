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
        view: "machines".into(), operation: None, budget: Budget::default(), offset: 0,
        principal: None, delegation: None, arguments: Default::default(), context: Default::default(),
    }
}

/// Where a target is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// On this daemon, on `instance`.
    Local { name: String, instance: InstanceId, resource: Option<ResourceId> },
    /// Another daemon owns it.
    Remote { name: String, owner: String },
}

/// A catalogue row's public key can be shared by two provider instances.
/// The row published before instance-qualified names used its kind as prefix.
#[derive(Clone, Copy)]
struct Listed<'a> {
    row: &'a Value, current: &'a Value, machine: &'a str, bare: &'a str,
    instance: Option<&'a str>, kind: Option<&'a str>,
}

impl<'a> Listed<'a> {
    fn read(row: &'a Value) -> Option<Self> {
        let current = row.get("current").unwrap_or(&Value::Null);
        let text = |member: &str| current.get(member).and_then(Value::as_str);
        let machine = text("machine").or_else(|| row.get("key")?.as_str())?;
        let (prefix, bare) = split(machine);
        let instance = text("provider_instance").or_else(|| text("instance"));
        let kind = current.pointer("/fleet/provider").and_then(Value::as_str)
            .or_else(|| text("provider")).or(prefix);
        Some(Self { row, current, machine, bare, instance, kind })
    }

    fn owner(self) -> Option<&'a str> {
        self.row.get("owner").and_then(Value::as_str)
            .or_else(|| self.current.get("owner")?.as_str())
    }

    fn canonical(self) -> String {
        self.instance.map_or_else(|| self.machine.to_owned(), |id| format!("{id}/{}", self.bare))
    }

    fn id_field(self, key: &str, ptr: &str) -> Option<&'a str> {
        self.current.pointer(ptr).or_else(|| self.current.get(key))
            .or_else(|| self.row.get(key)).and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    }

    fn resource_id(self) -> Option<&'a str> {
        self.id_field("id", "/resource/id").or_else(|| self.id_field("resource_id", "/resource/id"))
    }

    fn ids(self) -> [Option<&'a str>; 3] {
        [self.id_field("external_id", "/resource/external_id"),
         self.id_field("provider_id", "/resource/provider_id"), self.resource_id()]
    }

    /// Host-local providers are never mirrors of another daemon's machine.
    fn cloud_mirror(self) -> bool {
        !matches!(self.kind, Some("hostdir" | "apple" | "firecracker" | "docker") | None)
    }

    /// True when two rows mirror the same cloud machine across federated daemons.
    fn same_machine(self, other: Listed<'a>) -> bool {
        if !self.cloud_mirror() || !other.cloud_mirror()
            || self.instance != other.instance || self.bare != other.bare
        { return false; }
        let (a, b) = (self.ids(), other.ids());
        a.iter().zip(b).any(|(x, y)| x.is_some() && *x == y)
            && a.iter().zip(b).all(|(x, y)| x.is_none() || y.is_none() || *x == y)
    }

    fn target(self, host: &InstanceId, me: DaemonId) -> Result<Target, Refusal> {
        let listed = match self.instance {
            Some(id) => InstanceId::new(id)
                .map_err(|e| Refusal::new(Code::Failed, reason::SW_TARGET_UNKNOWN, e.to_string()))?,
            None => host.clone(),
        };
        if let Some(owner) = self.owner() && owner != me.to_string() {
            // Relay by the exact instance. Replaying a legacy kind could
            // select another machine if the peer has since added a sibling.
            return Ok(Target::Remote { name: self.canonical(), owner: owner.to_owned() });
        }
        Ok(Target::Local {
            name: self.machine.to_owned(), instance: listed,
            resource: self.resource_id().map(|id| ResourceId(id.to_owned())),
        })
    }
}

fn split(name: &str) -> (Option<&str>, &str) {
    name.split_once('/').map_or((None, name), |(q, n)| (Some(q), n))
}

/// Resolves a canonical name, unique kind alias, bare name or resource key.
/// An explicit instance applies equally to local and replicated rows.
pub fn resolve(machines: &ViewPage, name: &str, instance: Option<&InstanceId>, host: &InstanceId, me: DaemonId) -> Result<Target, Refusal> {
    resolve_in(machines, name, instance, host, me, None)?.ok_or_else(|| unknown(name))
}

pub(crate) fn unknown(name: &str) -> Refusal {
    Refusal::new(Code::Failed, reason::SW_TARGET_UNKNOWN, format!("no machine is named {name}"))
        .with_hint("Read the machines View and name one machine as instance/name.")
}

/// Configured instance IDs reserve their own prefix even before the first
/// inventory poll. Older peers only supply the IDs present on their rows.
pub(crate) fn resolve_in(machines: &ViewPage, name: &str, instance: Option<&InstanceId>, host: &InstanceId, me: DaemonId, registry: Option<&sw_kernel::Registry>) -> Result<Option<Target>, Refusal> {
    let (qualifier, bare) = split(name);
    let rows = || machines.rows.iter().filter_map(Listed::read);
    let exact = qualifier.is_some_and(|q| {
        registry.is_some_and(|r| r.has_machine_instance(q)) || rows().any(|r| r.instance == Some(q))
    });
    let matches: Vec<Listed> = rows().filter(|r| {
        let id = r.instance.unwrap_or(host.as_str());
        if let Some(asked) = instance && asked.as_str() != id { return false; }
        if qualifier.is_none() && r.row.get("key").and_then(Value::as_str) == Some(name) { return true; }
        // A legacy row with no ID has only its literal prefix. The host
        // fallback chooses a reader, never an alias for a remote machine.
        if r.instance.is_none() && qualifier.is_some() { return r.machine == name; }
        r.bare == bare && qualifier.is_none_or(|q| q == id || (r.kind == Some(q) && (instance.is_some() || !exact)))
    }).collect();
    let Some(row) = matches.first().copied() else { return Ok(None); };
    if matches.len() > 1 {
        let me_text = me.to_string();
        let mut locals = matches.iter().copied().filter(|r| r.owner().is_none_or(|o| o == me_text));
        if let (Some(local), None) = (locals.next(), locals.next())
            && matches.iter().all(|a| matches.iter().all(|b| a.same_machine(*b)))
        {
            return local.target(host, me).map(Some);
        }
        let mut candidates: Vec<_> = matches.iter()
            .map(|r| format!("{} on {}", r.canonical(), r.owner().unwrap_or("this daemon")))
            .collect();
        candidates.sort_unstable();
        return Err(Refusal::new(Code::Failed, sw_kernel::Reason::new("SW_MACHINE_AMBIGUOUS"),
            format!("multiple machines match {name}: {}", candidates.join(", ")))
            .with_hint("Read the machines View for the exact instance and contact its owner directly."));
    }
    row.target(host, me).map(Some)
}

/// A remote target as the refusal names it, for a caller that forwards.
impl Target {
    pub fn owner(&self) -> Option<&str> {
        match self { Target::Remote { owner, .. } => Some(owner), Target::Local { .. } => None }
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

    fn mirrored(owner: Option<&str>, external_id: &str) -> Value {
        let mut row = json!({
            "key": "res_shared",
            "current": {
                "machine": "boat/cloud-1",
                "provider_instance": "boat",
                "external_id": external_id,
                "resource": {"id": "res_shared", "external_id": external_id},
                "fleet": {"provider": "boat", "name": "cloud-1"}
            }
        });
        if let Some(owner) = owner {
            row["owner"] = json!(owner);
        }
        row
    }

    #[test]
    fn a_local_and_peer_mirror_of_one_cloud_machine_resolves_to_the_local_row() {
        let host = InstanceId::new("local").unwrap();
        let me: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let me_text = me.to_string();
        let local = mirrored(Some(&me_text), "sbx_123");
        let peer = mirrored(Some(OTHER), "sbx_123");
        let boat = InstanceId::new("boat").unwrap();
        for rows in [
            vec![local.clone(), peer.clone()],
            vec![peer.clone(), local.clone()],
        ] {
            let machines = page(rows);
            for name in ["boat/cloud-1", "cloud-1"] {
                assert_eq!(
                    resolve(&machines, name, None, &host, me),
                    Ok(Target::Local {
                        name: "boat/cloud-1".into(),
                        instance: boat.clone(),
                        resource: Some(ResourceId("res_shared".into())),
                    }),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn distinct_rows_with_the_same_bare_or_exact_name_stay_ambiguous() {
        let host = InstanceId::new("local").unwrap();
        let me: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let me_text = me.to_string();
        let mut local_emu = sibling("emu", false);
        local_emu.as_object_mut().unwrap().remove("owner");
        let machines = page(vec![sibling("boat", false), local_emu]);
        let err = resolve(&machines, "dup", None, &host, me).unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_MACHINE_AMBIGUOUS");
        let machines = page(vec![
            mirrored(Some(&me_text), "sbx_1"),
            mirrored(Some(OTHER), "sbx_2"),
        ]);
        let err = resolve(&machines, "boat/cloud-1", None, &host, me).unwrap_err();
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
    fn host_local_providers_never_collapse_as_shared_account_mirrors() {
        let host = InstanceId::new("local").unwrap();
        let me: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let me_text = me.to_string();
        let row = |owner: &str| {
            json!({
                "key": "res_app",
                "owner": owner,
                "current": {
                    "machine": "hostdir/app",
                    "provider_instance": "hostdir",
                    "external_id": "app-1",
                    "resource": {"id": "res_app", "external_id": "app-1"},
                    "fleet": {"provider": "hostdir", "name": "app"}
                }
            })
        };
        let machines = page(vec![row(&me_text), row(OTHER)]);
        let err = resolve(&machines, "hostdir/app", None, &host, me).unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_MACHINE_AMBIGUOUS");
    }

    #[test]
    fn cloud_mirrors_must_agree_pairwise_not_only_with_the_local_row() {
        let host = InstanceId::new("local").unwrap();
        let me: DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let me_text = me.to_string();
        let with_provider_id = |owner: &str, provider_id: Option<&str>| {
            let mut row = mirrored(Some(owner), "sbx_123");
            if let Some(provider_id) = provider_id {
                row["current"]["provider_id"] = json!(provider_id);
                row["current"]["resource"]["provider_id"] = json!(provider_id);
            }
            row
        };
        let machines = page(vec![
            with_provider_id(&me_text, None),
            with_provider_id(OTHER, Some("p1")),
            with_provider_id("dmn_01JBQ8K3N2Z5X7Y9W1V385T7R7", Some("p2")),
        ]);
        let err = resolve(&machines, "boat/cloud-1", None, &host, me).unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_MACHINE_AMBIGUOUS");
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

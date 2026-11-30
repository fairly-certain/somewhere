//! Target resolution: a machine name resolves through the `machines` View to its owner,
//! provider instance and resource ID. An `instance` argument names a provider instance, the
//! host's own when absent. A target another daemon owns is answered with the owner's name,
//! so the client never acts on a stale guess.

use serde_json::Value;
use sw_compute::{InstanceId, ResourceId};
use sw_kernel::{Code, DaemonId, Refusal, ViewPage};

use crate::error::reason;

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

/// The machine a `machines` View row names: its current value's `machine`, as the contract's
/// row writes it (`<provider>/<name>`, keyed by resource ID), else the row's key.
pub(crate) fn machine_of(row: &Value) -> Option<&str> {
    row.get("current")
        .and_then(|c| c.get("machine"))
        .and_then(Value::as_str)
        .or_else(|| row.get("key").and_then(Value::as_str))
}

/// Resolves `name` through a page of the `machines` View. A row names the machine by its
/// current value's `machine`, else by its key; its current value may name an `owner` daemon,
/// a `provider_instance` (or `instance`) and a resource (`resource.id`, or `id`). A row
/// without an owner is this daemon's, and without an instance the host's own instance's.
/// `instance`, when given, must agree with the row.
pub fn resolve(
    machines: &ViewPage,
    name: &str,
    instance: Option<&InstanceId>,
    host: &InstanceId,
    me: DaemonId,
) -> Result<Target, Refusal> {
    let row = machines
        .rows
        .iter()
        .find(|row| {
            machine_of(row) == Some(name) || row.get("key").and_then(Value::as_str) == Some(name)
        })
        .ok_or_else(|| {
            Refusal::new(
                Code::Failed,
                reason::SW_TARGET_UNKNOWN,
                format!("no machine is named {name}"),
            )
            .with_hint("Read the machines View for the machines this daemon knows, and name one as provider/name as it shows.")
        })?;
    let name = machine_of(row).unwrap_or(name);
    let current = row.get("current").unwrap_or(&Value::Null);
    let text = |member: &str| current.get(member).and_then(Value::as_str);
    let me = me.to_string();
    // A catalogue row carries its owner as a label beside its value; a row a provider
    // reports for another daemon names it in its value.
    let owner = row
        .get("owner")
        .and_then(Value::as_str)
        .or_else(|| text("owner"));
    if let Some(owner) = owner
        && owner != me
    {
        return Ok(Target::Remote {
            name: name.to_owned(),
            owner: owner.to_owned(),
        });
    }
    let listed = match text("provider_instance").or_else(|| text("instance")) {
        Some(id) => InstanceId::new(id)
            .map_err(|e| Refusal::new(Code::Failed, reason::SW_TARGET_UNKNOWN, e.to_string()))?,
        None => host.clone(),
    };
    if let Some(asked) = instance
        && asked != &listed
    {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_TARGET_UNKNOWN,
            format!("{name} is on the {listed} instance, not {asked}"),
        ));
    }
    Ok(Target::Local {
        name: name.to_owned(),
        instance: listed,
        resource: current
            .pointer("/resource/id")
            .and_then(Value::as_str)
            .or_else(|| text("id"))
            .map(|id| ResourceId(id.to_owned())),
    })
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
}

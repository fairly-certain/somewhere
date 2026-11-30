//! What the family's capabilities are called with. Each type's schema is the input schema
//! admission checks; its decoder is written by hand to read the arguments exactly as the
//! handlers read them before they were typed: a member is read from an object by name, a
//! member the schema does not name is ignored, and arguments that are not an object read as
//! an object with no members. A derived decoder would also take a sequence as a struct, so a
//! direct call with `["add", "example.com"]` would no longer be refused. The capabilities that
//! never read their arguments take [`sw_verb::NoArguments`].

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_verb::schemars::JsonSchema;

/// The member `name` of `arguments` when it is text.
fn text(arguments: &Value, name: &str) -> Option<String> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Optional VPN profile selector accepted by `vpn.on.v1` and `vpn.off.v1`.
/// When omitted, the default VPN profile is targeted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", extend("additionalProperties" = false))]
pub(crate) struct VpnTargetArguments {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) vpn: Option<String>,
}

impl<'de> Deserialize<'de> for VpnTargetArguments {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let arguments = Value::deserialize(deserializer)?;
        if !arguments.is_object() && !arguments.is_null() {
            return Err(serde::de::Error::custom("arguments must be an object"));
        }
        Ok(Self {
            vpn: text(&arguments, "vpn").filter(|s| !s.is_empty()),
        })
    }
}

/// `vpn.rule.change.v1`'s arguments: an action and a name, both text. Arguments that do not
/// name both as text do not read; the handler checks the action and the name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", extend("additionalProperties" = false))]
pub(crate) struct RuleArguments {
    #[schemars(extend("enum" = ["add", "remove", "exclude", "unexclude"]))]
    pub(crate) action: String,
    pub(crate) name: String,
}

impl<'de> Deserialize<'de> for RuleArguments {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let arguments = Value::deserialize(deserializer)?;
        match (text(&arguments, "action"), text(&arguments, "name")) {
            (Some(action), Some(name)) => Ok(Self { action, name }),
            // A fixed text: the refusal never quotes what the arguments held.
            _ => Err(serde::de::Error::custom(
                "the arguments name no action and name as text",
            )),
        }
    }
}

/// `vpn.gateway.upgrade.v1`'s arguments: the binary's path, empty when the arguments name
/// none as text, which the handler refuses as a path that is not absolute.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", extend("additionalProperties" = false))]
pub(crate) struct UpgradeArguments {
    pub(crate) binary: String,
}

impl<'de> Deserialize<'de> for UpgradeArguments {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let arguments = Value::deserialize(deserializer)?;
        Ok(Self {
            binary: text(&arguments, "binary").unwrap_or_default(),
        })
    }
}

/// `readiness.check.vpn.v1`'s arguments: the subject, empty when the arguments name none as
/// text, which the handler refuses as a subject that is not `vpn`.
#[derive(Debug, Clone, PartialEq, Eq, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", extend("additionalProperties" = false))]
pub(crate) struct CheckArguments {
    #[schemars(extend("enum" = ["vpn"]))]
    pub(crate) subject: String,
}

impl<'de> Deserialize<'de> for CheckArguments {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let arguments = Value::deserialize(deserializer)?;
        Ok(Self {
            subject: text(&arguments, "subject").unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    //! Each decoder reads every member its schema names, and nothing else: a full instance of
    //! the schema decodes with each member's value, so a schema cannot name a member the
    //! decoder does not read.
    use serde_json::json;

    use super::*;

    fn named<T: JsonSchema>() -> Vec<String> {
        sw_verb::schema::value_of::<T>()["properties"]
            .as_object()
            .map(|p| p.keys().cloned().collect())
            .unwrap_or_default()
    }

    #[test]
    fn each_decoder_reads_every_member_its_schema_names() {
        assert_eq!(named::<RuleArguments>(), ["action", "name"]);
        let rule: RuleArguments =
            serde_json::from_value(json!({"action": "add", "name": "example.com"})).expect("reads");
        assert_eq!(
            (rule.action.as_str(), rule.name.as_str()),
            ("add", "example.com")
        );
        assert_eq!(
            serde_json::to_value(&rule).expect("writes"),
            json!({"action": "add", "name": "example.com"})
        );
        for unread in [
            json!(["add", "example.com"]),
            json!({"action": "add"}),
            json!(null),
        ] {
            assert!(serde_json::from_value::<RuleArguments>(unread).is_err());
        }

        assert_eq!(named::<UpgradeArguments>(), ["binary"]);
        let upgrade: UpgradeArguments =
            serde_json::from_value(json!({"binary": "/a/b"})).expect("reads");
        assert_eq!(upgrade.binary, "/a/b");
        let none: UpgradeArguments = serde_json::from_value(json!(["/a/b"])).expect("reads");
        assert_eq!(none.binary, "");

        assert_eq!(named::<CheckArguments>(), ["subject"]);
        let check: CheckArguments =
            serde_json::from_value(json!({"subject": "vpn"})).expect("reads");
        assert_eq!(check.subject, "vpn");
        let none: CheckArguments = serde_json::from_value(json!({"subject": 1})).expect("reads");
        assert_eq!(none.subject, "");
    }
}

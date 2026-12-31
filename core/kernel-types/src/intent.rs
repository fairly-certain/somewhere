//! Intents (kernel.md, Intent): a root request or a child step, named by its parent and a
//! caller-chosen key.

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_digest::{Digest, Payload};

use crate::context::ContextId;
use crate::generation::Precondition;
use crate::id::OperationId;
use crate::principal::{CapabilityName, Delegation, IntentKey, Principal};

/// A request to run a capability.
#[derive(Debug, Clone, PartialEq)]
pub struct Intent {
    pub principal: Principal,
    pub delegation: Option<Delegation>,
    /// The parent Operation of a child step; none for a root request.
    pub parent: Option<OperationId>,
    pub key: IntentKey,
    pub capability: CapabilityName,
    pub arguments: Value,
    /// After this the authority may forget the receipt.
    pub expires: Option<Timestamp>,
    /// "Generation equals" conditions the Pin stage checks.
    pub preconditions: Vec<Precondition>,
    /// The Context this Intent runs in (`"default"` when omitted).
    pub context: ContextId,
}

impl Intent {
    /// Sets the Context for this Intent.
    #[must_use]
    pub fn with_context(mut self, context: ContextId) -> Self {
        self.context = context;
        self
    }

    /// The payload digest the key binds. The capability is part of the payload, so the
    /// same arguments sent to another capability under a used key are a conflict.
    pub fn payload_digest(&self) -> Result<Digest<Payload>, sw_digest::CanonicalError> {
        let payload = json!({
            "capability": self.capability.as_str(),
            "arguments": self.arguments,
        });
        sw_digest::digest_value::<Payload>(&payload)
    }
}

/// What a key is unique under: its parent Operation, or `(context, principal)` for a root request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    Root {
        context: ContextId,
        principal: Principal,
    },
    Child(OperationId),
}

impl Scope {
    /// A root scope in the default Context.
    pub fn root(principal: Principal) -> Self {
        Self::Root {
            context: ContextId::default(),
            principal,
        }
    }

    /// A root scope in `context`.
    pub fn root_in(context: ContextId, principal: Principal) -> Self {
        Self::Root { context, principal }
    }

    pub fn of(intent: &Intent) -> Scope {
        match intent.parent {
            Some(parent) => Scope::Child(parent),
            None => Scope::Root {
                context: intent.context.clone(),
                principal: intent.principal.clone(),
            },
        }
    }

    /// Canonical, injective storage encoding for the SQLite `intent_keys.scope` column.
    ///
    /// Default-context root scopes stay `"root:<principal>"` for zero migration; non-default
    /// contexts use `"ctx:<context>/root:<principal>"`, which cannot collide with `"root:"`
    /// or `"child:"` even when `Principal` contains `:` or `/`.
    pub fn storage_key(&self) -> String {
        match self {
            Scope::Child(op) => format!("child:{op}"),
            Scope::Root { context, principal } => context.scoped(&format!("root:{principal}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_digest_matches_digest_of_the_serialised_payload() {
        let intent = Intent {
            principal: "example@mac".parse().unwrap(),
            delegation: None,
            parent: None,
            key: IntentKey::new("key-1").unwrap(),
            capability: CapabilityName::new("machine.start.v1").unwrap(),
            arguments: json!({
                "machine": "local/int-1",
                "force": false,
                "labels": {"z": "last", "a": "first"},
                "emoji": "😀",
            }),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        };
        let payload = json!({
            "capability": intent.capability.as_str(),
            "arguments": intent.arguments.clone(),
        });
        let expected = sw_digest::digest::<Payload>(&payload.to_string()).unwrap();
        assert_eq!(intent.payload_digest().unwrap(), expected);
    }

    #[test]
    fn scope_storage_key_is_injective_and_zero_migration() {
        let person: Principal = "example@mac".parse().unwrap();
        let agent: Principal = "agent:claude/run-42".parse().unwrap();
        let work: ContextId = "work".parse().unwrap();
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();

        assert_eq!(
            Scope::root(person.clone()).storage_key(),
            "root:example@mac"
        );
        assert_eq!(
            Scope::root_in(work.clone(), person).storage_key(),
            "ctx:work/root:example@mac"
        );
        assert_eq!(
            Scope::root(agent.clone()).storage_key(),
            "root:agent:claude/run-42"
        );
        assert_eq!(
            Scope::root_in(work, agent).storage_key(),
            "ctx:work/root:agent:claude/run-42"
        );
        assert_eq!(
            Scope::Child(op).storage_key(),
            "child:op_01JBQ8M7A4C6E8G0J274N6Q8S0"
        );
    }
}

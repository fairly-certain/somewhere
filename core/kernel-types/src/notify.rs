//! Notification rule and predicate types (capabilities.md, "Observations and notifications";
//! fixtures decision 27).

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Map, Value};

use crate::principal::CapabilityName;

/// The View the router folds.
pub const VIEW: &str = "notifications";

/// Which value of a subject a clause reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Previous,
    Current,
}

impl Side {
    fn as_str(self) -> &'static str {
        match self {
            Side::Previous => "previous",
            Side::Current => "current",
        }
    }
}

/// One clause of a rule's predicate.
#[derive(Debug, Clone, PartialEq)]
pub enum Clause {
    /// `previous != nil`: the subject was folded before.
    Exists(Side),
    /// `<side>.<field> in [a, b]`: the field is present and one of the values.
    In {
        side: Side,
        field: String,
        values: Vec<String>,
    },
    /// `<side>.<field> != value`: the field is absent or another value.
    Not {
        side: Side,
        field: String,
        value: String,
    },
    /// `<side>.<field> >= number`: a numeric field at least the number.
    AtLeast {
        side: Side,
        field: String,
        number: f64,
    },
    /// `(a or b)`: any of the clauses holds.
    Any(Vec<Clause>),
}

pub fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            value.to_string()
        }
    }
}

impl Clause {
    pub fn is_in(side: Side, field: &str, values: &[&str]) -> Clause {
        Clause::In {
            side,
            field: field.into(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }
    }

    pub fn not(side: Side, field: &str, value: &str) -> Clause {
        Clause::Not {
            side,
            field: field.into(),
            value: value.into(),
        }
    }

    pub fn holds(
        &self,
        previous: Option<&Map<String, Value>>,
        current: &Map<String, Value>,
    ) -> bool {
        let row = |side: Side| match side {
            Side::Previous => previous,
            Side::Current => Some(current),
        };
        let field =
            |side: Side, name: &str| row(side).and_then(|r| r.get(name)).filter(|v| !v.is_null());
        match self {
            Clause::Exists(side) => row(*side).is_some(),
            Clause::In {
                side,
                field: f,
                values,
            } => field(*side, f).is_some_and(|v| values.contains(&text(v))),
            Clause::Not {
                side,
                field: f,
                value,
            } => field(*side, f).is_none_or(|v| text(v) != *value),
            Clause::AtLeast {
                side,
                field: f,
                number,
            } => field(*side, f)
                .and_then(Value::as_f64)
                .is_some_and(|v| v >= *number),
            Clause::Any(any) => any.iter().any(|c| c.holds(previous, current)),
        }
    }

    pub fn fields(&self, out: &mut BTreeSet<String>) {
        match self {
            Clause::Exists(_) => {}
            Clause::In { field, .. }
            | Clause::Not { field, .. }
            | Clause::AtLeast { field, .. } => {
                out.insert(field.clone());
            }
            Clause::Any(any) => any.iter().for_each(|c| c.fields(out)),
        }
    }
}

impl fmt::Display for Clause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Clause::Exists(side) => write!(f, "{} != nil", side.as_str()),
            Clause::In {
                side,
                field,
                values,
            } => {
                write!(f, "{}.{field} in [{}]", side.as_str(), values.join(", "))
            }
            Clause::Not { side, field, value } => write!(f, "{}.{field} != {value}", side.as_str()),
            Clause::AtLeast {
                side,
                field,
                number,
            } => {
                write!(f, "{}.{field} >= {number}", side.as_str())
            }
            Clause::Any(any) => {
                let parts: Vec<String> = any.iter().map(ToString::to_string).collect();
                write!(f, "({})", parts.join(" or "))
            }
        }
    }
}

/// A rule's predicate: every clause holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Predicate(pub Vec<Clause>);

impl Predicate {
    /// Whether a subject's change alerts. A first fold has no previous value and never
    /// alerts, whatever the clauses say.
    pub fn alerts(
        &self,
        previous: Option<&Map<String, Value>>,
        current: &Map<String, Value>,
    ) -> bool {
        previous.is_some() && self.0.iter().all(|c| c.holds(previous, current))
    }
}

impl fmt::Display for Predicate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.0.iter().map(ToString::to_string).collect();
        f.write_str(&parts.join(" and "))
    }
}

/// What a rule reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSource {
    /// Every published result of a recurring read of this capability.
    Capability(CapabilityName),
    /// The person's own root writes, at their acceptance and their settlement.
    Operations,
}

/// What an alerting row names for a client to fetch.
#[derive(Debug, Clone, PartialEq)]
pub struct Refetch {
    pub view: String,
    /// String arguments are `{field}` templates of the current value.
    pub arguments: Map<String, Value>,
}

/// The text of an alert from the current value's fields.
pub type Message = Arc<dyn Fn(&Map<String, Value>) -> String + Send + Sync>;

/// A notification rule.
#[derive(Clone)]
pub struct NotificationRule {
    pub id: String,
    pub source: RuleSource,
    /// The subject template, such as `gitlab:{project}:pipeline:{pipeline}`.
    pub key: String,
    /// The RFC 6901 pointer to the rows in a read's output.
    pub rows: String,
    pub alert_when: Predicate,
    /// Fields kept beside those the predicate and the key read, for the message.
    pub keep: Vec<String>,
    /// Fields a row shows beside them.
    pub show: Vec<String>,
    /// None names the operation View of the read's Operation.
    pub refetch: Option<Refetch>,
    pub message: Option<Message>,
    /// How long a subject stays after it was last observed; none keeps it.
    pub retain: Option<SignedDuration>,
}

impl fmt::Debug for NotificationRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationRule")
            .field("id", &self.id)
            .field("source", &self.source)
            .field("key", &self.key)
            .field("alert_when", &self.alert_when.to_string())
            .finish_non_exhaustive()
    }
}

/// Why a rule set is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    #[error("notification rule {0:?} is empty or declared twice")]
    Duplicate(String),
    #[error("notification rule {id} has a key template with no field: {key}")]
    Key { id: String, key: String },
}

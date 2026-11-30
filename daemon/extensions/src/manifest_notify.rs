//! Declarative notification rule parsing for bundle manifests (`views[].notifications` and
//! top-level `notifications`), compiled into kernel [`NotificationRule`] values.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value};
use sw_kernel::CapabilityName;
use sw_kernel::notify::{Clause, NotificationRule, Predicate, Refetch, RuleSource, Side};

use crate::ExtensionError;
use crate::manifest_ext::check_pointer;

fn refuse(reason: &'static str, message: String) -> ExtensionError {
    ExtensionError::Manifest { reason, message }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawSide {
    Previous,
    Current,
}

impl From<RawSide> for Side {
    fn from(s: RawSide) -> Self {
        match s {
            RawSide::Previous => Side::Previous,
            RawSide::Current => Side::Current,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawClause {
    Exists {
        exists: RawSide,
    },
    In {
        side: RawSide,
        field: String,
        #[serde(rename = "in")]
        values: Vec<String>,
    },
    Not {
        side: RawSide,
        field: String,
        not: String,
    },
    AtLeast {
        side: RawSide,
        field: String,
        at_least: f64,
    },
    Any {
        any: Vec<RawClause>,
    },
}

impl RawClause {
    fn into_clause(self) -> Result<Clause, String> {
        match self {
            RawClause::Exists { exists } => Ok(Clause::Exists(exists.into())),
            RawClause::In {
                side,
                field,
                values,
            } => {
                if field.trim().is_empty() || values.is_empty() {
                    return Err("in clause requires non-empty field and values".into());
                }
                Ok(Clause::In {
                    side: side.into(),
                    field,
                    values,
                })
            }
            RawClause::Not { side, field, not } => {
                if field.trim().is_empty() {
                    return Err("not clause requires non-empty field".into());
                }
                Ok(Clause::Not {
                    side: side.into(),
                    field,
                    value: not,
                })
            }
            RawClause::AtLeast {
                side,
                field,
                at_least,
            } => {
                if field.trim().is_empty() || !at_least.is_finite() {
                    return Err("at_least clause requires non-empty field and finite number".into());
                }
                Ok(Clause::AtLeast {
                    side: side.into(),
                    field,
                    number: at_least,
                })
            }
            RawClause::Any { any } => {
                if any.is_empty() {
                    return Err("any clause requires at least one sub-clause".into());
                }
                let clauses = any
                    .into_iter()
                    .map(RawClause::into_clause)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Clause::Any(clauses))
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRefetch {
    view: String,
    #[serde(default)]
    arguments: Map<String, Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawNotification {
    id: String,
    #[serde(default)]
    capability: Option<String>,
    key: String,
    #[serde(default)]
    rows: Option<String>,
    alert_when: Vec<RawClause>,
    #[serde(default)]
    keep: Vec<String>,
    #[serde(default)]
    show: Vec<String>,
    #[serde(default)]
    refetch: Option<RawRefetch>,
    #[serde(default)]
    message_template: Option<String>,
    #[serde(default)]
    retain_seconds: Option<u64>,
}

fn render_template(template: &str, row: &Map<String, Value>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            out.push('{');
            rest = after;
            continue;
        };
        let name = &after[..close];
        if let Some(val) = row.get(name) {
            out.push_str(&sw_kernel::notify::text(val));
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

pub(crate) fn parse_notification(
    reference: &str,
    raw: RawNotification,
    default_cap: Option<&CapabilityName>,
    default_rows: Option<&str>,
) -> Result<NotificationRule, ExtensionError> {
    if raw.id.trim().is_empty() {
        return Err(refuse(
            "SW_MANIFEST_INCOMPLETE",
            format!("{reference}: notification rule has empty id"),
        ));
    }
    let cap = match raw.capability {
        Some(name) => CapabilityName::new(&name).map_err(|e| {
            refuse(
                "SW_MANIFEST_CAPABILITY_ID",
                format!("{reference}: notification {}: {e}", raw.id),
            )
        })?,
        None => default_cap.cloned().ok_or_else(|| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: notification {} names no capability", raw.id),
            )
        })?,
    };
    let rows = match raw.rows {
        Some(r) => r,
        None => default_rows.map(str::to_owned).ok_or_else(|| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: notification {} names no rows pointer", raw.id),
            )
        })?,
    };
    check_pointer(reference, "notification.rows", &rows)?;
    if !raw.key.contains('{') || !raw.key.contains('}') {
        return Err(refuse(
            "SW_MANIFEST_INCOMPLETE",
            format!(
                "{reference}: notification {} key template {:?} names no {{field}}",
                raw.id, raw.key
            ),
        ));
    }
    if raw.alert_when.is_empty() {
        return Err(refuse(
            "SW_MANIFEST_INCOMPLETE",
            format!("{reference}: notification {} has empty alert_when", raw.id),
        ));
    }
    let clauses = raw
        .alert_when
        .into_iter()
        .map(RawClause::into_clause)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            refuse(
                "SW_MANIFEST_INCOMPLETE",
                format!("{reference}: notification {}: {e}", raw.id),
            )
        })?;
    let refetch = raw.refetch.map(|r| Refetch {
        view: r.view,
        arguments: r.arguments,
    });
    let message = raw.message_template.map(|tpl| {
        Arc::new(move |row: &Map<String, Value>| render_template(&tpl, row))
            as sw_kernel::notify::Message
    });
    let retain = raw
        .retain_seconds
        .map(|s| SignedDuration::from_secs(i64::try_from(s).unwrap_or(i64::MAX)));
    Ok(NotificationRule {
        id: raw.id,
        source: RuleSource::Capability(cap),
        key: raw.key,
        rows,
        alert_when: Predicate(clauses),
        keep: raw.keep,
        show: raw.show,
        refetch,
        message,
        retain,
    })
}

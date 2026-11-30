//! Pass conditions as typed expressions (rust-workspace.md, "Strict loading"): a line such
//! as `provider.effects.start.count == 1` parses into a [`Query`], a [`Comparison`] and a
//! [`Literal`], with `throughout` when it must hold after every step. A line the parser
//! does not understand is a load error.

use serde::{Deserialize, Deserializer};
use sw_kernel::EntryKind;

/// How a measured value compares with the literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Eq,
    Ne,
    Ge,
    Gt,
    Le,
    Lt,
}

impl Comparison {
    pub fn parse(text: &str) -> Result<Comparison, String> {
        Ok(match text {
            "==" => Comparison::Eq,
            "!=" => Comparison::Ne,
            ">=" => Comparison::Ge,
            ">" => Comparison::Gt,
            "<=" => Comparison::Le,
            "<" => Comparison::Lt,
            _ => return Err(format!("{text:?} is not a comparison")),
        })
    }

    pub fn holds(self, got: u64, want: u64) -> bool {
        match self {
            Comparison::Eq => got == want,
            Comparison::Ne => got != want,
            Comparison::Ge => got >= want,
            Comparison::Gt => got > want,
            Comparison::Le => got <= want,
            Comparison::Lt => got < want,
        }
    }
}

/// What a pass condition measures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    /// `provider.effects.<action>.count`: the truth ledger's effects of one action.
    ProviderEffects { action: String },
    /// `provider.reads.count`.
    ProviderReads,
    /// `provider.truth.effects(operation=<path>).count`.
    ProviderTruthEffects { operation: String },
    /// `operations.count(key=<key>)`: Operations accepted under the key on every daemon.
    OperationsByKey { key: String },
    /// `operations.count(capability=<name>)`.
    OperationsByCapability { capability: String },
    /// `operations.get(key=<key>).state`.
    OperationState { key: String },
    /// `client.drafts.unsent.count`.
    UnsentDrafts,
    /// `leases.<kind>.holder_authority`.
    LeaseHolder { kind: String },
    /// `journal.entries(kind=<kind>, operation=<key>).count`.
    JournalEntries { kind: EntryKind, operation: String },
    /// `journal.applied(operation=<path>, key=<key>).count`.
    JournalApplied { operation: String, key: String },
    /// `workspace.generation(<id>)`.
    WorkspaceGeneration { workspace: String },
    /// `consumer(<name>).received.count`.
    ConsumerReceived { name: String },
    /// `consumer(<name>).stale.count`.
    ConsumerStale { name: String },
    /// `owners(resource=<id>).count`.
    Owners { resource: String },
}

/// The value a query is compared with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Literal {
    Number(u64),
    Word(String),
}

/// One pass condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassCheck {
    pub text: String,
    pub query: Query,
    pub comparison: Comparison,
    pub literal: Literal,
    /// It must hold after every step, not only at the end.
    pub throughout: bool,
}

impl<'de> Deserialize<'de> for PassCheck {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        PassCheck::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The arguments of a call such as `count(key=build)`: named, or one positional.
fn call<'a>(segment: &'a str, name: &str) -> Option<Vec<(Option<&'a str>, &'a str)>> {
    let inner = segment
        .strip_prefix(name)?
        .strip_prefix('(')?
        .strip_suffix(')')?;
    Some(
        inner
            .split(',')
            .map(str::trim)
            .map(|arg| match arg.split_once('=') {
                Some((k, v)) => (Some(k.trim()), v.trim()),
                None => (None, arg),
            })
            .collect(),
    )
}

fn named<'a>(args: &[(Option<&'a str>, &'a str)], names: &[&str]) -> Option<Vec<&'a str>> {
    if args.len() != names.len() {
        return None;
    }
    names
        .iter()
        .map(|n| {
            args.iter()
                .find(|(k, _)| *k == Some(n))
                .map(|(_, v)| *v)
                .filter(|v| !v.is_empty())
        })
        .collect()
}

/// Splits a query on the dots outside parentheses.
fn segments(query: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in query.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '.' if depth == 0 => {
                out.push(&query[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&query[start..]);
    out
}

fn query(text: &str) -> Option<Query> {
    let parts = segments(text);
    let one = |segment: &str, name: &str, arg: &str| -> Option<String> {
        named(&call(segment, name)?, &[arg]).map(|v| v[0].to_owned())
    };
    let positional = |segment: &str, name: &str| -> Option<String> {
        match call(segment, name)?.as_slice() {
            [(None, value)] if !value.is_empty() => Some((*value).to_owned()),
            _ => None,
        }
    };
    Some(match parts.as_slice() {
        ["provider", "effects", action, "count"] => Query::ProviderEffects {
            action: (*action).to_owned(),
        },
        ["provider", "reads", "count"] => Query::ProviderReads,
        ["provider", "truth", effects, "count"] => Query::ProviderTruthEffects {
            operation: one(effects, "effects", "operation")?,
        },
        ["operations", count] if count.starts_with("count(key=") => Query::OperationsByKey {
            key: one(count, "count", "key")?,
        },
        ["operations", count] => Query::OperationsByCapability {
            capability: one(count, "count", "capability")?,
        },
        ["operations", get, "state"] => Query::OperationState {
            key: one(get, "get", "key")?,
        },
        ["client", "drafts", "unsent", "count"] => Query::UnsentDrafts,
        ["leases", kind, "holder_authority"] => Query::LeaseHolder {
            kind: (*kind).to_owned(),
        },
        ["journal", entries, "count"] if entries.starts_with("entries(") => {
            let args = named(&call(entries, "entries")?, &["kind", "operation"])?;
            let kind: EntryKind =
                serde_json::from_value(serde_json::Value::String(args[0].to_owned())).ok()?;
            Query::JournalEntries {
                kind,
                operation: args[1].to_owned(),
            }
        }
        ["journal", applied, "count"] => {
            let args = named(&call(applied, "applied")?, &["operation", "key"])?;
            Query::JournalApplied {
                operation: args[0].to_owned(),
                key: args[1].to_owned(),
            }
        }
        ["workspace", generation] => Query::WorkspaceGeneration {
            workspace: positional(generation, "generation")?,
        },
        [consumer, "received", "count"] => Query::ConsumerReceived {
            name: positional(consumer, "consumer")?,
        },
        [consumer, "stale", "count"] => Query::ConsumerStale {
            name: positional(consumer, "consumer")?,
        },
        [owners, "count"] => Query::Owners {
            resource: one(owners, "owners", "resource")?,
        },
        _ => return None,
    })
}

impl PassCheck {
    pub fn parse(text: &str) -> Result<PassCheck, String> {
        let not_read = || format!("pass condition {text:?} is not one the runner reads");
        let trimmed = text.trim();
        let (rest, throughout) = match trimmed.strip_suffix(" throughout") {
            Some(rest) => (rest.trim_end(), true),
            None => (trimmed, false),
        };
        let mut words = rest.rsplitn(3, ' ');
        let (Some(literal), Some(op), Some(q)) = (words.next(), words.next(), words.next()) else {
            return Err(not_read());
        };
        let q = q.trim();
        let comparison = Comparison::parse(op).map_err(|_| not_read())?;
        let query = query(q).ok_or_else(not_read)?;
        let literal = match literal.parse::<u64>() {
            Ok(n) => Literal::Number(n),
            Err(_)
                if literal
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_') =>
            {
                Literal::Word((*literal).to_owned())
            }
            Err(_) => return Err(not_read()),
        };
        Ok(PassCheck {
            text: text.to_owned(),
            query,
            comparison,
            literal,
            throughout,
        })
    }

    /// Whether the Rust runner evaluates it.
    pub fn executed(&self) -> bool {
        matches!(
            (&self.query, self.throughout),
            (Query::ProviderEffects { .. }, false)
                | (Query::ProviderReads, false)
                | (Query::OperationsByKey { .. }, false)
                | (Query::OperationsByCapability { .. }, false)
                | (Query::OperationState { .. }, false)
                | (Query::UnsentDrafts, false)
                | (Query::JournalEntries { .. }, false)
                | (Query::LeaseHolder { .. }, true)
                | (Query::ConsumerReceived { .. }, false)
                | (Query::ConsumerStale { .. }, false)
                | (Query::JournalApplied { .. }, false)
                | (Query::WorkspaceGeneration { .. }, false)
                | (Query::Owners { .. }, false)
                | (Query::ProviderTruthEffects { .. }, false)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_form_the_files_use_parses_and_anything_else_is_refused() {
        for text in [
            "provider.effects.start.count == 1",
            "operations.count(key=phone-1-start-int-9313) == 1",
            "client.drafts.unsent.count == 0",
            "leases.workflow.holder_authority == dmn_B throughout",
            "operations.get(key=flaky).state == faulted",
            "journal.entries(kind=effect_begun, operation=flaky).count == 6",
            "operations.count(capability=fleet.list.v1) == 3",
            "journal.applied(operation=suite-1, key=queue-smoke).count == 1",
            "workspace.generation(apple/int-9313#app-api@agent-b) == 1",
            "consumer(sw-vpnd).received.count == 2",
            "owners(resource=apple/int-9313).count == 1",
            "provider.truth.effects(operation=start-9500).count == 1",
            "provider.reads.count == 3",
        ] {
            assert!(PassCheck::parse(text).is_ok(), "{text}");
        }
        for text in [
            "provider.effect.start.count == 1",
            "operations.count(id=x) == 1",
            "journal.entries(kind=begun, operation=x).count == 1",
            "client.drafts.unsent.count = 0",
            "client.drafts.unsent.count == 0 always",
        ] {
            assert!(PassCheck::parse(text).is_err(), "{text}");
        }
        let check =
            PassCheck::parse("journal.entries(kind=effect_begun, operation=flaky).count == 6")
                .unwrap();
        assert_eq!(
            check.query,
            Query::JournalEntries {
                kind: EntryKind::EffectBegun,
                operation: "flaky".into()
            }
        );
        assert_eq!(check.literal, Literal::Number(6));
    }
}

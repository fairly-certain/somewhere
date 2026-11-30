//! What an answer says to do next (notes/2026-11-08-next-action-audit.md). Every reason a
//! caller can be answered with names the next action: a capability to call, a View to
//! read, a `forge` command, or the retry of the same call with the same key. A refusal says
//! it where it is raised, with [`Refusal::with_hint`], measured against its bound where it
//! has one. Each crate also lists a [`Hint`] for every reason it writes, and that hint is
//! what a refusal or a failed Operation says when its site said nothing. [`check`] is the
//! small grammar every hint is held to.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::Refusal;

/// The next action for one reason, said when the site that raised it said none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hint {
    pub reason: &'static str,
    pub next: &'static str,
}

/// The most bytes a hint's next action may hold.
pub const MAX_HINT_BYTES: usize = 240;

/// A hint for `reason`. Every hint list is a `const`, so a next action over
/// [`MAX_HINT_BYTES`] fails to compile.
pub const fn hint(reason: &'static str, next: &'static str) -> Hint {
    assert!(
        next.len() <= MAX_HINT_BYTES,
        "a hint's next action is over 240 bytes"
    );
    Hint { reason, next }
}

/// The hints a daemon answers with, by reason: the kernel's own and those its composition
/// adds. The first hint added for a reason holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hints {
    by_reason: BTreeMap<&'static str, &'static str>,
    twice: Vec<&'static str>,
}

/// The kernel's own hints: its reasons', its workspace's and its store's.
pub const KERNEL: &[&[Hint]] = &[crate::reason::HINTS, crate::workspace::HINTS, STORE];

/// The next action of the store's reasons, which the kernel answers with when its store
/// fails under a call.
const STORE: &[Hint] = &[
    hint(
        "SW_STORE_FAILED",
        "If the volume that holds swd.db is full, free space, then retry the same call with the same key. swd writes the failure to its standard error: journalctl --user -u swd shows it.",
    ),
    hint(
        "SW_STORE_LOCKED",
        "Another swd holds the store: sw daemon status shows which one runs.",
    ),
    hint(
        "SW_STORE_FOREIGN",
        "The store was written by another daemon: sw daemon status names the one this host runs and its store.",
    ),
    hint(
        "SW_STORE_NEWER",
        "A newer swd wrote the store, and a store is never downgraded: install that build or a later one with sw daemon install.",
    ),
    hint(
        "SW_STORE_CATALOGUE",
        "Read the daemon View for this build; install the build that wrote the store with sw daemon install.",
    ),
];

impl Hints {
    /// The kernel's own hints.
    pub fn kernel() -> Self {
        let mut hints = Self::default();
        for list in KERNEL {
            hints.add(list);
        }
        hints
    }

    /// These hints and `hints`.
    #[must_use]
    pub fn with(mut self, hints: &[Hint]) -> Self {
        self.add(hints);
        self
    }

    /// Adds `hints`; a reason named already keeps its first hint and is recorded as named
    /// twice.
    pub fn add(&mut self, hints: &[Hint]) {
        for h in hints {
            if self.by_reason.contains_key(h.reason) {
                self.twice.push(h.reason);
            } else {
                self.by_reason.insert(h.reason, h.next);
            }
        }
    }

    /// The hint for `reason`.
    pub fn get(&self, reason: &str) -> Option<&'static str> {
        self.by_reason.get(reason).copied()
    }

    /// Every reason with its hint, in reason order.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        self.by_reason.iter().map(|(r, n)| (*r, *n))
    }

    /// The reasons more than one list named.
    pub fn twice(&self) -> &[&'static str] {
        &self.twice
    }

    /// `refusal` with its reason's hint when its site gave none.
    pub fn complete(&self, refusal: &Refusal) -> Refusal {
        let mut out = refusal.clone();
        if out.hint.is_none() {
            out.hint = self.get(refusal.reason.as_str()).map(str::to_owned);
        }
        out
    }
}

/// What a hint may name: the capabilities and Views this daemon serves and the `forge`
/// commands the CLI has.
#[derive(Debug, Clone, Default)]
pub struct Known {
    pub capabilities: BTreeSet<String>,
    pub views: BTreeSet<String>,
    pub commands: BTreeSet<String>,
}

/// One thing a hint names as the next action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    Capability(String),
    View(String),
    Command(String),
    /// The same call again with the same key.
    Retry,
}

/// The phrase a retry is said in: the same call, with the same key, reaches the same
/// Operation.
pub const RETRY: &str = "the same call with the same key";

/// Words that stand before " View" without naming one.
const NOT_A_VIEW: &[&str] = &[
    "a", "the", "this", "that", "its", "each", "one", "every", "any",
];

fn is_name_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_'
}

/// Everything `hint` names, in order.
pub fn named(hint: &str) -> Vec<Named> {
    let mut out = Vec::new();
    let lower = hint.to_lowercase();
    if lower.contains(RETRY) || lower.contains("same intent key") {
        out.push(Named::Retry);
    }
    let bytes = hint.as_bytes();
    let mut i = 0;
    while i < hint.len() {
        let rest = &hint[i..];
        if let Some(after) = rest.strip_prefix("sw://views/") {
            let name: String = after.chars().take_while(|c| is_name_char(*c)).collect();
            i += "sw://views/".len() + name.len();
            out.push(Named::View(name));
            continue;
        }
        if rest.starts_with("sw://evidence/") {
            i += "sw://evidence/".len();
            out.push(Named::View("evidence".into()));
            continue;
        }
        let at_word = i
            .checked_sub(1)
            .and_then(|prev| bytes.get(prev))
            .is_none_or(|&b| {
                let before = b as char;
                !(before.is_ascii_alphanumeric() || matches!(before, '-' | '_' | '.' | '/' | '\''))
            });
        if at_word
            && let Some((prefix, after)) = rest
                .strip_prefix("sw ")
                .map(|a| ("sw ", a))
                .or_else(|| rest.strip_prefix("forge ").map(|a| ("forge ", a)))
        {
            let command: String = after.chars().take_while(|c| is_name_char(*c)).collect();
            if !command.is_empty() {
                i += prefix.len() + command.len();
                out.push(Named::Command(command));
                continue;
            }
        }
        if at_word && rest.starts_with(|c: char| c.is_ascii_lowercase()) {
            let token: String = rest
                .chars()
                .take_while(|c| {
                    is_name_char(*c) || *c == '.' || *c == '<' || *c == '>' || *c == '|'
                })
                .collect();
            let token = token.trim_end_matches('.');
            if let Some((stem, version)) = token.rsplit_once(".v")
                && stem.contains('.')
                && !version.is_empty()
                && version.chars().all(|c| c.is_ascii_digit())
            {
                if !token.contains('<') {
                    out.push(Named::Capability(token.to_owned()));
                }
                i += token.len();
                continue;
            }
            let word: String = rest.chars().take_while(|c| is_name_char(*c)).collect();
            let after = &rest[word.len()..];
            if after.starts_with(" View")
                && !after.starts_with(" Views")
                && !NOT_A_VIEW.contains(&word.as_str())
            {
                out.push(Named::View(word.clone()));
            }
            i += word.len().max(1);
            continue;
        }
        i += rest.chars().next().map_or(1, char::len_utf8);
    }
    out
}

/// Whether `hint` names a next action, and only actions that exist: at least one
/// capability, View, `forge` command or the retry, and every capability, View and command
/// it names known.
pub fn check(hint: &str, known: &Known) -> Result<(), String> {
    let names = named(hint);
    if names.is_empty() {
        return Err(format!(
            "names no capability, View, sw command or \"{RETRY}\""
        ));
    }
    for name in names {
        match name {
            Named::Capability(c) if !known.capabilities.contains(&c) => {
                return Err(format!("names {c}, which is not a registered capability"));
            }
            Named::View(v) if !known.views.contains(&v) => {
                return Err(format!(
                    "names the {v} View, which this daemon does not serve"
                ));
            }
            Named::Command(c) if !known.commands.contains(&c) => {
                return Err(format!("names sw {c}, which is not a sw command"));
            }
            Named::Capability(_) | Named::View(_) | Named::Command(_) | Named::Retry => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known() -> Known {
        Known {
            capabilities: ["machine.start.v1", "kernel.operation.note.v1"]
                .map(str::to_owned)
                .into(),
            views: ["machines", "operation", "evidence"]
                .map(str::to_owned)
                .into(),
            commands: ["agent", "mcp"].map(str::to_owned).into(),
        }
    }

    #[test]
    fn a_hint_names_capabilities_views_commands_and_the_retry() {
        assert_eq!(
            named("Read the machines View, then call machine.start.v1."),
            [
                Named::View("machines".into()),
                Named::Capability("machine.start.v1".into())
            ]
        );
        assert_eq!(
            named("Read sw://views/operation?operation=<op_ID>; sw agent grant widens it."),
            [
                Named::View("operation".into()),
                Named::Command("agent".into())
            ]
        );
        assert_eq!(
            named("Retry the same call with the same key."),
            [Named::Retry]
        );
        // A placeholder in a capability is a family of them, not one to check.
        assert!(named("kernel.operation.<cancel|steer>.v1").is_empty());
        // swd, config.toml and forge-eval are not commands.
        assert!(named("swd reads config.toml beside forge-eval").is_empty());
        assert!(named("Read the Views in this View.").is_empty());
        // A possessive is not a View's name.
        assert!(named("Read the target's View.").is_empty());
    }

    #[test]
    fn a_hint_that_names_nothing_or_something_unknown_fails() {
        let known = known();
        assert!(check("Read the machines View.", &known).is_ok());
        assert!(check("Retry the same call with the same key.", &known).is_ok());
        assert!(check("Check the configuration.", &known).is_err());
        let unknown = check("Call machine.wake.v1.", &known).unwrap_err();
        assert!(unknown.contains("machine.wake.v1"), "{unknown}");
        assert!(check("Read the notes View.", &known).is_err());
        assert!(check("Run sw fleet.", &known).is_err());
    }

    #[test]
    fn a_refusal_without_a_hint_takes_its_reasons() {
        let hints = Hints::default().with(&[hint("SW_X", "Read the machines View.")]);
        let bare = Refusal::new(crate::Code::Failed, crate::Reason::new("SW_X"), "x");
        assert_eq!(
            hints.complete(&bare).hint.as_deref(),
            Some("Read the machines View.")
        );
        let own = bare.clone().with_hint("Call machine.start.v1.");
        assert_eq!(
            hints.complete(&own).hint.as_deref(),
            Some("Call machine.start.v1.")
        );
        let twice = Hints::default()
            .with(&[hint("SW_X", "a")])
            .with(&[hint("SW_X", "b")]);
        assert_eq!(
            (twice.get("SW_X"), twice.twice()),
            (Some("a"), &["SW_X"][..])
        );
    }
}

//! [`Described`]: a verb's descriptor, with its summary and its selection guidance required.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_kernel_types::describe::{CliHint, Describe, Prerequisite};

/// Expected latency class of a verb, for timeouts, task polling, and UI progress hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyClass {
    /// Sub-second local or cached call.
    Instant,
    /// Seconds-scale interactive call.
    Interactive,
    /// Multi-second to multi-minute operation suited to task polling and progress updates.
    Long,
}

/// Optional declarative operational metadata carried on a [`Described`] descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerbHints {
    /// Explicit override for whether the verb may destroy or overwrite work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destructive: Option<bool>,
    /// Whether the verb's effect can be undone or reverted cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reversible: Option<bool>,
    /// Expected execution latency class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_class: Option<LatencyClass>,
}

/// What a verb does, when to use it and when not, what it needs first, one example and
/// what each argument means: the registry View's descriptor. The summary and the use-when
/// guidance are required; a capability the daemon runs itself says so in its guidance,
/// beginning [`sw_kernel_types::describe::NEVER_DIRECTLY`].
#[derive(Debug, Clone, PartialEq)]
pub struct Described {
    summary: String,
    use_when: String,
    avoid_when: Option<String>,
    prerequisites: Vec<Prerequisite>,
    example: Option<Value>,
    arguments: BTreeMap<String, String>,
    cli: Option<CliHint>,
    destructive: Option<bool>,
    reversible: Option<bool>,
    latency_class: Option<LatencyClass>,
}

impl Described {
    /// A descriptor with its two required members.
    pub fn new(summary: impl Into<String>, use_when: impl Into<String>) -> Self {
        Self {
            summary: summary.into(),
            use_when: use_when.into(),
            avoid_when: None,
            prerequisites: Vec::new(),
            example: None,
            arguments: BTreeMap::new(),
            cli: None,
            destructive: None,
            reversible: None,
            latency_class: None,
        }
    }

    /// When another capability serves better.
    #[must_use]
    pub fn avoid_when(mut self, text: impl Into<String>) -> Self {
        self.avoid_when = Some(text.into());
        self
    }

    /// What must hold before it is called.
    #[must_use]
    pub fn prerequisite(mut self, name: impl Into<String>, detail: Option<&str>) -> Self {
        self.prerequisites.push(Prerequisite {
            name: name.into(),
            detail: detail.map(str::to_owned),
        });
        self
    }

    /// One bounded example of the arguments.
    #[must_use]
    pub fn example(mut self, example: Value) -> Self {
        self.example = Some(example);
        self
    }

    /// What each argument means, by name.
    #[must_use]
    pub fn arguments(mut self, pairs: &[(&str, &str)]) -> Self {
        self.arguments = sw_kernel_types::describe::arguments(pairs);
        self
    }

    /// Optional CLI command path, positional arguments and table columns.
    #[must_use]
    pub fn cli(mut self, hint: CliHint) -> Self {
        self.cli = Some(hint);
        self
    }

    /// Explicitly declares whether this verb may destroy or overwrite work.
    #[must_use]
    pub fn destructive(mut self, destructive: bool) -> Self {
        self.destructive = Some(destructive);
        self
    }

    /// Explicitly declares whether this verb's effect can be undone or reverted cleanly.
    #[must_use]
    pub fn reversible(mut self, reversible: bool) -> Self {
        self.reversible = Some(reversible);
        self
    }

    /// Declares this verb's expected execution latency class.
    #[must_use]
    pub fn latency_class(mut self, latency_class: LatencyClass) -> Self {
        self.latency_class = Some(latency_class);
        self
    }

    /// Explicit destructiveness declaration, if set.
    #[must_use]
    pub fn is_destructive(&self) -> Option<bool> {
        self.destructive
    }

    /// Explicit reversibility declaration, if set.
    #[must_use]
    pub fn is_reversible(&self) -> Option<bool> {
        self.reversible
    }

    /// Declared latency class, if set.
    #[must_use]
    pub fn latency(&self) -> Option<LatencyClass> {
        self.latency_class
    }

    /// Serializable view of the optional declarative operational metadata.
    #[must_use]
    pub fn hints(&self) -> VerbHints {
        VerbHints {
            destructive: self.destructive,
            reversible: self.reversible,
            latency_class: self.latency_class,
        }
    }
}

impl From<Described> for Describe {
    fn from(d: Described) -> Self {
        Describe {
            summary: d.summary,
            use_when: Some(d.use_when),
            avoid_when: d.avoid_when,
            prerequisites: d.prerequisites,
            example: d.example,
            arguments: d.arguments,
            cli: d.cli,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn described_declarative_metadata_is_optional_and_skips_none_on_wire() {
        let plain = Described::new("Read something.", "Always.");
        assert_eq!(plain.is_destructive(), None);
        assert_eq!(plain.is_reversible(), None);
        assert_eq!(plain.latency(), None);
        assert_eq!(
            serde_json::to_value(plain.hints()).expect("serialize empty hints"),
            json!({})
        );

        let annotated = Described::new("Revert a patch.", "When rolling back.")
            .destructive(true)
            .reversible(true)
            .latency_class(LatencyClass::Interactive);
        assert_eq!(annotated.is_destructive(), Some(true));
        assert_eq!(annotated.is_reversible(), Some(true));
        assert_eq!(annotated.latency(), Some(LatencyClass::Interactive));
        let wire = serde_json::to_value(annotated.hints()).expect("serialize hints");
        assert_eq!(
            wire,
            json!({
                "destructive": true,
                "reversible": true,
                "latency_class": "interactive",
            })
        );
        let roundtrip: VerbHints = serde_json::from_value(wire).expect("deserialize hints");
        assert_eq!(roundtrip, annotated.hints());

        let legacy: VerbHints = serde_json::from_value(json!({})).expect("backwards compat");
        assert_eq!(legacy, VerbHints::default());

        // Still converts cleanly into kernel Describe without breaking existing verbs.
        let describe: Describe = annotated.into();
        assert_eq!(describe.summary, "Revert a patch.");
    }
}

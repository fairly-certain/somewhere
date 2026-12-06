//! [`Described`]: a verb's descriptor, with its summary and its selection guidance required.

use std::collections::BTreeMap;

use serde_json::Value;
use sw_kernel_types::describe::{CliHint, Describe, Prerequisite};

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
    use super::*;

    #[test]
    fn described_converts_into_kernel_describe() {
        let describe: Describe = Described::new("Read something.", "Always.")
            .avoid_when("Never.")
            .into();
        assert_eq!(describe.summary, "Read something.");
        assert_eq!(describe.use_when.as_deref(), Some("Always."));
        assert_eq!(describe.avoid_when.as_deref(), Some("Never."));
    }
}

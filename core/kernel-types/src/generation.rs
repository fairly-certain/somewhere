//! Generations (kernel.md, Generation; fixtures decision 4): one struct with a named field
//! per subject. The same object is an Operation's `pinned` and a Decision's `pinned`. A
//! precondition is "Generation equals", and a stale one reports `expected` and `current`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sw_digest::{Bundle, Digest, Fold, Policy, Prompt, Recovery, Schema};

use crate::cursor::Epoch;
use crate::wire;

/// The tuple an Operation pinned at acceptance. Integers are monotonic per subject; digests
/// identify content. A subject the Operation did not read is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_registry: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire::opt_digest"
    )]
    pub bundle: Option<Digest<Bundle>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire::opt_digest"
    )]
    pub schema_in: Option<Digest<Schema>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire::opt_digest"
    )]
    pub schema_out: Option<Digest<Schema>>,
    /// The recovery revision (durability design, "Preserve meaning through an upgrade"): what
    /// the Operation's interrupted work means to the build that accepted it. A build resumes
    /// it only when this is its own revision or one an interrupted history proves
    /// ([`crate::revision`]).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire::opt_digest"
    )]
    pub recovery: Option<Digest<Recovery>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_epoch: Option<Epoch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire::opt_digest"
    )]
    pub projection: Option<Digest<Fold>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub protocol: BTreeMap<String, String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire::opt_digest"
    )]
    pub policy: Option<Digest<Policy>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "wire::opt_digest"
    )]
    pub prompt: Option<Digest<Prompt>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// A Generation subject a precondition can name. `protocol` is a map of adapter revisions
/// pinned by the lifetime Operation and is never a precondition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Subject {
    Registry,
    RunRegistry,
    Bundle,
    SchemaIn,
    SchemaOut,
    Recovery,
    Configuration,
    Resource,
    DaemonEpoch,
    Contract,
    Projection,
    Build,
    Policy,
    Prompt,
    Model,
}

impl Subject {
    /// Every subject, in the order the contract lists them.
    pub const ALL: [Subject; 15] = [
        Subject::Registry,
        Subject::RunRegistry,
        Subject::Bundle,
        Subject::SchemaIn,
        Subject::SchemaOut,
        Subject::Recovery,
        Subject::Configuration,
        Subject::Resource,
        Subject::DaemonEpoch,
        Subject::Contract,
        Subject::Projection,
        Subject::Build,
        Subject::Policy,
        Subject::Prompt,
        Subject::Model,
    ];
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Subject::Registry => "registry",
            Subject::RunRegistry => "run_registry",
            Subject::Bundle => "bundle",
            Subject::SchemaIn => "schema_in",
            Subject::SchemaOut => "schema_out",
            Subject::Recovery => "recovery",
            Subject::Configuration => "configuration",
            Subject::Resource => "resource",
            Subject::DaemonEpoch => "daemon_epoch",
            Subject::Contract => "contract",
            Subject::Projection => "projection",
            Subject::Build => "build",
            Subject::Policy => "policy",
            Subject::Prompt => "prompt",
            Subject::Model => "model",
        };
        f.write_str(text)
    }
}

/// One subject's value: a counter, or text that identifies content (a digest, a build or a
/// model). On the wire a counter is a number and content a string.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum GenerationValue {
    Counter(u64),
    Content(String),
}

impl fmt::Display for GenerationValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GenerationValue::Counter(n) => n.fmt(f),
            GenerationValue::Content(text) => f.write_str(text),
        }
    }
}

/// "Generation equals": the only form a precondition takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Precondition {
    Equals(Subject, GenerationValue),
}

/// A precondition that no longer holds: `stale-generation` with what the caller pinned and
/// what holds now. `current` is `None` when the subject is not read at all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GenerationMismatch {
    pub subject: Subject,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub expected: GenerationValue,
    pub current: Option<GenerationValue>,
}

impl Generations {
    /// The value of `subject`, if this tuple pins it.
    pub fn get(&self, subject: Subject) -> Option<GenerationValue> {
        let counter = |n: Option<u64>| n.map(GenerationValue::Counter);
        let content = |s: Option<String>| s.map(GenerationValue::Content);
        match subject {
            Subject::Registry => counter(self.registry),
            Subject::RunRegistry => counter(self.run_registry),
            Subject::Bundle => content(self.bundle.map(|d| d.to_string())),
            Subject::SchemaIn => content(self.schema_in.map(|d| d.to_string())),
            Subject::SchemaOut => content(self.schema_out.map(|d| d.to_string())),
            Subject::Recovery => content(self.recovery.map(|d| d.to_string())),
            Subject::Configuration => counter(self.configuration),
            Subject::Resource => counter(self.resource),
            Subject::DaemonEpoch => counter(self.daemon_epoch.map(Epoch::get)),
            Subject::Contract => counter(self.contract.map(u64::from)),
            Subject::Projection => content(self.projection.map(|d| d.to_string())),
            Subject::Build => content(self.build.clone()),
            Subject::Policy => content(self.policy.map(|d| d.to_string())),
            Subject::Prompt => content(self.prompt.map(|d| d.to_string())),
            Subject::Model => content(self.model.clone()),
        }
    }

    /// Checks every precondition against this tuple, the current one. The first that fails
    /// is the refusal: nothing runs.
    pub fn check(&self, preconditions: &[Precondition]) -> Result<(), GenerationMismatch> {
        for Precondition::Equals(subject, expected) in preconditions {
            let current = self.get(*subject);
            if current.as_ref() != Some(expected) {
                return Err(GenerationMismatch {
                    subject: *subject,
                    id: None,
                    expected: expected.clone(),
                    current,
                });
            }
        }
        Ok(())
    }

    /// Whether this tuple pins nothing.
    pub fn is_empty(&self) -> bool {
        self == &Generations::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Generations {
        serde_json::from_str(
            r#"{"registry":27,"bundle":"sha256:7cc58c8251931ee345e321532ff906b31562eb64968c3bea4c77809eb6b2de74","schema_in":"sha256:4b7a0c9e1d2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b","schema_out":"sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0","configuration":9,"resource":14,"daemon_epoch":3,"contract":7}"#,
        )
        .unwrap()
    }

    #[test]
    fn the_fixture_tuple_reads_every_subject_it_names() {
        let pinned = fixture();
        assert_eq!(
            pinned.get(Subject::Resource),
            Some(GenerationValue::Counter(14))
        );
        assert_eq!(
            pinned.get(Subject::DaemonEpoch),
            Some(GenerationValue::Counter(3))
        );
        assert_eq!(pinned.get(Subject::Policy), None);
        assert!(serde_json::from_str::<Generations>(r#"{"colour":1}"#).is_err());
    }

    #[test]
    fn a_stale_precondition_names_expected_and_current() {
        let pinned = fixture();
        assert_eq!(
            pinned.check(&[Precondition::Equals(
                Subject::Resource,
                GenerationValue::Counter(14)
            )]),
            Ok(())
        );
        let stale = pinned
            .check(&[
                Precondition::Equals(Subject::Registry, GenerationValue::Counter(27)),
                Precondition::Equals(Subject::Resource, GenerationValue::Counter(13)),
            ])
            .unwrap_err();
        assert_eq!(stale.subject, Subject::Resource);
        assert_eq!(stale.expected, GenerationValue::Counter(13));
        assert_eq!(stale.current, Some(GenerationValue::Counter(14)));
        let unread = pinned
            .check(&[Precondition::Equals(
                Subject::Model,
                GenerationValue::Content("m".into()),
            )])
            .unwrap_err();
        assert_eq!(unread.current, None);
    }

    // ast-grep-ignore: proptest-names-an-invariant -- ok(invariant): Pinned::check, a pure function of the tuple and the preconditions
    proptest::proptest! {
        /// A tuple always satisfies the preconditions read from itself, and a precondition
        /// on any value other than the current one is refused with that current value.
        #[test]
        fn a_tuple_satisfies_exactly_its_own_values(
            registry in 0u64..100, resource in 0u64..100, other in 0u64..100,
            subject in proptest::sample::select(&Subject::ALL[..]),
        ) {
            let mut pinned = fixture();
            pinned.registry = Some(registry);
            pinned.resource = Some(resource);
            let own: Vec<Precondition> = Subject::ALL
                .iter()
                .filter_map(|s| pinned.get(*s).map(|v| Precondition::Equals(*s, v)))
                .collect();
            proptest::prop_assert_eq!(pinned.check(&own), Ok(()));
            let expected = GenerationValue::Counter(other);
            let result = pinned.check(&[Precondition::Equals(subject, expected.clone())]);
            if pinned.get(subject) == Some(expected) {
                proptest::prop_assert!(result.is_ok());
            } else {
                let stale = result.unwrap_err();
                proptest::prop_assert_eq!(stale.current, pinned.get(subject));
            }
        }
    }
}

//! The family compose seam and read-only daemon handle: runtime-free and kernel-free.
//! Families register capabilities, Views, schedules, packets, notifications, output readers
//! and planners through [`FamilyRegistrar`] and read Views/Operations through
//! [`FamilyDaemon`] without depending on `forge-kernel` or `forge-core`'s driver loop.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
// The core crates' extra lints in code that is not a test (boundary.toml, [extra_lints]).
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]

mod activity;
mod compose;
mod daemon;
mod error;
mod output;
mod plan;

pub use activity::{ActivityPhase, ActivitySink, OperationActivity};

pub use compose::{
    ComposeError, DAEMON_PROVIDER, FamilyRegistrar, ReadinessStep, Registered, StartRead,
};
pub use daemon::{
    CheckpointSummary, ComposeFuture, DaemonHandle, DaemonInfo, FamilyDaemon, FamilyDaemonSlot,
    OperationSummary, read_view, read_view_page, view_rows,
};
pub use error::{CoreError, reason};
pub use output::{
    OutputBatch, OutputCursor, OutputFuture, OutputLine, OutputReader, OutputRequest, OutputSource,
};
pub use plan::{PlanFuture, Planner};

/// Registers multiple capability declarations onto a [`FamilyRegistrar`].
///
/// Forms:
/// - `register_verbs!(composer, [decl1, decl2, ...])`
/// - `register_verbs!(composer, "family", [Verb1, Verb2, ...])` (expands via `sw_verb`)
#[macro_export]
macro_rules! register_verbs {
    ($composer:expr, [$($decl:expr),* $(,)?]) => {
        $(
            $composer.capability($decl);
        )*
    };
    ($composer:expr, $family:expr, [$($verb:expr),* $(,)?]) => {
        $(
            $composer.capability(sw_verb::complete(sw_verb::declare($verb, $family))?);
        )*
    };
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use sw_kernel_types::{
        CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
        Receipt, SchemaDoc,
    };

    use super::FamilyRegistrar;

    struct NoopExec;

    impl Execute for NoopExec {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Err(EffectError::new(
                    sw_kernel_types::Code::Failed,
                    sw_kernel_types::reason::SW_EFFECT_FAILED,
                    "noop",
                ))
            })
        }
    }

    fn sample_decl(name: &str, provider: &str) -> CapabilityDecl {
        CapabilityDecl::new(
            CapabilityName::new(name).expect("valid capability name"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("valid input schema"),
            SchemaDoc::parse(r#"{"type":"object"}"#).expect("valid output schema"),
            Effect::RepeatableRead(Arc::new(NoopExec)),
            provider,
        )
    }

    /// Minimal stand-in matching `sw_verb::declare(verb, provider)` and
    /// `sw_verb::complete(draft) -> Result<CapabilityDecl, Invalid>`.
    mod sw_verb {
        use super::sample_decl;
        use sw_kernel_types::CapabilityDecl;

        #[derive(Debug, PartialEq, Eq)]
        pub(super) struct Invalid(&'static str);

        pub(super) struct TestVerb {
            pub(super) name: &'static str,
            pub(super) fail: bool,
        }

        pub(super) struct Draft {
            verb: TestVerb,
            provider: String,
        }

        pub(super) fn declare(verb: TestVerb, provider: impl Into<String>) -> Draft {
            Draft {
                verb,
                provider: provider.into(),
            }
        }

        pub(super) fn complete(draft: Draft) -> Result<CapabilityDecl, Invalid> {
            if draft.verb.fail {
                return Err(Invalid("invalid verb declaration"));
            }
            Ok(sample_decl(draft.verb.name, &draft.provider))
        }
    }

    #[test]
    fn register_verbs_registers_declared_capabilities() {
        let mut composer = FamilyRegistrar::new();
        let d1 = sample_decl("test.alpha.v1", "local");
        let d2 = sample_decl("test.beta.v1", "local");
        register_verbs!(composer, [d1, d2]);

        let names: Vec<_> = composer
            .into_registered()
            .capabilities
            .into_iter()
            .map(|d| d.name.as_str().to_owned())
            .collect();
        assert_eq!(names, vec!["test.alpha.v1", "test.beta.v1"]);
    }

    #[test]
    fn register_verbs_verb_arm_completes_and_propagates_errors() {
        fn register_ok() -> Result<Vec<(String, String)>, sw_verb::Invalid> {
            let mut composer = FamilyRegistrar::new();
            let v1 = sw_verb::TestVerb {
                name: "test.one.v1",
                fail: false,
            };
            let v2 = sw_verb::TestVerb {
                name: "test.two.v1",
                fail: false,
            };
            register_verbs!(composer, "test-family", [v1, v2]);
            Ok(composer
                .into_registered()
                .capabilities
                .into_iter()
                .map(|d| (d.name.as_str().to_owned(), d.provider))
                .collect())
        }

        let registered = register_ok().expect("valid verbs register");
        assert_eq!(
            registered,
            vec![
                ("test.one.v1".to_owned(), "test-family".to_owned()),
                ("test.two.v1".to_owned(), "test-family".to_owned()),
            ]
        );

        fn register_err() -> Result<(), sw_verb::Invalid> {
            let mut composer = FamilyRegistrar::new();
            let bad = sw_verb::TestVerb {
                name: "test.bad.v1",
                fail: true,
            };
            register_verbs!(composer, "test-family", [bad]);
            Ok(())
        }

        assert!(register_err().is_err());
    }
}

//! The provider conformance suite over the fake kind: every line passes, and each broken
//! variant fails the line that names its defect, so the suite is not vacuous.

#![cfg(feature = "faults")]

use std::sync::Arc;

use serde_json::json;
use sw_compute::{InstanceId, ManualClock};
use sw_conformance::{self as conformance, Harness, Line, Outcome, Report};
use sw_provider_fake::broken::{self, Broken};

fn harness() -> Harness {
    let clock = Arc::new(ManualClock::new(
        "2026-11-05T09:00:00Z".parse().expect("an instant"),
    ));
    let mut harness = Harness::new(InstanceId::new("conformance").expect("an ID"), clock);
    // A paused machine takes neither a start nor a stop, which the unsupported-actions line
    // holds the kind to.
    harness.configuration = json!({"resources": [
        {"name": "seeded"},
        {"name": "paused", "state": "paused"},
    ]});
    harness.seeded = Some("seeded".into());
    // The fake binds a channel by name only, so any two directories do.
    harness.channels = Some(["/fake/channel-a".into(), "/fake/channel-b".into()]);
    harness.synthetic_executor = true;
    harness
}

fn print(report: &Report) {
    eprint!("{report}");
}

#[test]
fn every_conformance_line_passes_over_the_fake() {
    let factory = sw_provider_fake::factory_keeping_providers().expect("the fake's factory");
    let report = conformance::run(factory, harness()).expect("the suite runs");
    print(&report);
    assert_eq!(report.lines.len(), Line::ALL.len());
    for line in &report.lines {
        for (part, outcome) in &line.parts {
            let excused = matches!(
                (line.line, outcome),
                (Line::KilledMidCall, Outcome::Skipped(_))
                    | (Line::CredentialsExpired, Outcome::NotDeclared(_))
                    | (Line::FileTransfer, Outcome::Skipped(_))
            );
            if !excused {
                assert_eq!(*outcome, Outcome::Passed, "{}: {part}", line.line);
            }
        }
    }
}

#[test]
fn every_line_passes_with_nothing_seeded() {
    let factory = sw_provider_fake::factory_keeping_providers().expect("the fake's factory");
    let mut harness = harness();
    harness.configuration = json!({});
    harness.seeded = None;
    let report = conformance::run(factory, harness).expect("the suite runs");
    print(&report);
    assert!(report.failed().is_empty(), "{report}");
}

#[test]
fn each_broken_variant_fails_its_own_line() {
    for (variant, line) in [
        (Broken::DeleteIgnoresGeneration, Line::ExactTargetDeletion),
        (Broken::SilentOutcome, Line::AmbiguousRemoteOutcome),
        (Broken::EmptyWhenFailed, Line::PartialObservation),
        (Broken::DuplicatePerformsTwice, Line::DuplicateIntent),
        (Broken::RefusesNamedStart, Line::UnsupportedActions),
        (Broken::RunStartsTheMachine, Line::RunCommand),
        (Broken::RunLookupAbsentFromState, Line::RunCommand),
        (Broken::CorruptsLargeStdin, Line::LargeBinaryStdin),
        (Broken::TombstoneAfterDelete, Line::PostDeleteVisibility),
        (Broken::MalformedPreviewUrl, Line::PreviewAccess),
        (Broken::DropsMetadata, Line::MetadataAndAttemptLookup),
        (Broken::RejectsTtlCeiling, Line::ServerTtlCeiling),
        (Broken::LeaksAccountScopeSecret, Line::AccountScopePrivacy),
    ] {
        let factory = broken::factory(variant).expect("the broken factory");
        let report = conformance::run(factory, harness()).expect("the suite runs");
        eprintln!("{variant:?}:");
        print(&report);
        assert!(
            report.failed().contains(&line),
            "{variant:?} did not fail {line}:\n{report}"
        );
    }
    assert_eq!(Broken::ALL.len(), 13);
}

#[test]
fn an_instance_with_effects_refused_skips_every_effect_with_its_reason() {
    let factory = sw_provider_fake::factory_keeping_providers().expect("the fake's factory");
    let mut harness = harness();
    harness.no_effects = Some("a live instance: the suite reads only".into());
    let report = conformance::run(factory, harness).expect("the suite runs");
    print(&report);
    assert!(report.failed().is_empty(), "{report}");
    for line in [
        Line::Timeout,
        Line::Cancellation,
        Line::DuplicateIntent,
        Line::ResourceLeaks,
    ] {
        let outcome = report.line(line).map(|l| l.outcome());
        assert!(
            matches!(&outcome, Some(Outcome::Skipped(why)) if why.contains("reads only")),
            "{line}: {outcome:?}"
        );
    }
}

#[test]
fn a_fake_that_forgets_attempts_fails_the_duplicate_intent_line() {
    let factory = sw_provider_fake::factory_with(Arc::new(|_, fake| {
        fake.key_attempts(sw_provider_fake::Attempts::Forgotten);
    }))
    .expect("the fake's factory");
    let report = conformance::run(factory, harness()).expect("the suite runs");
    print(&report);
    assert!(
        report.failed().contains(&Line::DuplicateIntent),
        "a provider without attempt identity performs a repeat again:\n{report}"
    );
}

/// The plain factory builds a new provider for every instance, so the second instance the
/// lookup-after-restart line builds knows nothing of the first: a kind that keeps its work in
/// memory. It reads the first's writes absent, which would run them again, and fails every
/// part (F147).
#[test]
fn a_fake_whose_provider_dies_with_its_instance_fails_the_lookup_after_restart_line() {
    let factory = sw_provider_fake::factory().expect("the fake's factory");
    let report = conformance::run(factory, harness()).expect("the suite runs");
    print(&report);
    let line = report
        .line(Line::LookupAfterRestart)
        .expect("the lookup-after-restart line");
    for part in ["create", "delete", "start", "stop", "capture"] {
        assert!(
            line.parts
                .iter()
                .any(|(p, o)| *p == part && matches!(o, Outcome::Failed(_))),
            "{part} catches a kind that answers from memory:\n{report}"
        );
    }
}

#[test]
fn an_instance_declares_either_class_and_never_widens_its_kinds() {
    use sw_compute::{Deps, InstanceConfig, InstanceRegistry, ProviderKind, RegistryError};
    use sw_kernel_types::ProviderClass;

    let clock = Arc::new(ManualClock::new(
        "2026-11-08T09:00:00Z".parse().expect("an instant"),
    ));
    let deps = Deps::clock(clock);
    let config = |id: &str, class: Option<&str>| InstanceConfig {
        id: InstanceId::new(id).expect("an ID"),
        kind: ProviderKind::new(sw_provider_fake::KIND).expect("a kind"),
        configuration: class.map_or_else(|| json!({}), |c| json!({"class": c})),
    };
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_fake::factory().expect("the fake's factory"))
        .expect("registered");
    let authoritative = registry
        .configure(&config("runtime", Some("authoritative")), &deps)
        .expect("the kind allows it")
        .class
        .clone();
    assert!(authoritative.is_authoritative(), "{authoritative}");
    let evidence = registry
        .configure(&config("listing", None), &deps)
        .expect("the default")
        .class
        .clone();
    assert_eq!(evidence, ProviderClass::EvidenceOnly);

    // A kind declared evidence only refuses an instance that claims more.
    let mut factory = sw_provider_fake::factory().expect("the fake's factory");
    factory.class = ProviderClass::EvidenceOnly;
    let mut registry = InstanceRegistry::new();
    registry.register(factory).expect("registered");
    let refused = registry
        .configure(&config("runtime", Some("authoritative")), &deps)
        .expect_err("an instance never widens its kind's class");
    assert!(
        matches!(refused, RegistryError::ClassWidened { .. }),
        "{refused}"
    );
}

#[test]
fn preview_inconsistent_url_across_repeated_queries_fails_preview_access() {
    use std::sync::atomic::{AtomicU32, Ordering};

    use sw_compute::{Preview, PreviewAccess, ProviderError};
    use sw_kernel_types::EffectFuture;

    struct DriftingPreview(AtomicU32);

    impl Preview for DriftingPreview {
        fn resolve<'a>(
            &'a self,
            machine: &'a str,
            port: u16,
        ) -> EffectFuture<'a, Result<PreviewAccess, ProviderError>> {
            let n = self.0.fetch_add(1, Ordering::SeqCst);
            let url = format!("https://{machine}-{n}.preview.test:{port}");
            Box::pin(std::future::ready(Ok(PreviewAccess {
                url,
                token_protected: false,
                launch_url: None,
                headers: std::collections::BTreeMap::new(),
            })))
        }
    }

    let base = sw_provider_fake::factory_keeping_providers().expect("the fake's factory");
    let build = base.build.clone();
    let factory = sw_compute::Factory {
        build: Arc::new(move |f, c, d| {
            let mut instance = build(f, c, d)?;
            instance.preview = Some(Arc::new(DriftingPreview(AtomicU32::new(0))));
            Ok(instance)
        }),
        ..base
    };
    let report = conformance::run(factory, harness()).expect("the suite runs");
    print(&report);
    let line = report
        .line(Line::PreviewAccess)
        .expect("the preview-access line");
    assert!(
        line.parts
            .iter()
            .any(|(p, o)| *p == "valid_and_consistent_url"
                && matches!(o, Outcome::Failed(why) if why.contains("inconsistent"))),
        "drifting preview URL did not fail valid_and_consistent_url:\n{report}"
    );
}

#[test]
fn exempt_provider_records_ttl_exemption_and_eventual_delete_settles() {
    let factory = sw_provider_fake::factory_keeping_providers().expect("the fake's factory");
    let mut h = harness();
    h.configuration = json!({
        "resources": [{"name": "seeded"}],
        "billing_model": "local_free",
        "server_ttl_exempt": true,
        "post_delete_stale_reads": 2,
    });
    let report = conformance::run(factory, h).expect("the suite runs");
    print(&report);
    assert_eq!(
        report.line(Line::ServerTtlCeiling).map(|l| l.outcome()),
        Some(Outcome::Passed),
        "exempt provider should pass server_ttl_ceiling:\n{report}"
    );
    assert!(
        report
            .notes
            .get("server_ttl_ceiling/ttl_ceiling")
            .is_some_and(|n| n.contains("exempt")),
        "expected exemption note, got {:?}",
        report.notes
    );
    assert_eq!(
        report
            .line(Line::PostDeleteTombstoneStability)
            .map(|l| l.outcome()),
        Some(Outcome::Passed),
        "eventual-consistency 2-poll stale delete should settle cleanly:\n{report}"
    );
    assert_eq!(
        report.line(Line::AccountScopePrivacy).map(|l| l.outcome()),
        Some(Outcome::Passed),
    );
    assert_eq!(
        report
            .line(Line::MetadataAndAttemptLookup)
            .map(|l| l.outcome()),
        Some(Outcome::Passed),
    );
}

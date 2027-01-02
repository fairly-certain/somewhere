//! The Apple kind against the container tools: first the outputs recorded on the Mac on 7
//! November 2026, read as the kind reads them and replayed through its tools, then the
//! instance over a command fake that answers as the recordings do, the host's capacity, and
//! the provider conformance suite over that fake. On a Mac with the tools installed, the
//! listing and the capacity are also read live, which changes nothing.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod tools;

use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{
    Action, CheckLevel, Deps, Executor, Fault, FaultKind, Faults, GuestPath, Instance,
    InstanceConfig, InstanceId, InstanceRegistry, InventoryQuery, LifecycleAction, MachineState,
    ManualClock, OperationContext, ProcessRunner, ProviderError, ProviderKind, ResourceGeneration,
    RunReply, RunRequest, TransitionRequest, reason,
};
use sw_conformance::{self as conformance, Harness, Line, Outcome};
use sw_kernel_types::{CapabilityName, Disposition, EffectFuture, OperationId, RestartCount};
use sw_provider_apple::{Tools, capacity, generation, resource, tools as apple_tools};
use tools::{FakeTools, Replay, recorded};

fn clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(
        "2026-11-07T18:00:00Z".parse().expect("an instant"),
    ))
}

/// Polls `future` with a no-op waker, moving `clock` a second while it waits, as the
/// conformance suite does. Panics when it never answers.
fn settle<T>(clock: &ManualClock, mut future: EffectFuture<'_, T>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..600 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
        clock.advance(SignedDuration::from_secs(1));
    }
    panic!("the call never answered");
}

fn stdout(name: &str) -> String {
    recorded(name)["stdout"]
        .as_str()
        .expect("a recorded output")
        .to_owned()
}

fn instance(
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<ManualClock>,
    configuration: Value,
) -> Instance {
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_apple::factory().expect("the factory"))
        .expect("registered");
    let deps = Deps {
        clock,
        process: Some(runner),
        http: None,
        secrets: None,
    };
    registry
        .configure(
            &InstanceConfig {
                id: InstanceId::new("local").expect("an ID"),
                kind: ProviderKind::new("apple").expect("a kind"),
                configuration,
            },
            &deps,
        )
        .expect("configured")
        .clone()
}

fn context(clock: &ManualClock, seed: u128) -> OperationContext {
    OperationContext::new(
        sw_kernel_types::faults::attempt(
            OperationId::from_parts(sw_compute::Clock::now(clock), seed),
            RestartCount::ZERO,
            1,
        ),
        sw_kernel_types::DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(
            jiff::Timestamp::UNIX_EPOCH,
            1,
        )),
        CapabilityName::new("machine.start.v1").expect("a name"),
        None,
    )
}

fn transition(name: &str, action: LifecycleAction) -> TransitionRequest {
    TransitionRequest {
        resource: name.into(),
        action,
        generation: None,
        force: false,
    }
}

#[test]
fn every_recorded_output_reads_as_the_kind_reads_it() {
    let listed = apple_tools::machines(&stdout("machine-ls")).expect("the listing");
    let names: Vec<(&str, String)> = listed
        .iter()
        .map(|m| (m.id.as_str(), m.state().to_string()))
        .collect();
    assert_eq!(
        names,
        [
            ("base", "stopped".to_owned()),
            ("int-0003-mac", "stopped".to_owned()),
            ("int-0004", "stopped".to_owned())
        ]
    );
    let ticket = &listed[2];
    let reserved = ["base".to_owned()].into();
    let r = resource(ticket, &reserved);
    assert_eq!(r.id.0, "res_apple_int-0004");
    assert_eq!(r.actions, LifecycleAction::both());
    assert!(
        resource(&listed[0], &reserved).actions.is_empty(),
        "the base takes no start and no stop"
    );
    assert_eq!(r.external_id.as_deref(), Some("int-0004"));
    assert_eq!(
        (r.platform.os.as_str(), r.platform.arch.as_str()),
        ("linux", "arm64")
    );
    assert_eq!(r.memory_mib, Some(8192));
    assert_eq!(
        generation(ticket).0,
        u64::try_from(
            "2026-10-23T22:30:15Z"
                .parse::<jiff::Timestamp>()
                .expect("an instant")
                .as_millisecond()
        )
        .expect("positive"),
        "the Generation is the machine's creation"
    );
    assert!(apple_tools::service_running(&stdout("system-status")));

    // Recorded while int-0004 was running under the live wake: the listing and its one
    // runtime helper.
    let running = apple_tools::machines(&stdout("machine-ls-running")).expect("the listing");
    let woken = running
        .iter()
        .find(|m| m.id == "int-0004")
        .expect("int-0004");
    assert_eq!(woken.state(), MachineState::Running);
    assert_eq!(woken.ip_address.as_deref(), Some("192.0.2.27"));
    assert_eq!(
        generation(woken),
        generation(ticket),
        "a wake does not move it"
    );
    let helper = stdout("ps-helper");
    assert_eq!(apple_tools::helpers(&helper, "int-0004").len(), 1);
    assert!(apple_tools::helpers(&helper, "int-000").is_empty());
    assert!(apple_tools::machines("not json").is_err());
    assert!(apple_tools::machines(r#"[{"id":"","status":"stopped"}]"#).is_err());
}

#[test]
fn the_tools_report_the_recorded_refusals_and_take_no_shell() {
    let replay = Replay::of(&[
        "machine-ls",
        "machine-stop-unknown",
        "machine-run-unknown",
        "image-inspect",
        "image-inspect-missing",
    ]);
    let clock = clock();
    let tools = Tools::new(replay.clone(), clock.clone(), apple_tools::CONTAINER.into());
    assert_eq!(
        settle(&clock, Box::pin(tools.list(None)))
            .expect("a listing")
            .len(),
        3
    );
    let stop = settle(&clock, Box::pin(tools.stop("nonexistent-x", None))).expect_err("unknown");
    assert!(stop.not_found() && !stop.ambiguous(), "{stop:?}");
    let probe = settle(&clock, Box::pin(tools.probe("nonexistent-x", None))).expect_err("unknown");
    assert!(probe.not_found(), "{probe:?}");
    settle(
        &clock,
        Box::pin(tools.image("local/somewhere-dev-base:2026-10-15")),
    )
    .expect("held");
    assert!(settle(&clock, Box::pin(tools.image("local/none:1"))).is_err());
    let seen = replay.seen.lock().expect("the log");
    assert!(seen.iter().all(|r| r.program.is_absolute()
        && r.stdin.is_none()
        && r.output_cap > 0
        && r.timeout > SignedDuration::ZERO));
}

#[test]
fn the_capacity_is_read_from_sysctl_and_vm_stat() {
    let recorded = capacity(&stdout("sysctl-memsize"), &stdout("vm-stat")).expect("a reading");
    // 19,327,352,832 bytes, and 20,253 free, 399,295 inactive and 16,616 speculative pages of
    // 16,384 bytes.
    assert_eq!(recorded.total_mib, 18_432);
    assert_eq!(recorded.available_mib, 6_815);
    assert_eq!(recorded.warning, None);

    let pressed = capacity(
        "17179869184\n",
        "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:  1000.\nPages active:  900000.\nPages inactive:  2000.\nPages speculative:  500.\n",
    )
    .expect("a reading");
    assert_eq!((pressed.total_mib, pressed.available_mib), (16_384, 54));
    assert!(pressed.warning.is_some_and(|w| w.contains("pressure")));

    assert!(capacity("", &stdout("vm-stat")).is_err(), "no total");
    assert!(capacity("0", &stdout("vm-stat")).is_err(), "a zero total");
    assert!(
        capacity(&stdout("sysctl-memsize"), "Pages free: 10.\n").is_err(),
        "no page size"
    );
    assert!(
        capacity(
            &stdout("sysctl-memsize"),
            "(page size of 16384 bytes)\nPages free: many.\n"
        )
        .is_err(),
        "an unreadable count"
    );

    let clock = clock();
    let replay = Replay::of(&[
        "sysctl-memsize",
        "vm-stat",
        "system-status",
        "image-inspect",
    ]);
    let apple = instance(
        replay,
        clock.clone(),
        json!({"image": "local/somewhere-dev-base:2026-10-15"}),
    );
    let host = apple.host.as_ref().expect("a host report");
    assert_eq!(settle(&clock, host.capacity()).expect("capacity"), recorded);
    let checks = settle(&clock, host.checks());
    let levels: Vec<(&str, CheckLevel)> =
        checks.iter().map(|c| (c.name.as_str(), c.level)).collect();
    assert_eq!(
        levels,
        [
            ("apple-container", CheckLevel::Ok),
            ("apple-image", CheckLevel::Ok)
        ]
    );
}

#[test]
fn a_host_check_names_what_is_missing() {
    let clock = clock();
    let none = instance(Replay::of(&["system-status"]), clock.clone(), json!({}));
    let checks = settle(&clock, none.host.as_ref().expect("a host").checks());
    assert!(checks[0].holds());
    assert!(!checks[1].holds() && checks[1].message.contains("apple.image"));
    let down = instance(
        Replay::of(&[]),
        clock.clone(),
        json!({"image": "local/none:1"}),
    );
    let checks = settle(&clock, down.host.as_ref().expect("a host").checks());
    assert!(checks.iter().all(|c| !c.holds()), "{checks:?}");
    assert!(checks[0].message.contains("container system status"));
}

#[test]
fn the_inventory_lists_every_machine_the_tools_list() {
    let clock = clock();
    let apple = instance(Replay::of(&["machine-ls"]), clock.clone(), json!({}));
    let page = settle(
        &clock,
        apple
            .inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default()),
    )
    .expect("a page");
    assert!(page.complete());
    let names: Vec<&str> = page.resources.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["base", "int-0003-mac", "int-0004"]);
    let actions: Vec<usize> = page.resources.iter().map(|r| r.actions.len()).collect();
    assert_eq!(
        actions,
        [2, 2, 2],
        "with no reserved list configured, every listed machine offers start and stop"
    );
    let reserved_apple = instance(
        Replay::of(&["machine-ls"]),
        clock.clone(),
        json!({"reserved": ["base"]}),
    );
    let reserved_page = settle(
        &clock,
        reserved_apple
            .inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default()),
    )
    .expect("a page");
    let reserved_actions: Vec<usize> = reserved_page
        .resources
        .iter()
        .map(|r| r.actions.len())
        .collect();
    assert_eq!(
        reserved_actions,
        [0, 2, 2],
        "configured reserved machines offer neither start nor stop"
    );
    let failed = instance(Replay::of(&[]), clock.clone(), json!({}));
    let page = settle(
        &clock,
        failed
            .inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default()),
    )
    .expect("a page");
    assert!(
        !page.complete() && page.resources.is_empty(),
        "never an empty host"
    );
}

#[test]
fn a_configuration_the_kind_cannot_use_is_refused() {
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_apple::factory().expect("the factory"))
        .expect("registered");
    let with_runner = Deps {
        clock: clock(),
        process: Some(Replay::of(&[])),
        http: None,
        secrets: None,
    };
    for configuration in [
        json!({"container": "container"}),
        json!({"colour": "red"}),
        json!({"max_memory_mib": "lots"}),
    ] {
        let refused = registry.configure(
            &InstanceConfig {
                id: InstanceId::new("local").expect("an ID"),
                kind: ProviderKind::new("apple").expect("a kind"),
                configuration: configuration.clone(),
            },
            &with_runner,
        );
        assert!(refused.is_err(), "{configuration}");
    }
    let without_runner = Deps::clock(clock());
    assert!(
        registry
            .configure(
                &InstanceConfig {
                    id: InstanceId::new("local").expect("an ID"),
                    kind: ProviderKind::new("apple").expect("a kind"),
                    configuration: json!({}),
                },
                &without_runner,
            )
            .is_err(),
        "the kind needs the process runner"
    );
}

fn refusal(
    answer: &Result<sw_compute::TransitionReceipt, ProviderError>,
) -> Option<sw_kernel_types::Reason> {
    answer
        .as_ref()
        .err()
        .and_then(ProviderError::refusal)
        .map(|r| r.reason.clone())
}

#[test]
fn the_base_an_absent_machine_and_a_changed_one_are_refused_before_any_command() {
    let clock = clock();
    let fake = FakeTools::new(&[("int-0004", "stopped"), ("base", "stopped")]);
    let apple = instance(fake.clone(), clock.clone(), json!({"reserved": ["base"]}));
    let lifecycle = apple.lifecycle.as_ref().expect("a lifecycle");
    let base = settle(
        &clock,
        lifecycle.transition(
            &context(&clock, 1),
            transition("base", LifecycleAction::Start),
        ),
    );
    assert_eq!(
        refusal(&base),
        Some(reason::SW_PROVIDER_ACTION_UNSUPPORTED),
        "{base:?}"
    );
    let base_stop = settle(
        &clock,
        lifecycle.transition(
            &context(&clock, 5),
            transition("base", LifecycleAction::Stop),
        ),
    );
    assert_eq!(
        refusal(&base_stop),
        Some(reason::SW_PROVIDER_ACTION_UNSUPPORTED),
        "{base_stop:?}"
    );
    assert!(
        fake.commands().is_empty(),
        "the base is refused before any command"
    );
    let absent = settle(
        &clock,
        lifecycle.transition(
            &context(&clock, 2),
            transition("int-0000", LifecycleAction::Start),
        ),
    );
    assert_eq!(refusal(&absent), Some(reason::SW_PROVIDER_TARGET_ABSENT));
    let changed = settle(
        &clock,
        lifecycle.transition(
            &context(&clock, 3),
            TransitionRequest {
                generation: Some(ResourceGeneration(1)),
                ..transition("int-0004", LifecycleAction::Start)
            },
        ),
    );
    assert_eq!(refusal(&changed), Some(reason::SW_PROVIDER_TARGET_CHANGED));
    assert_eq!(fake.performed("start"), 0);
    assert_eq!(fake.state_of("int-0004").as_deref(), Some("stopped"));
    let stopped = settle(
        &clock,
        lifecycle.transition(
            &context(&clock, 4),
            transition("int-0004", LifecycleAction::Stop),
        ),
    )
    .expect("a stop of a stopped machine");
    assert!(!stopped.changed);
    assert_eq!(
        fake.performed("stop"),
        0,
        "a stopped machine is not stopped again"
    );
}

#[test]
fn a_start_boots_under_script_and_probes_before_it_answers() {
    let clock = clock();
    let fake = FakeTools::new(&[("int-0004", "stopped")]);
    let apple = instance(fake.clone(), clock.clone(), json!({}));
    let started = settle(
        &clock,
        apple.lifecycle.as_ref().expect("a lifecycle").transition(
            &context(&clock, 1),
            transition("int-0004", LifecycleAction::Start),
        ),
    )
    .expect("a start");
    assert!(started.changed);
    assert_eq!(started.resource.state, MachineState::Running);
    let commands = fake.commands();
    let boot = commands
        .iter()
        .find(|c| c[0] == apple_tools::SCRIPT)
        .expect("the boot");
    assert_eq!(
        boot[1..],
        [
            "-q",
            "/dev/null",
            apple_tools::CONTAINER,
            "machine",
            "run",
            "-n",
            "int-0004",
            "-t",
            "--",
            "/usr/bin/true"
        ]
    );
    assert!(
        commands
            .iter()
            .any(|c| c[1..] == ["machine", "run", "-n", "int-0004", "--", "/usr/bin/true"]),
        "the probe after the boot"
    );
}

#[test]
fn a_bare_non_init_image_surfaces_actionable_sbin_init_guidance_on_boot_and_host_checks() {
    let clock = clock();
    let fake = FakeTools::new(&[("swr-mac-w3", "stopped")]);
    fake.fail_boot("swr-mac-w3", "");
    let apple = instance(
        fake.clone(),
        clock.clone(),
        json!({"image": "ubuntu:24.04"}),
    );

    let checks = settle(&clock, apple.host.as_ref().expect("a host").checks());
    assert_eq!(checks[1].name, "apple-image");
    assert_eq!(checks[1].level, CheckLevel::Warn);
    assert!(checks[1].holds());
    assert!(
        checks[1].message.contains("/sbin/init")
            && checks[1]
                .message
                .contains("sw provider add apple --build-base")
            && checks[1]
                .message
                .contains("guest/images/apple-base/Containerfile.minimal"),
        "{:?}",
        checks[1]
    );

    let failed = settle(
        &clock,
        apple.lifecycle.as_ref().expect("a lifecycle").transition(
            &context(&clock, 99),
            transition("swr-mac-w3", LifecycleAction::Start),
        ),
    );
    assert_eq!(refusal(&failed), Some(reason::SW_PROVIDER_FAILED));
    assert_eq!(fake.performed("start"), 3);
    let err_msg = failed
        .expect_err("boot of bare ubuntu:24.04 fails")
        .refusal()
        .expect("a provider refusal")
        .message
        .clone();
    assert!(
        err_msg.contains("swr-mac-w3 did not start after 3 boots"),
        "{err_msg}"
    );
    assert!(err_msg.contains("ubuntu:24.04"), "{err_msg}");
    assert!(err_msg.contains("/sbin/init"), "{err_msg}");
    assert!(
        err_msg.contains("sw provider add apple --build-base"),
        "{err_msg}"
    );
    assert!(
        err_msg.contains("guest/images/apple-base/Containerfile.minimal"),
        "{err_msg}"
    );
}

#[test]
fn a_held_hostname_is_cleared_once_and_a_stop_ends_an_orphaned_helper() {
    let clock = clock();
    let fake = FakeTools::new(&[("int-0004", "stopped"), ("int-0003-mac", "running")]);
    let orphan = fake.orphan("int-0004");
    let apple = instance(fake.clone(), clock.clone(), json!({}));
    let lifecycle = apple.lifecycle.as_ref().expect("a lifecycle");
    let started = settle(
        &clock,
        lifecycle.transition(
            &context(&clock, 1),
            transition("int-0004", LifecycleAction::Start),
        ),
    )
    .expect("a start after clearing the orphan");
    assert_eq!(started.native["cleared_helpers"], json!(true));
    assert!(!fake.helpers_of("int-0004").contains(&orphan));
    assert_eq!(
        fake.helpers_of("int-0003-mac").len(),
        1,
        "another machine's helper is untouched"
    );

    fake.linger("int-0004");
    let stopped = settle(
        &clock,
        lifecycle.transition(
            &context(&clock, 2),
            transition("int-0004", LifecycleAction::Stop),
        ),
    )
    .expect("a stop");
    assert!(stopped.changed);
    assert_eq!(stopped.native["helpers"], json!("ended"));
    assert!(
        fake.helpers_of("int-0004").is_empty(),
        "the lingering helper got SIGTERM"
    );
    assert!(
        fake.commands().iter().any(|c| c[0] == apple_tools::KILL),
        "{:?}",
        fake.commands()
    );
}

#[test]
fn a_start_whose_answer_was_lost_is_found_by_an_instance_that_remembers_nothing() {
    let clock = clock();
    let fake = FakeTools::new(&[("int-0004", "stopped")]);
    let first = instance(fake.clone(), clock.clone(), json!({}));
    let op = context(&clock, 7);
    fake.inject(Fault::once(FaultKind::LoseAnswer, Action::START).on("int-0004"));
    let lost = settle(
        &clock,
        first
            .lifecycle
            .as_ref()
            .expect("a lifecycle")
            .transition(&op, transition("int-0004", LifecycleAction::Start)),
    );
    assert!(
        matches!(&lost, Err(ProviderError::OutcomeUnknown { operation, .. }) if *operation == op.attempt.operation),
        "{lost:?}"
    );
    let second = instance(fake.clone(), clock.clone(), json!({}));
    let lifecycle = second.lifecycle.as_ref().expect("a lifecycle");
    let found = settle(
        &clock,
        lifecycle.reconcile(
            &op.lookup(),
            &transition("int-0004", LifecycleAction::Start),
        ),
    )
    .expect("a reconcile read");
    let Disposition::Completed { outcome, .. } = found else {
        panic!("the lost start reads {found:?}");
    };
    assert_eq!(
        sw_compute::resource_of(&outcome).map(|r| r.state),
        Some(MachineState::Running)
    );
    let stop = settle(
        &clock,
        lifecycle.reconcile(
            &context(&clock, 8).lookup(),
            &transition("int-0004", LifecycleAction::Stop),
        ),
    )
    .expect("a reconcile read");
    assert!(
        matches!(
            stop,
            Disposition::Absent {
                basis: sw_kernel_types::AbsenceBasis::ConvergingState,
                ..
            }
        ),
        "a stop never made reads absent with its proof: {stop:?}"
    );
    assert_eq!(fake.performed("start"), 1);
}

#[test]
fn the_conformance_suite_passes_over_command_fakes() {
    let clock = clock();
    // The base is listed too, so the unsupported-actions line holds it to the start and
    // stop it leaves out.
    let fake = FakeTools::new(&[
        ("int-0004", "stopped"),
        ("int-0003-mac", "stopped"),
        ("base", "stopped"),
    ]);
    let mut factory = sw_provider_apple::factory().expect("the factory");
    let build = factory.build.clone();
    let faults: Arc<dyn Faults> = fake.clone();
    factory.build = Arc::new(move |factory, config, deps| {
        let mut instance = build(factory, config, deps)?;
        // The command fake takes the suite's fault points at the tools.
        instance.faults = Some(faults.clone());
        Ok(instance)
    });
    let home = tempfile::tempdir().expect("temp home");
    let mut harness = Harness::new(InstanceId::new("local").expect("an ID"), clock.clone());
    harness.configuration = json!({
        "image": "local/somewhere-dev-base:2026-10-15",
        "reserved": ["base"],
        "home": home.path(),
    });
    harness.seeded = Some("int-0004".into());
    harness.no_partial = Some(
        "the tools list every machine in one command; one machine's read cannot fail alone".into(),
    );
    harness.synthetic_executor = true;
    harness.deps = Deps {
        clock: clock.clone(),
        process: Some(fake.clone()),
        http: None,
        secrets: None,
    };
    let report = conformance::run(factory, harness).expect("the suite runs");
    eprint!("{report}");
    assert!(report.failed().is_empty(), "{report}");
    for line in [
        Line::InventoryIdentity,
        Line::UnsupportedActions,
        Line::Timeout,
        Line::Cancellation,
        Line::DuplicateIntent,
        Line::AmbiguousRemoteOutcome,
        Line::PartialObservation,
    ] {
        assert_eq!(
            report.line(line).map(|l| l.outcome()),
            Some(Outcome::Passed),
            "{line}"
        );
    }
    let run = report.line(Line::RunCommand).expect("the run-command line");
    assert_eq!(run.parts.len(), 4);
    for (part, outcome) in &run.parts {
        assert_eq!(*outcome, Outcome::Passed, "{part}: {report}");
    }
    for line in [Line::ExactTargetDeletion, Line::ResourceLeaks] {
        assert_eq!(
            report.line(line).map(|l| l.outcome()),
            Some(Outcome::Passed),
            "{line}: {report}"
        );
    }
    let restart = report
        .line(Line::LookupAfterRestart)
        .expect("the lookup-after-restart line");
    for (part, outcome) in &restart.parts {
        match *part {
            "create" | "delete" | "start" | "stop" => {
                assert_eq!(*outcome, Outcome::Passed, "{part}: {report}")
            }
            "capture" => assert!(
                matches!(outcome, Outcome::Skipped(why) | Outcome::NotDeclared(why) if why.contains("serves no capture")),
                "{part} skips with its reason: {outcome:?}"
            ),
            other => panic!("unexpected restart part {other}: {outcome:?}"),
        }
    }
    let captures = report
        .line(Line::CaptureAndRestore)
        .expect("the capture-and-restore line");
    assert_eq!(captures.parts.len(), 8);
    for (part, outcome) in &captures.parts {
        assert!(
            matches!(outcome, Outcome::Skipped(why) | Outcome::NotDeclared(why) if why.contains("serves no capture")),
            "{part} skips with its reason: {outcome:?}"
        );
    }
    assert_eq!(
        fake.state_of("int-0004").as_deref(),
        Some("stopped"),
        "the suite left it at rest"
    );
    assert_eq!(fake.state_of("int-0003-mac").as_deref(), Some("stopped"));
    assert_eq!(fake.state_of("base").as_deref(), Some("stopped"));
}

/// The tools on this Mac, read without a change: the listing and the capacity.
#[cfg(target_os = "macos")]
mod live {
    use super::*;
    use sw_compute::{ProcessError, ProcessOutput, ProcessRequest, SystemClock};

    /// Runs a command to its end on the calling thread; the reads take milliseconds.
    #[derive(Debug)]
    struct Blocking;

    impl ProcessRunner for Blocking {
        fn run(
            &self,
            request: ProcessRequest,
        ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
            let program = request.program.display().to_string();
            let ran = std::process::Command::new(&request.program)
                .args(&request.args)
                .output()
                .map(|o| ProcessOutput {
                    status: o.status.code().unwrap_or(-1),
                    stdout: o.stdout,
                    stderr: o.stderr,
                    truncated: 0,
                })
                .map_err(|e| ProcessError::Spawn {
                    program,
                    message: e.to_string(),
                });
            Box::pin(async move { ran })
        }
    }

    fn now<T>(future: EffectFuture<'_, T>) -> T {
        let mut future = future;
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("the call waited"),
        }
    }

    #[test]
    fn this_macs_listing_and_capacity_read_as_the_recordings_do() {
        if !std::path::Path::new(apple_tools::CONTAINER).exists() {
            eprintln!("skip: {} is not installed", apple_tools::CONTAINER);
            return;
        }
        let mut registry = InstanceRegistry::new();
        registry
            .register(sw_provider_apple::factory().expect("the factory"))
            .expect("registered");
        let deps = Deps {
            clock: Arc::new(SystemClock),
            process: Some(Arc::new(Blocking)),
            http: None,
            secrets: None,
        };
        let apple = registry
            .configure(
                &InstanceConfig {
                    id: InstanceId::new("local").expect("an ID"),
                    kind: ProviderKind::new("apple").expect("a kind"),
                    configuration: json!({}),
                },
                &deps,
            )
            .expect("configured")
            .clone();
        let page = now(apple
            .inventory
            .as_ref()
            .expect("an inventory")
            .observe(InventoryQuery::default()))
        .expect("a page");
        assert!(page.complete(), "{:?}", page.coverage);
        assert!(
            page.resources
                .iter()
                .all(|r| r.id.0.starts_with("res_apple_"))
        );
        let capacity = now(apple.host.as_ref().expect("a host").capacity()).expect("capacity");
        assert!(capacity.total_mib > 0 && capacity.available_mib <= capacity.total_mib);
        eprintln!(
            "live: {} machines, {} of {} MiB available",
            page.resources.len(),
            capacity.available_mib,
            capacity.total_mib
        );
    }
}

/// What a run answered, with its output read whole.
fn ran(
    executor: &Arc<dyn Executor>,
    clock: &ManualClock,
    request: RunRequest,
) -> Result<Result<sw_compute::RunOutput, MachineState>, ProviderError> {
    match settle(clock, executor.run(&context(clock, 41), request))? {
        RunReply::Ran(session) => Ok(Ok(settle(clock, Box::pin(session.output()))?)),
        RunReply::NotRunning { state } => Ok(Err(state)),
    }
}

#[test]
fn a_command_runs_through_the_one_runtime_helper_and_never_boots_a_machine() {
    let clock = clock();
    let fake = FakeTools::new(&[("int-0004", "running"), ("int-0003-mac", "stopped")]);
    let apple = instance(fake.clone(), clock.clone(), json!({"user": "me"}));
    let executor = apple.executor.clone().expect("an executor");
    let facts = |machine: &str| {
        RunRequest::home(
            machine,
            ["forge", "stack", "facts", "-o", "json"],
            SignedDuration::from_secs(90),
        )
        .under_home(GuestPath::new("stack/frontend").expect("a path"))
    };
    let output = ran(&executor, &clock, facts("int-0004"))
        .expect("ran")
        .expect("running");
    let answered: Value = serde_json::from_slice(&output.stdout).expect("the fake's echo");
    assert_eq!(answered["helper"], "int-0004-b280ca");
    assert_eq!(answered["options"]["-u"], json!(["me"]));
    assert_eq!(
        answered["options"]["-w"],
        json!(["/home/me/stack/frontend"])
    );
    assert_eq!(
        answered["options"]["-e"][0],
        "PATH=/home/me/.local/bin:/usr/local/bin:/usr/bin:/bin"
    );
    assert_eq!(
        answered["shell"],
        json!(["/bin/sh", "-c", "exec \"$0\" \"$@\""])
    );
    assert_eq!(
        answered["argv"],
        json!(["forge", "stack", "facts", "-o", "json"])
    );

    let before = fake.commands().len();
    assert_eq!(
        ran(&executor, &clock, facts("int-0003-mac")).expect("answered"),
        Err(MachineState::Stopped)
    );
    let after = fake.commands();
    assert_eq!(after.len(), before + 1, "only the listing: {after:?}");
    assert!(
        after.iter().all(|c| !c.contains(&"run".to_owned())),
        "nothing booted"
    );
    let absent = ran(&executor, &clock, facts("int-0000")).expect_err("not listed");
    assert_eq!(absent.reason(), reason::SW_PROVIDER_TARGET_ABSENT);

    let exit = ran(
        &executor,
        &clock,
        RunRequest::home(
            "int-0004",
            ["sh", "-c", "exit 3"],
            SignedDuration::from_secs(5),
        ),
    )
    .expect("ran")
    .expect("running");
    assert_eq!(exit.status, 3, "a non-zero exit is an answer");

    let stdin = facts("int-0004").with_stdin(b"a secret".to_vec());
    let before = fake.commands().len();
    let echoed = ran(&executor, &clock, stdin.clone())
        .expect("ran with stdin")
        .expect("running");
    assert_eq!(echoed.status, 0);
    let parsed: Value = serde_json::from_slice(&echoed.stdout).expect("fake exec json");
    assert_eq!(parsed["options"]["-i"], json!(true));
    assert_eq!(parsed["stdin"], json!("a secret"));
    let commands = fake.commands();
    let exec_cmd = commands[before..]
        .iter()
        .find(|c| c.get(1).map(String::as_str) == Some("exec"))
        .expect("container exec ran");
    assert!(
        exec_cmd.iter().any(|a| a == "-i"),
        "stdin attaches -i: {exec_cmd:?}"
    );
    let read = settle(
        &clock,
        executor.reconcile(&context(&clock, 41).lookup(), &stdin),
    );
    assert!(
        matches!(read, Ok(Disposition::Unknown { .. })),
        "the tools keep no record of runs: {read:?}"
    );
}

/// The `container exec` vectors are the ones this kind sent before K1's phase 4, recorded
/// from that build, with a user configured and without: a facts read in a repository of the
/// stack, one in the home, and the busy probe. The family names the stack's directory under
/// the home now, and the busy probe is the family's, so nothing a guest receives changed.
#[test]
fn the_argument_vectors_are_those_sent_before_k1_phase_4() {
    let recorded: Value = serde_json::from_str(include_str!("tools/argv-before-k1-phase-4.json"))
        .expect("the recorded vectors");
    let clock = clock();
    for (configured, configuration) in [("user me", json!({"user": "me"})), ("no user", json!({}))]
    {
        let fake = FakeTools::new(&[("int-0004", "running")]);
        let apple = instance(fake.clone(), clock.clone(), configuration);
        let executor = apple.executor.clone().expect("an executor");
        for case in recorded[configured].as_array().expect("cases") {
            let want: Vec<String> =
                serde_json::from_value(case["argv"].clone()).expect("an argument vector");
            let argv: Vec<String> = want
                .iter()
                .skip_while(|a| *a != "exec \"$0\" \"$@\"")
                .skip(1)
                .cloned()
                .collect();
            let request = RunRequest::home("int-0004", argv, SignedDuration::from_secs(15));
            let request = match case["run"].as_str() {
                Some("facts in stack/services/api") => {
                    request.under_home(GuestPath::new("stack/services/api").expect("a path"))
                }
                _ => request,
            };
            ran(&executor, &clock, request)
                .expect("ran")
                .expect("running");
            let sent = fake
                .commands()
                .into_iter()
                .rev()
                .find(|c| c.iter().any(|w| w == "exec"))
                .expect("one exec");
            assert_eq!(sent, want, "{configured}: {}", case["run"]);
        }
    }
}

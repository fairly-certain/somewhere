//! Every kernel enum with a contract twin lists the same values (rust-workspace.md, "Errors";
//! rust-r2.md, "forge-transport"): the kernel's `Code` and the contract's `ErrorCode`, and
//! the effect classes, states, wait policies, `when_busy`, retention, freshness, coverage
//! status and Lease kinds and modes. The kernel's side of each is listed beside an
//! exhaustive match, so a new kernel variant fails to compile here until it is listed, and
//! a new contract value fails the comparison.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;
use sw_kernel::{
    Code, CoverageStatus, EffectClass, Freshness, Live, Mode, OperationState, ResourceKind,
    Retention, TerminalKind, WaitPolicy, WhenBusy,
};

fn contract() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/openapi.yaml");
    let text = std::fs::read_to_string(path).expect("the contract");
    let options = serde_saphyr::options!(strict_booleans: true);
    serde_saphyr::from_str_with_options(&text, options).expect("the contract parses")
}

/// The contract's values of the enum at `pointer`.
fn values(contract: &Value, pointer: &str) -> BTreeSet<String> {
    contract
        .pointer(pointer)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("no enum at {pointer}"))
        .iter()
        .map(|v| v.as_str().expect("a string value").to_owned())
        .collect()
}

/// The kernel's values as they serialise.
fn kernel<T: Serialize>(variants: &[T]) -> BTreeSet<String> {
    variants
        .iter()
        .map(|v| {
            serde_json::to_value(v)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .expect("a string")
        })
        .collect()
}

#[test]
fn the_kernels_codes_are_the_contracts_error_codes() {
    let c = contract();
    assert_eq!(
        kernel(&Code::ALL),
        values(&c, "/components/schemas/ErrorCode/enum")
    );
}

const EFFECT_CLASSES: [EffectClass; 4] = [
    EffectClass::RepeatableRead,
    EffectClass::IdempotentWrite,
    EffectClass::ReconcilableWrite,
    EffectClass::NonReplayable,
];

fn _effect_classes(e: EffectClass) {
    match e {
        EffectClass::RepeatableRead
        | EffectClass::IdempotentWrite
        | EffectClass::ReconcilableWrite
        | EffectClass::NonReplayable => {}
    }
}

const LIVE: [Live; 4] = [
    Live::Accepted,
    Live::Running,
    Live::Waiting,
    Live::Completing,
];

fn _live(l: Live) {
    match l {
        Live::Accepted | Live::Running | Live::Waiting | Live::Completing => {}
    }
}

const TERMINAL: [TerminalKind; 5] = [
    TerminalKind::Succeeded,
    TerminalKind::Failed,
    TerminalKind::Cancelled,
    TerminalKind::Faulted,
    TerminalKind::OutcomeUnknown,
];

fn _terminal(t: TerminalKind) {
    match t {
        TerminalKind::Succeeded
        | TerminalKind::Failed
        | TerminalKind::Cancelled
        | TerminalKind::Faulted
        | TerminalKind::OutcomeUnknown => {}
    }
}

const WAIT_POLICIES: [WaitPolicy; 3] = [
    WaitPolicy::Any,
    WaitPolicy::FailFast,
    WaitPolicy::AllSettled,
];

fn _wait_policies(w: WaitPolicy) {
    match w {
        WaitPolicy::Any | WaitPolicy::FailFast | WaitPolicy::AllSettled => {}
    }
}

const WHEN_BUSY: [WhenBusy; 3] = [WhenBusy::Steer, WhenBusy::Queue, WhenBusy::Reject];

fn _when_busy(w: WhenBusy) {
    match w {
        WhenBusy::Steer | WhenBusy::Queue | WhenBusy::Reject => {}
    }
}

const RETENTION: [Retention; 2] = [Retention::Full, Retention::LatestOnly];

fn _retention(r: Retention) {
    match r {
        Retention::Full | Retention::LatestOnly => {}
    }
}

const FRESHNESS: [Freshness; 3] = [Freshness::Current, Freshness::Stale, Freshness::Unknown];

fn _freshness(f: Freshness) {
    match f {
        Freshness::Current | Freshness::Stale | Freshness::Unknown => {}
    }
}

const COVERAGE: [CoverageStatus; 4] = [
    CoverageStatus::Checked,
    CoverageStatus::Unchecked,
    CoverageStatus::Unsupported,
    CoverageStatus::Unavailable,
];

fn _coverage(c: CoverageStatus) {
    match c {
        CoverageStatus::Checked
        | CoverageStatus::Unchecked
        | CoverageStatus::Unsupported
        | CoverageStatus::Unavailable => {}
    }
}

const KINDS: [ResourceKind; 5] = [
    ResourceKind::Workspace,
    ResourceKind::Device,
    ResourceKind::Workflow,
    ResourceKind::Resource,
    ResourceKind::Busy,
];

fn _kinds(k: ResourceKind) {
    match k {
        ResourceKind::Workspace
        | ResourceKind::Device
        | ResourceKind::Workflow
        | ResourceKind::Resource
        | ResourceKind::Busy => {}
    }
}

const MODES: [Mode; 4] = [
    Mode::ExclusiveWrite,
    Mode::CompatibleRead,
    Mode::Owner,
    Mode::Busy,
];

fn _modes(m: Mode) {
    match m {
        Mode::ExclusiveWrite | Mode::CompatibleRead | Mode::Owner | Mode::Busy => {}
    }
}

#[test]
fn every_kernel_enum_with_a_contract_twin_lists_the_same_values() {
    let c = contract();
    let mut states: BTreeSet<String> = LIVE
        .iter()
        .map(|l| OperationState::Live(*l).as_str().to_owned())
        .collect();
    states.extend(kernel(&TERMINAL));
    for (name, mine, theirs) in [
        (
            "EffectClass",
            kernel(&EFFECT_CLASSES),
            values(&c, "/components/schemas/EffectClass/enum"),
        ),
        (
            "OperationState",
            states,
            values(&c, "/components/schemas/OperationState/enum"),
        ),
        (
            "Waiting.policy",
            kernel(&WAIT_POLICIES),
            values(&c, "/components/schemas/Waiting/properties/policy/enum"),
        ),
        (
            "Operation.retention",
            kernel(&RETENTION),
            values(
                &c,
                "/components/schemas/Operation/properties/retention/enum",
            ),
        ),
        (
            "CoverageEntry.freshness",
            kernel(&FRESHNESS),
            values(
                &c,
                "/components/schemas/CoverageEntry/properties/freshness/enum",
            ),
        ),
        (
            "CoverageEntry.status",
            kernel(&COVERAGE),
            values(
                &c,
                "/components/schemas/CoverageEntry/properties/status/enum",
            ),
        ),
        (
            "Lease.resource.kind",
            kernel(&KINDS),
            values(
                &c,
                "/components/schemas/Lease/properties/resource/properties/kind/enum",
            ),
        ),
        (
            "Lease.mode",
            kernel(&MODES),
            values(&c, "/components/schemas/Lease/properties/mode/enum"),
        ),
    ] {
        assert_eq!(mine, theirs, "{name}");
    }
    let when_busy = c
        .pointer("/components/schemas")
        .and_then(Value::as_object)
        .expect("schemas")
        .values()
        .filter_map(|s| s.pointer("/properties/when_busy/enum"))
        .next()
        .and_then(Value::as_array)
        .expect("a when_busy enum")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect::<BTreeSet<_>>();
    assert_eq!(kernel(&WHEN_BUSY), when_busy, "when_busy");
}

#[test]
fn the_route_table_holds_every_kernel_operation_and_nothing_else() {
    let c = contract();
    let mut kernel_ops = BTreeSet::new();
    for (path, item) in c
        .pointer("/paths")
        .and_then(Value::as_object)
        .expect("paths")
    {
        for (method, op) in item.as_object().expect("an item") {
            let tagged = op
                .get("tags")
                .and_then(Value::as_array)
                .is_some_and(|t| t.iter().any(|t| t == "kernel"));
            if tagged {
                kernel_ops.insert((method.to_uppercase(), path.clone()));
            }
        }
    }
    let routes: BTreeSet<(String, String)> = sw_transport::ROUTES
        .iter()
        .map(|(method, path, _)| ((*method).to_owned(), (*path).to_owned()))
        .collect();
    assert_eq!(routes, kernel_ops);
    assert!(
        !routes.iter().any(|(_, path)| path == "/v1/machines"),
        "the retired hosted routes cannot exist"
    );
}

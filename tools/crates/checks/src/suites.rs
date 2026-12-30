//! Mapping of gates and live targets to the crate test runs they execute.

/// One `cargo test` run executed by a gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestRun {
    /// Crate name.
    pub crate_name: &'static str,
    /// Optional integration test target name (`""` means all tests of the crate).
    pub test: &'static str,
}

/// Rust test runs executed by `make swd-rust`.
pub const FORGED_RUST_RUNS: &[TestRun] = &[
    TestRun {
        crate_name: "sw-gates",
        test: "",
    },
    TestRun {
        crate_name: "swd",
        test: "",
    },
    TestRun {
        crate_name: "sw-scenario",
        test: "statechart",
    },
    TestRun {
        crate_name: "sw-client-core",
        test: "client_fixtures",
    },
    TestRun {
        crate_name: "swd",
        test: "harness",
    },
];

/// Label for the Mac gate inside `Target::live`.
pub const MAC_GATE: &str = "the Mac gate, on the Mac";
/// Command substring identifying the Docker kill gate.
pub const KILL_GATE: &str = "make live-docker-kill";

const LIVE_DOCKER_RUNS: &[TestRun] = &[TestRun {
    crate_name: "sw-provider-docker",
    test: "live",
}];
const MAC_RUNS: &[TestRun] = &[TestRun {
    crate_name: "sw-provider-apple",
    test: "",
}];

/// Returns the Rust test runs executed by a live gate name.
pub fn live_runs(target: &str) -> &'static [TestRun] {
    match target {
        "live-docker" | "live-docker-kill" => LIVE_DOCKER_RUNS,
        _ => &[],
    }
}

/// Returns the Rust test runs executed by a `Target::live` entry or [`KILL_GATE`].
pub fn gate_runs(gate: &str) -> &'static [TestRun] {
    if gate == MAC_GATE {
        return MAC_RUNS;
    }
    if let Some(target) = extract_live_target(gate) {
        return live_runs(target);
    }
    &[]
}

/// Extracts `live-<name>` from a command string containing `make live-<name>`.
pub fn extract_live_target(s: &str) -> Option<&str> {
    let mut rest = s;
    while let Some(idx) = rest.find("make live-") {
        let candidate = &rest[idx + "make ".len()..];
        let end = candidate
            .bytes()
            .position(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
            .unwrap_or(candidate.len());
        let name = &candidate[..end];
        if name.len() > "live-".len() {
            return Some(name);
        }
        rest = &rest[idx + "make live-".len()..];
    }
    None
}

/// Reports whether any run in `runs` executes tests belonging to `crate_name`.
pub fn runs_tests_of(runs: &[TestRun], crate_name: &str) -> bool {
    runs.iter().any(|r| r.crate_name == crate_name)
}

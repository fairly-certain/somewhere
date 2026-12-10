//! The bundle conformance matrix (bundle-role-call-resilience-plan.md, Phase 7): every Bundle
//! Protocol 2 call surface against two separate suites.
//!
//! - [`HostFaultCase`]s are faults the host injects (a tampered executable, a refused
//!   signature, a killed process, a broken sibling Context, a late failure from a replaced
//!   Generation). They exercise daemon internals and stay in Somewhere's own test suites
//!   ([`crate::host_faults`]).
//! - [`PackBehaviourCase`]s observe only what an external pack does on its pipe (waking cold,
//!   answering within its budget, giving back its permits when callers leave, running without
//!   ambient secrets). They carry no daemon-internal coupling ([`crate::pack_behaviour`]), so
//!   they promote unchanged into `sw bundle conform` (Bundle Plane v2).
//!
//! [`BUNDLE_CONFORMANCE_MATRIX`] maps each manifest key that declares a surface to its cases.
//! [`validate_role_matrix_coverage`] holds the registered role kinds
//! (`sw_extensions::REGISTERED_ROLE_KINDS`) to the matrix, and [`validate_matrix`] holds the
//! matrix itself complete. Both are pure, so a structural test runs them without a runtime.

use std::collections::BTreeSet;

/// One Bundle Protocol 2 call surface the matrix exercises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BundleSurface {
    Ticket,
    Code,
    Registry,
    Ingress,
    Network,
    Compute,
    Capability,
}

/// How the host reaches a surface's process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// `sw_bundle::RoleSession` behind a typed role adapter.
    RoleSession,
    /// The module host's Plane-2 `invoke` on the process connection.
    ModuleInvoke,
    /// A compute provider's `sw_bundle::Session`.
    ProviderSession,
}

impl BundleSurface {
    pub const ALL: [BundleSurface; 7] = [
        BundleSurface::Ticket,
        BundleSurface::Code,
        BundleSurface::Registry,
        BundleSurface::Ingress,
        BundleSurface::Network,
        BundleSurface::Compute,
        BundleSurface::Capability,
    ];

    /// The surface's short name, as reports and test names print it.
    pub const fn name(self) -> &'static str {
        match self {
            BundleSurface::Ticket => "ticket",
            BundleSurface::Code => "code",
            BundleSurface::Registry => "registry",
            BundleSurface::Ingress => "ingress",
            BundleSurface::Network => "network",
            BundleSurface::Compute => "compute",
            BundleSurface::Capability => "capability",
        }
    }

    /// The manifest member that declares the surface.
    pub const fn manifest_key(self) -> &'static str {
        match self {
            BundleSurface::Ticket => "ticket_role",
            BundleSurface::Code => "code_role",
            BundleSurface::Registry => "registry_role",
            BundleSurface::Ingress => "ingress_role",
            BundleSurface::Network => "network_role",
            BundleSurface::Compute => "provider",
            BundleSurface::Capability => "provides",
        }
    }

    pub const fn transport(self) -> Transport {
        match self {
            BundleSurface::Ticket
            | BundleSurface::Code
            | BundleSurface::Registry
            | BundleSurface::Ingress => Transport::RoleSession,
            BundleSurface::Network | BundleSurface::Capability => Transport::ModuleInvoke,
            BundleSurface::Compute => Transport::ProviderSession,
        }
    }
}

/// A fault the host injects. Its tests need daemon internals and stay in Somewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostFaultCase {
    /// A tampered executable refuses its start within 1 s with `SW_EXTENSION_DIGEST`,
    /// nothing spawned and no restart.
    DigestMismatch,
    /// A missing or invalid `bundle.sig` refuses the start with `SW_EXTENSION_SIGNATURE`.
    SignatureRefusal,
    /// A process killed mid-call fails the call cleanly: no hang, nothing left behind.
    KillMidCall,
    /// A broken bundle in Context B has no effect on Context A, and A sees nothing of B.
    MultiContextIsolation,
    /// A late failure from v1 never clobbers a serving v2 (epoch/Generation fencing).
    LateV1FailureAfterV2Attach,
}

impl HostFaultCase {
    pub const ALL: [HostFaultCase; 5] = [
        HostFaultCase::DigestMismatch,
        HostFaultCase::SignatureRefusal,
        HostFaultCase::KillMidCall,
        HostFaultCase::MultiContextIsolation,
        HostFaultCase::LateV1FailureAfterV2Attach,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            HostFaultCase::DigestMismatch => "digest_mismatch",
            HostFaultCase::SignatureRefusal => "signature_refusal",
            HostFaultCase::KillMidCall => "kill_mid_call",
            HostFaultCase::MultiContextIsolation => "multi_context_isolation",
            HostFaultCase::LateV1FailureAfterV2Attach => "late_v1_failure_after_v2_attach",
        }
    }
}

/// What an external pack does, observed on its pipe alone. Promotes into `sw bundle conform`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackBehaviourCase {
    /// An idle pack wakes once for many concurrent cold callers and answers them all.
    ColdStartWake,
    /// One awake attempt clock: a call within budget answers, one past it fails in time.
    SlowCallWithinBudget,
    /// Callers that leave release every permit, and the next call answers.
    CancelOnDropAndPermitRelease,
    /// The pack answers under the host's scrubbed environment with no ambient secret.
    ZeroAmbientSecretDependence,
}

impl PackBehaviourCase {
    pub const ALL: [PackBehaviourCase; 4] = [
        PackBehaviourCase::ColdStartWake,
        PackBehaviourCase::SlowCallWithinBudget,
        PackBehaviourCase::CancelOnDropAndPermitRelease,
        PackBehaviourCase::ZeroAmbientSecretDependence,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            PackBehaviourCase::ColdStartWake => "cold_start_wake",
            PackBehaviourCase::SlowCallWithinBudget => "slow_call_within_budget",
            PackBehaviourCase::CancelOnDropAndPermitRelease => "cancel_on_drop_and_permit_release",
            PackBehaviourCase::ZeroAmbientSecretDependence => "zero_ambient_secret_dependence",
        }
    }
}

/// How a matrix entry is covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// Every case runs against a real fixture of the surface.
    Exercised(BundleSurface),
    /// The member is declarative manifest data with no process call surface; its manifest
    /// parsing tests cover it, and no host fault or pack behaviour applies.
    Declarative { reason: &'static str },
}

/// One row of the matrix: the manifest member and the cases that cover it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatrixEntry {
    pub manifest_key: &'static str,
    pub coverage: Coverage,
    pub host_faults: &'static [HostFaultCase],
    pub pack_behaviour: &'static [PackBehaviourCase],
}

const fn exercised(surface: BundleSurface) -> MatrixEntry {
    MatrixEntry {
        manifest_key: surface.manifest_key(),
        coverage: Coverage::Exercised(surface),
        host_faults: &HostFaultCase::ALL,
        pack_behaviour: &PackBehaviourCase::ALL,
    }
}

/// The canonical matrix: the seven exercised surfaces and the declarative `vpn_pack_role`.
pub const BUNDLE_CONFORMANCE_MATRIX: &[MatrixEntry] = &[
    exercised(BundleSurface::Ticket),
    exercised(BundleSurface::Code),
    exercised(BundleSurface::Registry),
    exercised(BundleSurface::Ingress),
    exercised(BundleSurface::Network),
    exercised(BundleSurface::Compute),
    exercised(BundleSurface::Capability),
    MatrixEntry {
        manifest_key: "vpn_pack_role",
        coverage: Coverage::Declarative {
            reason: "routing rules and profile templates the host reads; no process is called",
        },
        host_faults: &[],
        pack_behaviour: &[],
    },
];

/// The manifest keys the matrix covers, in matrix order.
pub fn matrix_manifest_keys() -> Vec<&'static str> {
    BUNDLE_CONFORMANCE_MATRIX
        .iter()
        .map(|e| e.manifest_key)
        .collect()
}

/// The matrix entry for `manifest_key`.
pub fn entry(manifest_key: &str) -> Option<&'static MatrixEntry> {
    BUNDLE_CONFORMANCE_MATRIX
        .iter()
        .find(|e| e.manifest_key == manifest_key)
}

/// Every registered role kind must have a matrix entry. Answers each registered kind that
/// has none, and each kind registered twice.
pub fn validate_role_matrix_coverage(
    registered_roles: &[&str],
    matrix_entries: &[&str],
) -> Result<(), Vec<String>> {
    let covered: BTreeSet<&str> = matrix_entries.iter().copied().collect();
    let mut seen = BTreeSet::new();
    let mut problems = Vec::new();
    for role in registered_roles {
        if !seen.insert(*role) {
            problems.push(format!("role kind {role:?} is registered twice"));
        }
        if !covered.contains(role) {
            problems.push(format!(
                "role kind {role:?} is registered but has no bundle conformance matrix entry"
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// The matrix itself is complete: each surface exercised exactly once with every case, each
/// manifest key once, and each declarative entry with a reason and no cases.
pub fn validate_matrix(matrix: &[MatrixEntry]) -> Result<(), Vec<String>> {
    let mut problems = Vec::new();
    let mut keys = BTreeSet::new();
    let mut surfaces = BTreeSet::new();
    for e in matrix {
        if !keys.insert(e.manifest_key) {
            problems.push(format!("{} has two matrix entries", e.manifest_key));
        }
        match e.coverage {
            Coverage::Exercised(surface) => {
                if !surfaces.insert(surface) {
                    problems.push(format!("surface {} is exercised twice", surface.name()));
                }
                if surface.manifest_key() != e.manifest_key {
                    problems.push(format!(
                        "{} exercises surface {}, which {} declares",
                        e.manifest_key,
                        surface.name(),
                        surface.manifest_key()
                    ));
                }
                for case in HostFaultCase::ALL {
                    if !e.host_faults.contains(&case) {
                        problems.push(format!(
                            "{} lacks host fault {}",
                            e.manifest_key,
                            case.name()
                        ));
                    }
                }
                for case in PackBehaviourCase::ALL {
                    if !e.pack_behaviour.contains(&case) {
                        problems.push(format!(
                            "{} lacks pack behaviour {}",
                            e.manifest_key,
                            case.name()
                        ));
                    }
                }
            }
            Coverage::Declarative { reason } => {
                if reason.trim().is_empty() {
                    problems.push(format!("{} is declarative with no reason", e.manifest_key));
                }
                if !e.host_faults.is_empty() || !e.pack_behaviour.is_empty() {
                    problems.push(format!("{} is declarative but lists cases", e.manifest_key));
                }
            }
        }
    }
    for surface in BundleSurface::ALL {
        if !surfaces.contains(&surface) {
            problems.push(format!("surface {} has no exercised entry", surface.name()));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Which suite a cell belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    HostFault(HostFaultCase),
    PackBehaviour(PackBehaviourCase),
}

impl Suite {
    pub const fn name(self) -> &'static str {
        match self {
            Suite::HostFault(c) => c.name(),
            Suite::PackBehaviour(c) => c.name(),
        }
    }
}

/// The result of one `(surface, case)` cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellResult {
    pub surface: BundleSurface,
    pub suite: Suite,
    pub passed: bool,
    pub detail: Option<String>,
}

impl CellResult {
    pub fn new(surface: BundleSurface, suite: Suite, outcome: Result<(), String>) -> Self {
        CellResult {
            surface,
            suite,
            passed: outcome.is_ok(),
            detail: outcome.err(),
        }
    }

    /// `surface/case`, as a failure report names the cell.
    pub fn label(&self) -> String {
        format!("{}/{}", self.surface.name(), self.suite.name())
    }
}

/// Every cell that failed, labelled, or `Ok` when all passed.
pub fn failures(cells: &[CellResult]) -> Result<(), Vec<String>> {
    let failed: Vec<String> = cells
        .iter()
        .filter(|c| !c.passed)
        .map(|c| format!("{}: {}", c.label(), c.detail.as_deref().unwrap_or("failed")))
        .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROLES: &[&str] = &[
        "ticket_role",
        "code_role",
        "registry_role",
        "ingress_role",
        "network_role",
        "vpn_pack_role",
    ];

    #[test]
    fn the_canonical_matrix_is_complete() {
        assert_eq!(validate_matrix(BUNDLE_CONFORMANCE_MATRIX), Ok(()));
        let exercised = BUNDLE_CONFORMANCE_MATRIX
            .iter()
            .filter(|e| matches!(e.coverage, Coverage::Exercised(_)))
            .count();
        assert_eq!(exercised, BundleSurface::ALL.len());
    }

    #[test]
    fn every_role_kind_has_a_matrix_entry() {
        assert_eq!(
            validate_role_matrix_coverage(ROLES, &matrix_manifest_keys()),
            Ok(())
        );
    }

    /// Phase 7's verification gate: a dummy role kind without a matrix entry fails.
    #[test]
    fn a_dummy_role_without_a_matrix_entry_fails_validation() {
        let mut roles = ROLES.to_vec();
        roles.push("dummy_role");
        let problems = validate_role_matrix_coverage(&roles, &matrix_manifest_keys())
            .expect_err("dummy_role must fail");
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("\"dummy_role\""), "{problems:?}");
    }

    #[test]
    fn a_role_registered_twice_fails_validation() {
        let problems =
            validate_role_matrix_coverage(&["ticket_role", "ticket_role"], &["ticket_role"])
                .expect_err("duplicate");
        assert!(problems[0].contains("twice"), "{problems:?}");
    }

    #[test]
    fn an_incomplete_matrix_fails_validation() {
        let mut matrix = BUNDLE_CONFORMANCE_MATRIX.to_vec();
        matrix.retain(|e| e.manifest_key != "provider");
        matrix[0].host_faults = &[HostFaultCase::DigestMismatch];
        matrix.push(MatrixEntry {
            manifest_key: "vpn_pack_role",
            coverage: Coverage::Declarative { reason: " " },
            host_faults: &[],
            pack_behaviour: &[PackBehaviourCase::ColdStartWake],
        });
        let problems = validate_matrix(&matrix).expect_err("incomplete");
        let joined = problems.join("\n");
        for needle in [
            "surface compute has no exercised entry",
            "ticket_role lacks host fault kill_mid_call",
            "vpn_pack_role has two matrix entries",
            "vpn_pack_role is declarative with no reason",
            "vpn_pack_role is declarative but lists cases",
        ] {
            assert!(joined.contains(needle), "{needle} missing from {joined}");
        }
    }

    #[test]
    fn surfaces_name_their_manifest_key_and_transport() {
        for surface in BundleSurface::ALL {
            let e = entry(surface.manifest_key()).expect("entry");
            assert_eq!(e.coverage, Coverage::Exercised(surface));
        }
        assert_eq!(BundleSurface::Network.transport(), Transport::ModuleInvoke);
        assert_eq!(
            BundleSurface::Compute.transport(),
            Transport::ProviderSession
        );
        assert_eq!(BundleSurface::Ingress.transport(), Transport::RoleSession);
    }
}

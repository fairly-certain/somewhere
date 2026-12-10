//! The bundle conformance matrix (bundle-role-call-resilience-plan.md, Phase 7), run against
//! real fixture bundles for every surface.
//!
//! - The structural tests hold `sw_extensions::REGISTERED_ROLE_KINDS` (the host's canonical
//!   role registry) to `sw_conformance`'s `BUNDLE_CONFORMANCE_MATRIX`, so a role kind added
//!   without a matrix entry fails to pass here, in `make smoke`.
//! - `<surface>::host_faults` injects each host fault into the surface's fixture, started by
//!   the module host's own start (`sw_extensions::host::Standalone`) and called through the
//!   surface's real client (`RoleSession` adapters and the Context-scoped `Roles` registry,
//!   a provider `Session`, or the module host's `invoke`).
//! - `<surface>::pack_behaviour` runs the external-pack suite, which promotes into
//!   `sw bundle conform`.
//!
//! cargo test -p sw-conform --test bundle_conformance_matrix
#![allow(
    clippy::disallowed_methods,
    reason = "tests: stage fixture bundles under a tempdir, spawn caller tasks, and bound waits on tokio's clock"
)]

#[path = "bundle_matrix/fixture.rs"]
mod fixture;
#[path = "bundle_matrix/host.rs"]
mod host;
#[path = "bundle_matrix/suites.rs"]
mod suites;

use sw_conformance::bundle_matrix::{
    BUNDLE_CONFORMANCE_MATRIX, BundleSurface, Coverage, HostFaultCase, PackBehaviourCase, failures,
    matrix_manifest_keys, validate_matrix, validate_role_matrix_coverage,
};
use sw_conformance::host_faults::run_host_fault_suite;
use sw_conformance::pack_behaviour::run_pack_behaviour_suite;
use sw_extensions::{REGISTERED_ROLE_KINDS, RoleKind};

/// Every role kind the host registers has a conformance matrix entry.
#[test]
fn registered_role_kinds_have_matrix_entries() {
    assert_eq!(
        validate_role_matrix_coverage(REGISTERED_ROLE_KINDS, &matrix_manifest_keys()),
        Ok(())
    );
    assert_eq!(validate_matrix(BUNDLE_CONFORMANCE_MATRIX), Ok(()));
}

/// Phase 7's gate: adding a role kind without a matrix entry fails the structural test.
#[test]
fn a_dummy_role_kind_without_a_matrix_entry_fails() {
    let mut roles = REGISTERED_ROLE_KINDS.to_vec();
    roles.push("dummy_role");
    let problems = validate_role_matrix_coverage(&roles, &matrix_manifest_keys())
        .expect_err("dummy_role has no matrix entry");
    assert!(
        problems.iter().any(|p| p.contains("\"dummy_role\"")),
        "{problems:?}"
    );
}

/// A role kind with a process surface is exercised by every case; only a declarative kind
/// may be covered without one.
#[test]
fn process_role_kinds_are_exercised_and_declarative_kinds_are_not() {
    for kind in RoleKind::ALL {
        let entry = sw_conformance::bundle_matrix::entry(kind.manifest_key())
            .unwrap_or_else(|| panic!("{} has no matrix entry", kind.manifest_key()));
        match entry.coverage {
            Coverage::Exercised(surface) => {
                assert!(kind.has_process_surface(), "{kind:?}");
                assert_eq!(surface.manifest_key(), kind.manifest_key());
                assert_eq!(entry.host_faults, &HostFaultCase::ALL);
                assert_eq!(entry.pack_behaviour, &PackBehaviourCase::ALL);
            }
            Coverage::Declarative { .. } => assert!(!kind.has_process_surface(), "{kind:?}"),
        }
    }
}

macro_rules! matrix {
    ($($name:ident => $surface:expr),+ $(,)?) => {
        /// The surfaces this file runs, which must be every surface the matrix exercises.
        const RUN: &[BundleSurface] = &[$($surface),+];

        $(
            mod $name {
                use super::*;

                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn host_faults() {
                    let cells = run_host_fault_suite(&suites::Harness($surface)).await;
                    assert_eq!(cells.len(), HostFaultCase::ALL.len());
                    if let Err(failed) = failures(&cells) {
                        panic!("host faults failed:\n{}", failed.join("\n"));
                    }
                }

                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn pack_behaviour() {
                    let cells = run_pack_behaviour_suite(&suites::Harness($surface)).await;
                    assert_eq!(cells.len(), PackBehaviourCase::ALL.len());
                    if let Err(failed) = failures(&cells) {
                        panic!("pack behaviour failed:\n{}", failed.join("\n"));
                    }
                }
            }
        )+
    };
}

matrix! {
    ticket => BundleSurface::Ticket,
    code => BundleSurface::Code,
    registry => BundleSurface::Registry,
    ingress => BundleSurface::Ingress,
    network => BundleSurface::Network,
    compute => BundleSurface::Compute,
    capability => BundleSurface::Capability,
}

/// Every exercised matrix surface has its two executable suites in this file.
#[test]
fn every_exercised_surface_runs_here() {
    let exercised: Vec<BundleSurface> = BUNDLE_CONFORMANCE_MATRIX
        .iter()
        .filter_map(|e| match e.coverage {
            Coverage::Exercised(s) => Some(s),
            Coverage::Declarative { .. } => None,
        })
        .collect();
    assert_eq!(exercised, RUN);
}

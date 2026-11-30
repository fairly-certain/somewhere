//! Track F2 conformance gate tests (docs/proposals/forge/core-platform/facts-and-offers.md, F2):
//! - A well-behaved test `NetworkKind` passes all 5 conformance lines with zero skips.
//! - A kind whose `verify` skips guest execution fails `verify_runs_in_guest`.
//! - A kind whose `release` removes an unowned resource fails `release_keeps_unowned`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use sw_bundle::network_role::{
    GuestRunner, NetworkDescribe, NetworkEstablishRequest, NetworkKind, NetworkLookupResult,
    NetworkReleaseRequest, NetworkRole, NetworkVerb, NetworkVerifyRequest, OwnedResource,
    ServiceTarget, VerifyRow,
};
use sw_compute::{ProviderError, ProviderRefusal, reason};
use sw_conditions::{Carries, ConditionClause, DEFAULT_SCOPE, Offer, REACH_V1};
use sw_conformance::network::{RecordingGuestRunner, run_network_conformance};
use sw_kernel_types::ProviderClass;

struct TestNetworkKind {
    skip_guest_verify: bool,
    delete_unowned_on_release: bool,
    resources: Mutex<Vec<OwnedResource>>,
}

impl TestNetworkKind {
    fn new(skip_guest_verify: bool, delete_unowned_on_release: bool) -> Self {
        Self {
            skip_guest_verify,
            delete_unowned_on_release,
            resources: Mutex::new(vec![OwnedResource {
                id: "fwd_other".into(),
                kind: "forward".into(),
                owner_attempt: "att_other_owner".into(),
                detail: Some("pre-existing forward owned by another workspace".into()),
            }]),
        }
    }
}

impl NetworkKind for TestNetworkKind {
    const NAME: &'static str = "test-net";
    const VERBS: &'static [NetworkVerb] = NetworkVerb::ALL;

    fn describe(&self) -> NetworkDescribe {
        NetworkDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
            uses: vec!["ssh".into()],
            carries: Carries {
                protocols: vec!["tcp".into(), "https".into(), "ssh".into()],
                dns: vec!["private".into()],
            },
            owns: vec!["forward".into()],
            offers: vec![Offer {
                offer: "test-net.work-access.v1".into(),
                instance: "net-test-1".into(),
                scope: DEFAULT_SCOPE.into(),
                uses: vec!["ssh".into()],
                inputs: BTreeMap::new(),
                requires: Vec::new(),
                establishes: vec![ConditionClause {
                    condition_type: REACH_V1.into(),
                    arguments: BTreeMap::from([
                        ("from".into(), "$guest".into()),
                        ("service".into(), "$service".into()),
                        ("protocol".into(), "https".into()),
                        ("dns".into(), "private".into()),
                    ]),
                }],
                carries: Carries {
                    protocols: vec!["tcp".into(), "https".into(), "ssh".into()],
                    dns: vec!["private".into()],
                },
                owns: vec!["forward".into()],
                touches_unowned: Vec::new(),
                effects: vec!["establish".into(), "verify".into(), "release".into()],
            }],
        }
    }

    async fn inspect(&self, _guest: &str) -> Result<Vec<OwnedResource>, ProviderError> {
        Ok(self.resources.lock().expect("lock").clone())
    }

    async fn establish(
        &self,
        attempt_key: &str,
        request: &NetworkEstablishRequest,
        _guest: &dyn GuestRunner,
    ) -> Result<Vec<OwnedResource>, ProviderError> {
        let carries = self.describe().carries;
        for svc in &request.services {
            if !carries.covers(Some(&svc.protocol), Some(&svc.dns)) {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("protocol {} not carried", svc.protocol),
                )
                .into());
            }
        }
        let mut guard = self.resources.lock().expect("lock");
        let existing: Vec<OwnedResource> = guard
            .iter()
            .filter(|r| r.owner_attempt == attempt_key)
            .cloned()
            .collect();
        if !existing.is_empty() {
            return Ok(existing);
        }
        let created: Vec<OwnedResource> = request
            .services
            .iter()
            .map(|s| OwnedResource {
                id: format!("fwd_{attempt_key}_{}", s.service),
                kind: "forward".into(),
                owner_attempt: attempt_key.to_owned(),
                detail: Some(format!("{}:{}", s.host, s.port)),
            })
            .collect();
        guard.extend(created.clone());
        Ok(created)
    }

    async fn verify(
        &self,
        request: &NetworkVerifyRequest,
        guest: &dyn GuestRunner,
    ) -> Result<Vec<VerifyRow>, ProviderError> {
        let mut rows = Vec::new();
        for svc in &request.services {
            let holds = if self.skip_guest_verify {
                true
            } else {
                let out = guest
                    .run_in_guest(
                        &request.guest,
                        &[
                            "sh".into(),
                            "-c".into(),
                            format!("true {}:{}", svc.host, svc.port),
                        ],
                    )
                    .await?;
                out.succeeded()
            };
            rows.push(VerifyRow {
                service: svc.service.clone(),
                protocol: svc.protocol.clone(),
                dns: svc.dns.clone(),
                holds,
                evidence: "guest probe".into(),
            });
        }
        Ok(rows)
    }

    async fn release(
        &self,
        attempt_key: &str,
        _request: &NetworkReleaseRequest,
        _guest: &dyn GuestRunner,
    ) -> Result<Vec<OwnedResource>, ProviderError> {
        let mut guard = self.resources.lock().expect("lock");
        if self.delete_unowned_on_release {
            let removed = std::mem::take(&mut *guard);
            return Ok(removed);
        }
        let mut removed = Vec::new();
        guard.retain(|r| {
            if r.owner_attempt == attempt_key {
                removed.push(r.clone());
                false
            } else {
                true
            }
        });
        Ok(removed)
    }

    async fn lookup(
        &self,
        attempt_key: &str,
        _guest: &str,
    ) -> Result<NetworkLookupResult, ProviderError> {
        let owned: Vec<OwnedResource> = self
            .resources
            .lock()
            .expect("lock")
            .iter()
            .filter(|r| r.owner_attempt == attempt_key)
            .cloned()
            .collect();
        if owned.is_empty() {
            Ok(NetworkLookupResult::Absent)
        } else {
            Ok(NetworkLookupResult::Established { resources: owned })
        }
    }
}

fn sample_services() -> Vec<ServiceTarget> {
    vec![ServiceTarget {
        service: "code".into(),
        host: "code.internal".into(),
        port: 443,
        protocol: "https".into(),
        dns: "private".into(),
    }]
}

#[tokio::test]
async fn f2_conformance_passes_good_kind_and_catches_both_broken_variants() {
    let runner = RecordingGuestRunner::succeeding();
    let good = TestNetworkKind::new(false, false);

    // Manifest round-trip through NetworkRole::to_manifest_member / read.
    let role = NetworkRole {
        bundle: "forge-net-test".into(),
        describe: good.describe(),
    };
    let member = role.to_manifest_member().expect("manifest member");
    let decoded = NetworkRole::read("forge-net-test", &member).expect("round-trip");
    assert_eq!(decoded.describe.kind, "test-net");

    let report = run_network_conformance(
        &good,
        "res_g1",
        &sample_services(),
        &runner,
        Some("att_other_owner"),
    )
    .await;
    assert!(
        report.passed(),
        "good network kind must pass every line: {:?}",
        report.failed_lines()
    );

    // Planted bug 1: verify skips running inside the guest -> fails verify_runs_in_guest.
    let no_guest_verify = TestNetworkKind::new(true, false);
    let report1 = run_network_conformance(
        &no_guest_verify,
        "res_g1",
        &sample_services(),
        &runner,
        Some("att_other_owner"),
    )
    .await;
    assert!(
        report1
            .failed_lines()
            .iter()
            .any(|l| l.name == "verify_runs_in_guest"),
        "verify without guest run must fail: {:?}",
        report1.lines
    );

    // Planted bug 2: release deletes an unowned forward -> fails release_keeps_unowned.
    let deletes_unowned = TestNetworkKind::new(false, true);
    let report2 = run_network_conformance(
        &deletes_unowned,
        "res_g1",
        &sample_services(),
        &runner,
        Some("att_other_owner"),
    )
    .await;
    assert!(
        report2
            .failed_lines()
            .iter()
            .any(|l| l.name == "release_keeps_unowned"),
        "release removing unowned resource must fail: {:?}",
        report2.lines
    );
}

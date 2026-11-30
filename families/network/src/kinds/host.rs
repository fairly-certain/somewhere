//! Host-backed network path kinds: `host-routes` and `host-gateway`.

use std::collections::BTreeMap;

use sw_bundle::network_role::{
    GuestRunner, NetworkDescribe, NetworkEstablishRequest, NetworkKind, NetworkLookupResult,
    NetworkReleaseRequest, NetworkVerb, NetworkVerifyRequest, OwnedResource, VerifyRow,
};
use sw_compute::ProviderError;
use sw_conditions::{Carries, ConditionClause, DEFAULT_SCOPE, EXEC_V1, GATEWAY_REACH_V1, Offer};
use sw_kernel_types::ProviderClass;

use super::{OwnedLedger, check_carries, reach_clauses, verify_from_guest};

/// `host-routes`: replaces `Constraints::network = Network::Host` (Docker & Apple guests).
#[derive(Debug)]
pub struct HostRoutesKind {
    pub instance: String,
    pub scope: String,
}

impl HostRoutesKind {
    pub fn new(instance: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
        }
    }
}

impl NetworkKind for HostRoutesKind {
    const NAME: &'static str = "host-routes";
    const VERBS: &'static [NetworkVerb] = NetworkVerb::ALL;

    fn describe(&self) -> NetworkDescribe {
        let carries = Carries {
            protocols: vec!["tcp".into(), "https".into(), "ssh".into()],
            dns: vec!["private".into(), "public".into()],
        };
        NetworkDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
            uses: Vec::new(),
            carries: carries.clone(),
            owns: Vec::new(),
            offers: vec![Offer {
                offer: "host-routes.work-access.v1".into(),
                instance: self.instance.clone(),
                scope: self.scope.clone(),
                uses: Vec::new(),
                inputs: BTreeMap::from([("guest".into(), "machine".into())]),
                requires: vec![ConditionClause {
                    condition_type: EXEC_V1.into(),
                    arguments: BTreeMap::from([("machine".into(), "$guest".into())]),
                }],
                establishes: reach_clauses(&["tcp", "https", "ssh"], "private"),
                carries,
                owns: Vec::new(),
                touches_unowned: Vec::new(),
                effects: vec!["verify".into()],
            }],
        }
    }

    async fn inspect(&self, _guest: &str) -> Result<Vec<OwnedResource>, ProviderError> {
        Ok(Vec::new())
    }

    async fn establish(
        &self,
        _attempt_key: &str,
        request: &NetworkEstablishRequest,
        guest: &dyn GuestRunner,
    ) -> Result<Vec<OwnedResource>, ProviderError> {
        check_carries(&self.describe().carries, &request.services)?;
        let _ = verify_from_guest(&request.guest, &request.services, guest).await?;
        Ok(Vec::new())
    }

    async fn verify(
        &self,
        request: &NetworkVerifyRequest,
        guest: &dyn GuestRunner,
    ) -> Result<Vec<VerifyRow>, ProviderError> {
        check_carries(&self.describe().carries, &request.services)?;
        verify_from_guest(&request.guest, &request.services, guest).await
    }

    async fn release(
        &self,
        _attempt_key: &str,
        _request: &NetworkReleaseRequest,
        _guest: &dyn GuestRunner,
    ) -> Result<Vec<OwnedResource>, ProviderError> {
        Ok(Vec::new())
    }

    async fn lookup(
        &self,
        _attempt_key: &str,
        _guest: &str,
    ) -> Result<NetworkLookupResult, ProviderError> {
        Ok(NetworkLookupResult::Absent)
    }
}

/// `host-gateway`: replaces `Constraints::network = Network::Gateway` (Firecracker bridge gateway).
#[derive(Debug)]
pub struct HostGatewayKind {
    pub instance: String,
    pub scope: String,
    ledger: OwnedLedger,
}

impl HostGatewayKind {
    pub fn new(instance: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
            ledger: OwnedLedger::default(),
        }
    }

    fn carries() -> Carries {
        Carries {
            protocols: vec!["tcp".into(), "https".into(), "ssh".into()],
            dns: vec!["private".into()],
        }
    }
}

impl NetworkKind for HostGatewayKind {
    const NAME: &'static str = "host-gateway";
    const VERBS: &'static [NetworkVerb] = NetworkVerb::ALL;

    fn describe(&self) -> NetworkDescribe {
        let carries = Self::carries();
        NetworkDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
            uses: vec!["host-gateway".into()],
            carries: carries.clone(),
            owns: vec!["gateway-route".into()],
            offers: vec![Offer {
                offer: "host-gateway.work-access.v1".into(),
                instance: self.instance.clone(),
                scope: self.scope.clone(),
                uses: vec!["host-gateway".into()],
                inputs: BTreeMap::from([("guest".into(), "machine".into())]),
                requires: vec![
                    ConditionClause {
                        condition_type: EXEC_V1.into(),
                        arguments: BTreeMap::from([("machine".into(), "$guest".into())]),
                    },
                    ConditionClause {
                        condition_type: GATEWAY_REACH_V1.into(),
                        arguments: BTreeMap::from([
                            ("gateway".into(), "$gateway".into()),
                            ("service".into(), "$service".into()),
                        ]),
                    },
                ],
                establishes: reach_clauses(&["tcp", "https", "ssh"], "private"),
                carries,
                owns: vec!["gateway-route".into()],
                touches_unowned: Vec::new(),
                effects: vec!["establish".into(), "verify".into(), "release".into()],
            }],
        }
    }

    async fn inspect(&self, _guest: &str) -> Result<Vec<OwnedResource>, ProviderError> {
        Ok(self.ledger.all())
    }

    async fn establish(
        &self,
        attempt_key: &str,
        request: &NetworkEstablishRequest,
        _guest: &dyn GuestRunner,
    ) -> Result<Vec<OwnedResource>, ProviderError> {
        check_carries(&Self::carries(), &request.services)?;
        Ok(self.ledger.insert_if_absent(attempt_key, || {
            vec![OwnedResource {
                id: format!("gw-route:{attempt_key}:{}", request.guest),
                kind: "gateway-route".into(),
                owner_attempt: attempt_key.to_owned(),
                detail: Some("host bridge gateway route".into()),
            }]
        }))
    }

    async fn verify(
        &self,
        request: &NetworkVerifyRequest,
        guest: &dyn GuestRunner,
    ) -> Result<Vec<VerifyRow>, ProviderError> {
        check_carries(&Self::carries(), &request.services)?;
        verify_from_guest(&request.guest, &request.services, guest).await
    }

    async fn release(
        &self,
        attempt_key: &str,
        _request: &NetworkReleaseRequest,
        _guest: &dyn GuestRunner,
    ) -> Result<Vec<OwnedResource>, ProviderError> {
        Ok(self.ledger.remove_attempt(attempt_key))
    }

    async fn lookup(
        &self,
        attempt_key: &str,
        _guest: &str,
    ) -> Result<NetworkLookupResult, ProviderError> {
        let owned = self.ledger.by_attempt(attempt_key);
        if owned.is_empty() {
            Ok(NetworkLookupResult::Absent)
        } else {
            Ok(NetworkLookupResult::Established { resources: owned })
        }
    }
}

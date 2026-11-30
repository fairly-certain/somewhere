//! Guest-oriented network path kinds: `routed`, `ssh-forward`, and `tailscale-guest`.

use std::collections::BTreeMap;

use sw_bundle::network_role::{
    GuestRunner, NetworkDescribe, NetworkEstablishRequest, NetworkKind, NetworkLookupResult,
    NetworkReleaseRequest, NetworkVerb, NetworkVerifyRequest, OwnedResource, VerifyRow,
};
use sw_compute::ProviderError;
use sw_conditions::{
    ACCESS_V1, Carries, ConditionClause, DEFAULT_SCOPE, EXEC_V1, GATEWAY_REACH_V1, Offer,
};
use sw_kernel_types::ProviderClass;

use super::{OwnedLedger, check_carries, reach_clauses, verify_from_guest};

/// `routed`: guest already sits on a network that routes to the services; `establish` owns
/// nothing and delegates directly to guest verification.
#[derive(Debug)]
pub struct RoutedKind {
    pub instance: String,
    pub scope: String,
    pub carries: Carries,
}

impl RoutedKind {
    pub fn new(instance: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
            carries: Carries {
                protocols: vec!["tcp".into(), "https".into(), "ssh".into()],
                dns: vec!["private".into(), "public".into()],
            },
        }
    }
}

impl NetworkKind for RoutedKind {
    const NAME: &'static str = "routed";
    const VERBS: &'static [NetworkVerb] = NetworkVerb::ALL;

    fn describe(&self) -> NetworkDescribe {
        let protocols: Vec<&str> = self.carries.protocols.iter().map(String::as_str).collect();
        NetworkDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
            uses: Vec::new(),
            carries: self.carries.clone(),
            owns: Vec::new(),
            offers: vec![Offer {
                offer: "routed.work-access.v1".into(), // ast-grep-ignore: no-capability-literal-rust -- offer name (facts-and-offers.md), not a capability
                instance: self.instance.clone(),
                scope: self.scope.clone(),
                uses: Vec::new(),
                inputs: BTreeMap::from([
                    ("guest".into(), "machine".into()),
                    ("services".into(), "service[]".into()),
                ]),
                requires: vec![ConditionClause {
                    condition_type: EXEC_V1.into(),
                    arguments: BTreeMap::from([("machine".into(), "$guest".into())]),
                }],
                establishes: reach_clauses(&protocols, "private"),
                carries: self.carries.clone(),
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
        check_carries(&self.carries, &request.services)?;
        let _ = verify_from_guest(&request.guest, &request.services, guest).await?;
        Ok(Vec::new())
    }

    async fn verify(
        &self,
        request: &NetworkVerifyRequest,
        guest: &dyn GuestRunner,
    ) -> Result<Vec<VerifyRow>, ProviderError> {
        check_carries(&self.carries, &request.services)?;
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

/// `ssh-forward`: TCP/HTTPS/SSH forwarding + guest host entries through a gateway; refuses UDP/IP.
#[derive(Debug)]
pub struct SshForwardKind {
    pub instance: String,
    pub scope: String,
    ledger: OwnedLedger,
}

impl SshForwardKind {
    pub fn new(instance: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
            ledger: OwnedLedger::default(),
        }
    }

    pub fn with_seeded(instance: impl Into<String>, seeded: Vec<OwnedResource>) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
            ledger: OwnedLedger::with_seeded(seeded),
        }
    }

    fn carries() -> Carries {
        Carries {
            protocols: vec!["tcp".into(), "https".into(), "ssh".into()],
            dns: vec!["private".into()],
        }
    }
}

impl NetworkKind for SshForwardKind {
    const NAME: &'static str = "ssh-forward";
    const VERBS: &'static [NetworkVerb] = NetworkVerb::ALL;

    fn describe(&self) -> NetworkDescribe {
        let carries = Self::carries();
        NetworkDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
            uses: vec!["ssh".into()],
            carries: carries.clone(),
            owns: vec!["forward".into(), "host-entry".into()],
            offers: vec![Offer {
                offer: "ssh-forward.work-access.v1".into(),
                instance: self.instance.clone(),
                scope: self.scope.clone(),
                uses: vec!["ssh".into()],
                inputs: BTreeMap::from([
                    ("guest".into(), "machine".into()),
                    ("gateway".into(), "gateway".into()),
                    ("services".into(), "service[]".into()),
                ]),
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
                    ConditionClause {
                        condition_type: ACCESS_V1.into(),
                        arguments: BTreeMap::from([
                            ("principal".into(), "machine:$guest".into()),
                            ("destination".into(), "gateway:$gateway".into()),
                        ]),
                    },
                ],
                establishes: reach_clauses(&["tcp", "https", "ssh"], "private"),
                carries,
                owns: vec!["forward".into(), "host-entry".into()],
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
            let mut out = Vec::new();
            for svc in &request.services {
                out.push(OwnedResource {
                    id: format!("fwd:{attempt_key}:{}", svc.service),
                    kind: "forward".into(),
                    owner_attempt: attempt_key.to_owned(),
                    detail: Some(format!("{}:{}", svc.host, svc.port)),
                });
                out.push(OwnedResource {
                    id: format!("hosts:{attempt_key}:{}", svc.host),
                    kind: "host-entry".into(),
                    owner_attempt: attempt_key.to_owned(),
                    detail: Some(svc.host.clone()),
                });
            }
            out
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

/// `tailscale-guest`: ephemeral Tailscale node enrolled inside the guest; carries IP/TCP/UDP.
#[derive(Debug)]
pub struct TailscaleGuestKind {
    pub instance: String,
    pub scope: String,
    ledger: OwnedLedger,
}

impl TailscaleGuestKind {
    pub fn new(instance: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
            ledger: OwnedLedger::default(),
        }
    }

    pub fn with_seeded(instance: impl Into<String>, seeded: Vec<OwnedResource>) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
            ledger: OwnedLedger::with_seeded(seeded),
        }
    }

    fn carries() -> Carries {
        Carries {
            protocols: vec![
                "ip".into(),
                "tcp".into(),
                "udp".into(),
                "https".into(),
                "ssh".into(),
            ],
            dns: vec!["private".into()],
        }
    }
}

impl NetworkKind for TailscaleGuestKind {
    const NAME: &'static str = "tailscale-guest";
    const VERBS: &'static [NetworkVerb] = NetworkVerb::ALL;

    fn describe(&self) -> NetworkDescribe {
        let carries = Self::carries();
        NetworkDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
            uses: vec!["tailscale".into()],
            carries: carries.clone(),
            owns: vec!["guest-node".into()],
            offers: vec![Offer {
                offer: "tailscale-guest.work-access.v1".into(),
                instance: self.instance.clone(),
                scope: self.scope.clone(),
                uses: vec!["tailscale".into()],
                inputs: BTreeMap::from([
                    ("guest".into(), "machine".into()),
                    ("services".into(), "service[]".into()),
                ]),
                requires: vec![
                    ConditionClause {
                        condition_type: EXEC_V1.into(),
                        arguments: BTreeMap::from([("machine".into(), "$guest".into())]),
                    },
                    ConditionClause {
                        condition_type: ACCESS_V1.into(),
                        arguments: BTreeMap::from([
                            ("principal".into(), "machine:$guest".into()),
                            ("destination".into(), "tailnet:work".into()),
                        ]),
                    },
                ],
                establishes: reach_clauses(&["ip", "tcp", "udp", "https", "ssh"], "private"),
                carries,
                owns: vec!["guest-node".into()],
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
                id: format!("ts-node:{attempt_key}:{}", request.guest),
                kind: "guest-node".into(),
                owner_attempt: attempt_key.to_owned(),
                detail: Some(format!("ephemeral node for {}", request.guest)),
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

/// `wireguard`: WireGuard tunnel established for a guest or userspace VPN profile; carries
/// IP/TCP/UDP/HTTPS/SSH with private DNS and owns a `wireguard-interface` resource.
#[derive(Debug)]
pub struct WireGuardKind {
    pub instance: String,
    pub scope: String,
    ledger: OwnedLedger,
}

impl WireGuardKind {
    pub fn new(instance: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
            ledger: OwnedLedger::default(),
        }
    }

    pub fn with_seeded(instance: impl Into<String>, seeded: Vec<OwnedResource>) -> Self {
        Self {
            instance: instance.into(),
            scope: DEFAULT_SCOPE.into(),
            ledger: OwnedLedger::with_seeded(seeded),
        }
    }

    fn carries() -> Carries {
        Carries {
            protocols: vec![
                "ip".into(),
                "tcp".into(),
                "udp".into(),
                "https".into(),
                "ssh".into(),
            ],
            dns: vec!["private".into(), "public".into()],
        }
    }
}

impl NetworkKind for WireGuardKind {
    const NAME: &'static str = "wireguard";
    const VERBS: &'static [NetworkVerb] = NetworkVerb::ALL;

    fn describe(&self) -> NetworkDescribe {
        let carries = Self::carries();
        NetworkDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
            uses: vec!["wireguard".into()],
            carries: carries.clone(),
            owns: vec!["wireguard-interface".into()],
            offers: vec![Offer {
                offer: "wireguard.work-access.v1".into(), // ast-grep-ignore: no-capability-literal-rust -- offer name (facts-and-offers.md), not a capability
                instance: self.instance.clone(),
                scope: self.scope.clone(),
                uses: vec!["wireguard".into()],
                inputs: BTreeMap::from([
                    ("guest".into(), "machine".into()),
                    ("services".into(), "service[]".into()),
                ]),
                requires: vec![
                    ConditionClause {
                        condition_type: EXEC_V1.into(),
                        arguments: BTreeMap::from([("machine".into(), "$guest".into())]),
                    },
                    ConditionClause {
                        condition_type: ACCESS_V1.into(),
                        arguments: BTreeMap::from([
                            ("principal".into(), "machine:$guest".into()),
                            ("destination".into(), "wireguard:work".into()),
                        ]),
                    },
                ],
                establishes: reach_clauses(&["ip", "tcp", "udp", "https", "ssh"], "private"),
                carries,
                owns: vec!["wireguard-interface".into()],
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
                id: format!("wg:{attempt_key}:{}", request.guest),
                kind: "wireguard-interface".into(),
                owner_attempt: attempt_key.to_owned(),
                detail: Some(format!("wireguard interface for {}", request.guest)),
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

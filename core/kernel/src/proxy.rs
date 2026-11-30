//! Proxy delegations (core-and-federation.md, "Replication": "a later proxy carries
//! audience-bound delegated authority and the original principal"; fixtures decision 39).
//! A person asks the daemon on their own host; when another enrolled daemon owns what the
//! Intent acts on, this daemon, the issuer, records a `kernel.delegation.proxy.v1` Operation
//! in its own log as its own principal and presents a [`Credential`] naming that record to
//! the owner, the audience, on the peer route. The owner verifies the credential against the
//! issuer's enrolled identity, records it in its own log as an Operation of the same
//! capability, and admits the one Intent the credential's scope names as the person, under a
//! proxy [`Delegation`] whose ceiling is that scope, deciding it under its own policy.
//!
//! The kernel holds the rules and the records; `forge-federation` carries the credential
//! over the tailnet and runs the records' handler, as it runs enrolment.
//!
//! The readings picked where the plan is open:
//!
//! - The scope is one Intent, by its capability, parent, key and payload digest, or one read.
//!   Anything else under the credential is outside its ceiling and is denied before any
//!   policy layer is read.
//! - No transitive hop. A credential names its issuer and its audience, and the audience
//!   admits it only from the issuer, so it is never re-presented to a third daemon.
//! - One person across daemons. The socket principal, `user@host`, is the person on one host;
//!   the tailnet login is the person across daemons. The credential carries both; the audience
//!   takes the login only when its own enrolment of the issuer recorded the same one, and a
//!   policy statement or saved approval may then name the person as `login:<login>`.
//! - A delegated run is carried only under a grant in force at the issuer and within its
//!   ceiling there, and the audience admits it under its own ceiling of the same name too, so
//!   it is never wider than its grant at either daemon.
//! - [`LIFETIME`] bounds a credential: long enough to reach the owner and be admitted, short
//!   enough that a captured one is soon useless.
//!
//! A proxy record's lifecycle is explicit, [`ProxyAt`]: a record issued for a root Intent or
//! a read, or admitted from a peer, `Holds` until its credential expires and then `Expired`;
//! a record issued for a remote child `Carries` it until the child settles at its authority,
//! and settles as the child did. What a record ran is recorded on it as `proxied` entries.

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Code, Refusal};
use crate::id::{DaemonId, DecisionId, OperationId};
use crate::intent::Intent;
use crate::principal::{CapabilityName, Delegation, IntentKey, Principal, Proxied, ProxyScope};
use crate::reason;

/// The capability that records a proxy, at its issuer and at its audience.
pub const PROXY: &str = "kernel.delegation.proxy.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it

// The other composed capabilities of the kernel's namespace (registry::COMPOSED), which
// forge-federation registers and runs: enrolment, revocation and quarantine of a peer daemon.
// ast-grep-ignore: no-capability-literal-rust -- home(names): a composed name in the kernel's own namespace, which the kernel reserves and forge-federation registers by this constant; forge-names is generated from the kernel, so the kernel takes no constant from it
pub const ENROLL: &str = "kernel.daemon.enroll.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): a composed name in the kernel's own namespace, which the kernel reserves and forge-federation registers by this constant; forge-names is generated from the kernel, so the kernel takes no constant from it
pub const REVOKE: &str = "kernel.daemon.revoke.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): a composed name in the kernel's own namespace, which the kernel reserves and forge-federation registers by this constant; forge-names is generated from the kernel, so the kernel takes no constant from it
pub const QUARANTINE: &str = "kernel.daemon.quarantine.v1";

pub use sw_kernel_types::principal::{PROXY_CEILING, TRANSFER};

/// How long a credential lasts.
pub const LIFETIME: SignedDuration = SignedDuration::from_mins(5);

/// Whom a proxy carries: their principal on the issuer's host and the tailnet login the
/// issuer's enrolment of itself recorded for its node, none for a tagged node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Person {
    pub local: Principal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
}

/// The delegated run a proxy carries: its grant in the issuer's log, the Decision that
/// granted it, the person, its ceiling's name and its expiry, which the credential never
/// outlives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<OperationId>,
    pub granted_by: DecisionId,
    #[serde(rename = "for")]
    pub for_person: Principal,
    pub ceiling: String,
    pub expires: Timestamp,
}

/// What the issuer presents to the audience, the contract's `ProxyCredential`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub proxy: OperationId,
    pub issuer: DaemonId,
    pub epoch: u64,
    pub audience: DaemonId,
    pub principal: Principal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<Person>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<Run>,
    pub scope: ProxyScope,
    pub expires: Timestamp,
    pub granted_by: DecisionId,
}

/// A remote child a record carries: the capability and arguments it is admitted with at its
/// authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carried {
    pub capability: CapabilityName,
    pub arguments: Value,
}

/// What an issuer was asked to carry: to which daemon, for whom, what, and until when. A
/// record that carries a remote child names it and no expiry: each presentation of it is a
/// credential of its own, valid for [`LIFETIME`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issued {
    pub audience: DaemonId,
    pub principal: Principal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<Run>,
    pub scope: ProxyScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child: Option<Carried>,
}

/// A proxy record's arguments: what the issuer carries, or the credential the audience
/// admitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ProxyArguments {
    Issued(Issued),
    Admitted(Credential),
}

impl ProxyArguments {
    /// A record's arguments, refused unless they are one of the two forms with a carried
    /// principal and a scope that names what it covers.
    pub fn parse(arguments: &Value) -> Result<ProxyArguments, String> {
        let parsed: ProxyArguments = serde_json::from_value(arguments.clone()).map_err(|e| {
            format!("a proxy is {{\"issued\": request}} or {{\"admitted\": credential}}: {e}")
        })?;
        let (principal, run, scope) = match &parsed {
            ProxyArguments::Issued(i) => {
                if i.expires.is_none() && i.child.is_none() {
                    return Err("an issued proxy names its expiry or the child it carries".into());
                }
                (&i.principal, &i.run, &i.scope)
            }
            ProxyArguments::Admitted(c) => (&c.principal, &c.run, &c.scope),
        };
        if !carried(principal, run.as_ref()) {
            return Err(format!(
                "a proxy carries a person, user@host, or a delegated agent run with its grant, not {principal}"
            ));
        }
        valid_scope(scope)?;
        Ok(parsed)
    }

    /// Where the record stands at `now`, before it settles.
    pub fn at(&self, now: Timestamp) -> ProxyAt {
        match self {
            ProxyArguments::Issued(Issued {
                child: Some(child), ..
            }) => ProxyAt::Carries(Box::new(child.clone())),
            ProxyArguments::Issued(Issued {
                expires: Some(expires),
                ..
            })
            | ProxyArguments::Admitted(Credential { expires, .. })
                if now < *expires =>
            {
                ProxyAt::Holds { until: *expires }
            }
            ProxyArguments::Issued(Issued { expires, .. }) => ProxyAt::Expired {
                at: expires.unwrap_or(now),
            },
            ProxyArguments::Admitted(Credential { expires, .. }) => {
                ProxyAt::Expired { at: *expires }
            }
        }
    }
}

/// Where a proxy record stands while it is live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyAt {
    /// Its credential is in force until `until`: the record waits on that instant.
    Holds { until: Timestamp },
    /// Its credential expired: the record settles with what it ran.
    Expired { at: Timestamp },
    /// It carries a remote child: presented at the child's authority, it waits there until
    /// the child settles and settles as the child did.
    Carries(Box<Carried>),
}

/// What a proxy ran, recorded on its records: the Operation the audience admitted, at its
/// authority, with its capability, key and state when it answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxiedRef {
    pub operation: OperationId,
    pub authority: DaemonId,
    pub capability: CapabilityName,
    pub key: IntentKey,
    pub state: String,
}

/// Whether `principal`, with `run`, is someone a proxy carries: a person, or a delegated
/// agent run acting for one whose ceiling and grant are named.
pub fn carried(principal: &Principal, run: Option<&Run>) -> bool {
    match (principal, run) {
        (Principal::Person(_), None) => true,
        (Principal::Agent { .. }, Some(run)) => {
            matches!(run.for_person, Principal::Person(_))
                && !run.ceiling.is_empty()
                && run.ceiling != PROXY_CEILING
        }
        _ => false,
    }
}

fn valid_scope(scope: &ProxyScope) -> Result<(), String> {
    if scope.action.is_empty() {
        return Err("a proxy's scope names its action".into());
    }
    if scope.action == TRANSFER {
        if scope.resources.is_empty() || scope.destination.is_none() {
            return Err("a proxied read names the resources it reads and their destination".into());
        }
    } else if scope.key.is_none() || scope.payload_digest.is_none() {
        return Err("a proxied Intent's scope names its key and payload digest".into());
    }
    Ok(())
}

/// The scope of exactly `intent`.
pub fn intent_scope(intent: &Intent) -> Result<ProxyScope, Refusal> {
    let digest = intent.payload_digest().map_err(|e| {
        Refusal::new(
            Code::Failed,
            reason::SW_PROXY_CREDENTIAL,
            format!("the Intent's payload has no digest: {e}"),
        )
    })?;
    Ok(ProxyScope {
        action: intent.capability.to_string(),
        resources: Vec::new(),
        destination: None,
        parent: intent.parent,
        key: Some(intent.key.clone()),
        payload_digest: Some(digest),
    })
}

/// The proxy record that carries `child`, a composite's child at `authority`, as this
/// daemon's own child of the composite under the child's key: it presents the child there
/// and settles as the child did. The child's person, and its run when a delegated run's
/// composite dispatched it, are what the record carries.
pub(crate) fn carrier(
    me: DaemonId,
    authority: DaemonId,
    child: Intent,
) -> Result<Intent, crate::kernel::Abort> {
    let scope = intent_scope(&child)?;
    let run = match (&child.principal, &child.delegation) {
        (Principal::Agent { .. }, Some(d)) => Some(Run {
            grant: None,
            granted_by: d.granted_by,
            for_person: d.for_person.clone(),
            ceiling: d.ceiling.clone(),
            expires: d.expires,
        }),
        _ => None,
    };
    let issued = ProxyArguments::Issued(Issued {
        audience: authority,
        principal: child.principal.clone(),
        login: None,
        run,
        scope,
        expires: None,
        child: Some(Carried {
            capability: child.capability.clone(),
            arguments: child.arguments.clone(),
        }),
    });
    let arguments = serde_json::to_value(&issued).map_err(crate::kernel::malformed)?;
    Ok(Intent {
        principal: Principal::Daemon(me),
        delegation: None,
        parent: child.parent,
        key: child.key,
        capability: CapabilityName::new(PROXY).map_err(crate::kernel::malformed)?,
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: child.context,
    })
}

/// Whether `intent` is a remote child another daemon carried here: its parent is that
/// daemon's composite, which this log does not hold, and the proxy it came under names it.
pub(crate) fn remote_child(intent: &Intent, me: DaemonId) -> bool {
    intent
        .delegation
        .as_ref()
        .and_then(|d| d.proxy.as_ref())
        .is_some_and(|p| p.via != me && intent.parent.is_some() && p.scope.parent == intent.parent)
}

/// Whether `intent` is this daemon's own `kernel.delegation.proxy.v1` carrier for a remote
/// child of `(parent_id, parent_principal)`: principal `Principal::Daemon(me)` with no
/// delegation, `Issued` with `child: Some(..)`, carrying `parent_principal` under
/// `scope.parent == Some(parent_id)`.
pub(crate) fn carrier_for_parent(
    intent: &Intent,
    me: DaemonId,
    parent_id: OperationId,
    parent_principal: &Principal,
) -> bool {
    if intent.principal != Principal::Daemon(me)
        || intent.delegation.is_some()
        || intent.capability.as_str() != PROXY
    {
        return false;
    }
    matches!(
        ProxyArguments::parse(&intent.arguments),
        Ok(ProxyArguments::Issued(issued))
            if issued.child.is_some()
                && &issued.principal == parent_principal
                && issued.scope.parent == Some(parent_id)
    )
}

/// A credential the audience admits, before its record is written: the delegation an
/// Intent it covers is admitted under, once the record's Decision is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    pub credential: Credential,
    /// The login this daemon's enrolment of the issuer recorded, which the credential named.
    pub login: Option<String>,
}

fn denied(reason: crate::Reason, message: String) -> Refusal {
    Refusal::new(Code::DecisionDenied, reason, message)
}

/// Checks a credential `presenter` presented to `me`, presenter being the enrolled daemon
/// the connection resolved to and `recorded` the login this daemon's enrolment of it
/// recorded. It is refused when this daemon is not its audience, when presenter did not
/// issue it, when it expired, when it carries no person, or when its person's login is not
/// the one recorded: a login is never taken on another daemon's word.
pub fn admit(
    credential: Credential,
    me: DaemonId,
    presenter: DaemonId,
    recorded: Option<&str>,
    now: Timestamp,
) -> Result<Admission, Refusal> {
    let c = &credential;
    if c.audience != me {
        return Err(denied(
            reason::SW_PROXY_AUDIENCE,
            format!(
                "the proxy {} is for {}, not {me}; a proxy is never presented to another daemon",
                c.proxy, c.audience
            ),
        ));
    }
    if c.issuer != presenter {
        return Err(denied(
            reason::SW_PROXY_ISSUER,
            format!(
                "the proxy {} was issued by {} and presented by {presenter}; only its issuer presents it",
                c.proxy, c.issuer
            ),
        ));
    }
    if c.expires <= now {
        return Err(Refusal::new(
            Code::DelegationExpired,
            reason::SW_PROXY_EXPIRED,
            format!(
                "the proxy {} for {} expired at {}",
                c.proxy, c.principal, c.expires
            ),
        ));
    }
    if !carried(&c.principal, c.run.as_ref()) {
        return Err(denied(
            reason::SW_PROXY_PRINCIPAL,
            format!(
                "a proxy carries a person, user@host, or a delegated agent run with its grant, not {}",
                c.principal
            ),
        ));
    }
    if let Some(run) = &c.run
        && c.expires > run.expires
    {
        return Err(denied(
            reason::SW_PROXY_RUN,
            format!(
                "the proxy {} outlives the grant of {}, which expires at {}",
                c.proxy, c.principal, run.expires
            ),
        ));
    }
    let person = c.run.as_ref().map_or(&c.principal, |r| &r.for_person);
    if let Some(carried) = &c.person {
        if &carried.local != person {
            return Err(denied(
                reason::SW_PROXY_PERSON,
                format!(
                    "the proxy {} acts for {person} and carries the person {}",
                    c.proxy, carried.local
                ),
            ));
        }
        if let Some(login) = &carried.login
            && Some(login.as_str()) != recorded
        {
            return Err(denied(
                reason::SW_PROXY_LOGIN,
                format!(
                    "the proxy {} carries the login {login}, and this daemon's enrolment of {presenter} recorded {}",
                    c.proxy,
                    recorded.unwrap_or("no login")
                ),
            ));
        }
    }
    valid_scope(&c.scope)
        .map_err(|why| Refusal::new(Code::Failed, reason::SW_PROXY_CREDENTIAL, why))?;
    let login = c.person.as_ref().and_then(|p| p.login.clone());
    Ok(Admission { credential, login })
}

impl Admission {
    /// The delegation the covered Intent is admitted under, `granted_by` the Decision this
    /// daemon's record of the credential was accepted with. A run is admitted for its person
    /// under this daemon's ceiling of its grant's name as well as the proxy's scope.
    pub fn delegation(&self, granted_by: DecisionId) -> Delegation {
        let c = &self.credential;
        let (for_person, ceiling) = match &c.run {
            Some(run) => (run.for_person.clone(), run.ceiling.clone()),
            None => (c.principal.clone(), PROXY_CEILING.to_owned()),
        };
        Delegation {
            for_person,
            ceiling,
            expires: c.expires,
            granted_by,
            proxy: Some(Box::new(Proxied {
                audience: c.audience,
                via: c.issuer,
                record: c.proxy,
                scope: c.scope.clone(),
                login: self.login.clone(),
            })),
            compute_allowance: None,
        }
    }

    /// Refuses an Intent the proxy does not cover: another capability, parent, key or
    /// payload.
    pub fn check_scope(&self, intent: &Intent) -> Result<(), Refusal> {
        let scope = &self.credential.scope;
        let digest = intent.payload_digest().ok();
        if scope.action != intent.capability.as_str()
            || scope.key.as_ref() != Some(&intent.key)
            || scope.payload_digest != digest
            || scope.parent != intent.parent
        {
            return Err(denied(
                reason::SW_PROXY_SCOPE,
                format!(
                    "the proxy {} does not carry {} keyed {} with this payload",
                    self.credential.proxy, intent.capability, intent.key
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ids() -> (DaemonId, DaemonId, OperationId, DecisionId) {
        (
            "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW".parse().unwrap(),
            "dmn_01M6FYH37WM416B4G08RYAJBBG".parse().unwrap(),
            "op_01M6P17C88ZSDZED5SGBPVX9AV".parse().unwrap(),
            "dec_01M6P17C88ZSDZED5SGBPVX9AW".parse().unwrap(),
        )
    }

    fn wake() -> Intent {
        Intent {
            principal: "example@mac".parse().unwrap(),
            delegation: None,
            parent: None,
            key: IntentKey::new("wake-7536").unwrap(),
            capability: CapabilityName::new("machine.start.v1").unwrap(),
            arguments: json!({"machine": "firecracker/int-7536"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        }
    }

    fn credential(now: Timestamp) -> Credential {
        let (mac, linux, record, decision) = ids();
        Credential {
            proxy: record,
            issuer: mac,
            epoch: 1,
            audience: linux,
            principal: "example@mac".parse().unwrap(),
            person: Some(Person {
                local: "example@mac".parse().unwrap(),
                login: Some("person@example.com".into()),
            }),
            run: None,
            scope: intent_scope(&wake()).unwrap(),
            expires: now + LIFETIME,
            granted_by: decision,
        }
    }

    #[test]
    fn a_credential_is_admitted_only_by_its_audience_from_its_issuer_before_it_expires() {
        let now: Timestamp = "2026-11-08T12:00:00Z".parse().unwrap();
        let (mac, linux, _, decision) = ids();
        let login = Some("person@example.com");
        let admitted = admit(credential(now), linux, mac, login, now).unwrap();
        let delegation = admitted.delegation(decision);
        assert_eq!(delegation.ceiling, PROXY_CEILING);
        assert_eq!(delegation.login(), login);
        assert_eq!(delegation.proxy.as_ref().unwrap().via, mac);
        admitted.check_scope(&wake()).unwrap();
        let other = Intent {
            key: IntentKey::new("wake-other").unwrap(),
            ..wake()
        };
        assert_eq!(
            admitted.check_scope(&other).unwrap_err().reason,
            reason::SW_PROXY_SCOPE
        );
        let refused =
            |c: Credential, me, from, login, at| admit(c, me, from, login, at).unwrap_err();
        assert_eq!(
            refused(credential(now), mac, mac, login, now).reason,
            reason::SW_PROXY_AUDIENCE
        );
        assert_eq!(
            refused(credential(now), linux, linux, login, now).reason,
            reason::SW_PROXY_ISSUER
        );
        assert_eq!(
            refused(credential(now), linux, mac, login, now + LIFETIME).code,
            Code::DelegationExpired
        );
        assert_eq!(
            refused(credential(now), linux, mac, Some("someone@else"), now).reason,
            reason::SW_PROXY_LOGIN
        );
        let tagged = Credential {
            principal: "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW".parse().unwrap(),
            ..credential(now)
        };
        assert_eq!(
            refused(tagged, linux, mac, login, now).reason,
            reason::SW_PROXY_PRINCIPAL
        );
    }

    #[test]
    fn a_record_holds_until_its_expiry_or_carries_its_child() {
        let now: Timestamp = "2026-11-08T12:00:00Z".parse().unwrap();
        let admitted = ProxyArguments::Admitted(credential(now));
        let parsed = ProxyArguments::parse(&serde_json::to_value(&admitted).unwrap()).unwrap();
        assert_eq!(
            parsed.at(now),
            ProxyAt::Holds {
                until: now + LIFETIME
            }
        );
        assert_eq!(
            parsed.at(now + LIFETIME),
            ProxyAt::Expired { at: now + LIFETIME }
        );
        let (_, linux, _, _) = ids();
        let child = ProxyArguments::Issued(Issued {
            audience: linux,
            principal: "example@mac".parse().unwrap(),
            login: None,
            run: None,
            scope: intent_scope(&wake()).unwrap(),
            expires: None,
            child: Some(Carried {
                capability: CapabilityName::new("machine.start.v1").unwrap(),
                arguments: json!({"machine": "firecracker/int-7536"}),
            }),
        });
        let text = serde_json::to_value(&child).unwrap();
        assert!(matches!(
            ProxyArguments::parse(&text).unwrap().at(now),
            ProxyAt::Carries(_)
        ));
        assert!(ProxyArguments::parse(&json!({"issued": {}})).is_err());
    }

    #[test]
    fn a_proxy_delegation_round_trips_flat_as_the_contract_writes_it() {
        let now: Timestamp = "2026-11-08T12:00:00Z".parse().unwrap();
        let (mac, linux, _, decision) = ids();
        let delegation = admit(credential(now), linux, mac, Some("person@example.com"), now)
            .unwrap()
            .delegation(decision);
        let text = serde_json::to_value(&delegation).unwrap();
        assert_eq!(text["kind"], "proxy");
        assert_eq!(text["via"], mac.to_string());
        assert_eq!(text["login"], "person@example.com");
        assert_eq!(text["scope"]["action"], "machine.start.v1");
        let back: Delegation = serde_json::from_value(text).unwrap();
        assert_eq!(back, delegation);
        let grant = json!({"for": "example@mac", "ceiling": "c", "expires": "2026-11-08T12:00:00Z", "granted_by": decision.to_string()});
        assert!(
            serde_json::from_value::<Delegation>(grant.clone())
                .unwrap()
                .proxy
                .is_none()
        );
        let mut half = grant;
        half["kind"] = json!("proxy");
        assert!(serde_json::from_value::<Delegation>(half).is_err());
    }

    #[test]
    fn carrier_for_parent_accepts_only_local_daemon_child_carriers_for_parent() {
        let now: Timestamp = "2026-11-08T12:00:00Z".parse().unwrap();
        let (mac, linux, parent_id, _) = ids();
        let other_op: OperationId = "op_01M6P17C88ZSDZED5SGBPVX9AX".parse().unwrap();
        let alice: Principal = "alice@mac".parse().unwrap();
        let bob: Principal = "bob@mac".parse().unwrap();
        let child = Intent {
            principal: alice.clone(),
            delegation: None,
            parent: Some(parent_id),
            key: IntentKey::new("step-remote").unwrap(),
            capability: CapabilityName::new("machine.start.v1").unwrap(),
            arguments: json!({"machine": "firecracker/int-1"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };

        let valid = carrier(mac, linux, child.clone()).expect("carrier");
        assert!(carrier_for_parent(&valid, mac, parent_id, &alice));

        // Wrong local daemon.
        assert!(!carrier_for_parent(&valid, linux, parent_id, &alice));

        // Non-daemon principal.
        let mut wrong_principal = valid.clone();
        wrong_principal.principal = bob.clone();
        assert!(!carrier_for_parent(
            &wrong_principal,
            mac,
            parent_id,
            &alice
        ));

        // Non-proxy capability.
        let mut non_proxy = valid.clone();
        non_proxy.capability = CapabilityName::new("machine.start.v1").unwrap();
        assert!(!carrier_for_parent(&non_proxy, mac, parent_id, &alice));

        // Proxy carrying a different principal than parent_op.
        let mut wrong_carried = child.clone();
        wrong_carried.principal = bob;
        let spoof_principal = carrier(mac, linux, wrong_carried).expect("carrier");
        assert!(!carrier_for_parent(
            &spoof_principal,
            mac,
            parent_id,
            &alice
        ));

        // Proxy carrying a different scope.parent.
        let mut wrong_parent_child = child;
        wrong_parent_child.parent = Some(other_op);
        let mut spoof_parent = carrier(mac, linux, wrong_parent_child).expect("carrier");
        spoof_parent.parent = Some(parent_id);
        assert!(!carrier_for_parent(&spoof_parent, mac, parent_id, &alice));

        // Time-bound Issued proxy without child: Some(..).
        let mut no_child = valid.clone();
        no_child.arguments = serde_json::to_value(ProxyArguments::Issued(Issued {
            audience: linux,
            principal: alice.clone(),
            login: None,
            run: None,
            scope: ProxyScope {
                action: "machine.start.v1".into(),
                resources: Vec::new(),
                destination: None,
                parent: Some(parent_id),
                key: Some(IntentKey::new("step-remote").unwrap()),
                payload_digest: Some(sw_digest::digest("{}").unwrap()),
            },
            expires: Some(now + LIFETIME),
            child: None,
        }))
        .unwrap();
        assert!(!carrier_for_parent(&no_child, mac, parent_id, &alice));

        // Admitted credential rather than Issued carrier.
        let mut admitted = valid;
        admitted.arguments =
            serde_json::to_value(ProxyArguments::Admitted(credential(now))).unwrap();
        assert!(!carrier_for_parent(&admitted, mac, parent_id, &alice));
    }
}

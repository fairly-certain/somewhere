//! The rules of a peer's identity (core-and-federation.md, "Identity and enrollment"): a
//! row of the `peers` View, the standing it gives a daemon ID, and the transitions an
//! enrolment, a revocation, a quarantine and a peer session make. Everything here is
//! synchronous and pure: the handlers read the View, call a rule and record its row.
//!
//! A daemon ID's standing is explicit, [`Standing`]: `Unknown` until it is enrolled,
//! `Enrolled` to one Tailscale identity, `Revoked` once a person revoked it. A claim of an
//! ID from another identity never changes the holder's standing: it is a [`Quarantine`] row
//! of its own, keyed by the identity that presented it. Enrolling is the enrolment
//! Operation in flight, whose state the kernel keeps; the View holds what it settled.
//!
//! - [`bind`] is enrolment: `Unknown` or `Revoked` to `Enrolled`, `Enrolled` to `Enrolled`
//!   at the same or a later epoch from the same identity; a claim from another identity is
//!   refused as a duplicate and yields its quarantined row; an earlier epoch is stale.
//! - [`revoke`] is `Enrolled` to `Revoked`; anything else is refused.
//! - [`session`] is what a peer session's claim stands as: the enrolled peer it is, a
//!   caller nobody enrolled, a revoked peer, or a duplicate claim to quarantine.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_kernel::{Code, EffectError, Reason};

use crate::hlc::Hlc;
pub use crate::hrw::NodeRole;
pub use crate::peer_claim::{
    PeerBundle, PeerClaimV2, PeerProtocols, PeerRelease, PeerUpdateStatus,
};

/// The reasons the rules give.
pub mod reason {
    use sw_kernel::Reason;

    pub const SW_IDENTITY_DUPLICATE: Reason = Reason::new("SW_IDENTITY_DUPLICATE");
    pub const SW_ENROLL_CLAIM: Reason = Reason::new("SW_ENROLL_CLAIM");
    pub const SW_ENROLL_EPOCH: Reason = Reason::new("SW_ENROLL_EPOCH");
    pub const SW_ENROLL_NOT_NEW: Reason = Reason::new("SW_ENROLL_NOT_NEW");
    pub const SW_ENROLL_ARGUMENTS: Reason = Reason::new("SW_ENROLL_ARGUMENTS");
    pub const SW_TAILNET_NOT_JOINED: Reason = Reason::new("SW_TAILNET_NOT_JOINED");
    pub const SW_REVOKE_SELF: Reason = Reason::new("SW_REVOKE_SELF");
    pub const SW_REVOKE_DONE: Reason = Reason::new("SW_REVOKE_DONE");
    pub const SW_PEER_UNKNOWN: Reason = Reason::new("SW_PEER_UNKNOWN");
    pub const SW_PEER_REVOKED: Reason = Reason::new("SW_PEER_REVOKED");
    pub const SW_PEER_IDENTITY: Reason = Reason::new("SW_PEER_IDENTITY");
    pub const SW_PEER_ADDRESS: Reason = Reason::new("SW_PEER_ADDRESS");
    pub const SW_PEER_HELLO: Reason = Reason::new("SW_PEER_HELLO");
    pub const SW_PEER_HELLO_TIMEOUT: Reason = Reason::new("SW_PEER_HELLO_TIMEOUT");
    pub const SW_PEER_ROLE: Reason = Reason::new("SW_PEER_ROLE");
    pub const SW_PEER_UNREACHABLE: Reason = Reason::new("SW_PEER_UNREACHABLE");
    pub const SW_TAILNET_HOST_UNAVAILABLE: Reason = Reason::new("SW_TAILNET_HOST_UNAVAILABLE");
}

/// What an enrolled daemon is approved to be: an authority, whose log others replicate, or
/// a catalogue, which replicates authorities and serves fleet Views. A daemon may be both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Authority,
    Catalogue,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Authority => "authority",
            Role::Catalogue => "catalogue",
        }
    }
}

/// An authenticated Tailscale identity: the node's stable ID, the login of the person who
/// owns it (none for a tagged node, whose tags say what it is), its tags and its MagicDNS
/// name. It comes from the host's `tailscaled`, from its own status or from a connection's
/// `whois`, never from anything a caller sends.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerIdentity {
    pub node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
}

impl PeerIdentity {
    /// The identity as a refusal names it: `tailscale:<node>` for a bare Tailscale stable
    /// ID, else the carrier-namespaced node as it is (`iroh:<endpoint>`), never prefixed twice.
    pub fn named(&self) -> String {
        canonical_node_id(&self.node)
    }
}

/// A node ID with its carrier scheme: a bare ID is a Tailscale stable ID, as every row
/// enrolled before carriers were named holds it; a namespaced one is kept as it is.
pub fn canonical_node_id(node: &str) -> String {
    if node.contains(':') {
        node.to_owned()
    } else {
        format!("tailscale:{node}")
    }
}

/// Whether two node IDs name the same node on the same carrier: `nB` is `tailscale:nB`,
/// and `iroh:nB` is neither.
pub fn nodes_match(a: &str, b: &str) -> bool {
    canonical_node_id(a) == canonical_node_id(b)
}

/// What a daemon says about itself: the contract's `PeerClaim` as the rules read it,
/// extended additively with `node_role`, `account_scopes`, and `hlc` (all defaulted and
/// omitted when unset/default for 100% backward compatibility with older peers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub daemon: String,
    pub epoch: u64,
    pub build: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "NodeRole::is_default")]
    pub node_role: NodeRole,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub account_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hlc: Option<Hlc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<PeerRelease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<PeerProtocols>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contexts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundles: Vec<PeerBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_status: Option<PeerUpdateStatus>,
    /// Whether the daemon said a pre-sleep goodbye this epoch; omitted when `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
}

/// A duplicate-identity claim: the ID claimed, the identity that holds it, the one that
/// presented it, and since when it is quarantined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quarantine {
    pub claimed: String,
    pub held_by: String,
    pub presented: String,
    pub quarantined: bool,
    pub since: Timestamp,
}

/// One row of the `peers` View, the contract's `Peer`: a daemon enrolled here, bound to its
/// Tailscale identity with its approved roles; or, with `quarantined`, a claim of an ID
/// another identity holds, kept apart and never merged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    pub daemon: String,
    pub epoch: u64,
    pub node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub roles: Vec<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(default, rename = "self", skip_serializing_if = "std::ops::Not::not")]
    pub this: bool,
    pub enrolled_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined: Option<Quarantine>,
    #[serde(default, skip_serializing_if = "NodeRole::is_default")]
    pub node_role: NodeRole,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub account_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<PeerRelease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<PeerProtocols>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contexts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundles: Vec<PeerBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_status: Option<PeerUpdateStatus>,
}

impl Peer {
    /// The row's key in the `peers` View: the daemon ID, or for a quarantined claim the
    /// identity that presented it and the ID it claimed, so it never replaces the holder's.
    pub fn key(&self) -> String {
        match &self.quarantined {
            Some(_) => format!("quarantine:{}:{}", self.node, self.daemon),
            None => self.daemon.clone(),
        }
    }

    /// The identity the row binds.
    pub fn identity(&self) -> PeerIdentity {
        PeerIdentity {
            node: self.node.clone(),
            login: self.login.clone(),
            tags: self.tags.clone(),
            host: self.address.clone().unwrap_or_default(),
        }
    }

    /// The standing this row gives its daemon ID; a quarantined claim gives none.
    pub fn standing(&self) -> Option<Standing> {
        match (&self.quarantined, self.revoked_at) {
            (Some(_), _) => None,
            (None, Some(at)) => Some(Standing::Revoked { at }),
            (None, None) => Some(Standing::Enrolled),
        }
    }

    /// Whether the row is a peer this daemon talks to: enrolled, not this daemon, not
    /// revoked and not a quarantined claim.
    pub fn active_peer(&self) -> bool {
        !self.this && self.standing() == Some(Standing::Enrolled)
    }
}

/// Where a daemon ID stands in the `peers` View.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// No row binds it.
    Unknown,
    /// Bound to one Tailscale identity.
    Enrolled,
    /// Bound, and revoked by a person: its sessions are refused.
    Revoked { at: Timestamp },
}

/// The standing of `daemon` among `peers` and the row that gives it.
pub fn standing<'a>(peers: &'a [Peer], daemon: &str) -> (Standing, Option<&'a Peer>) {
    peers
        .iter()
        .filter(|p| p.daemon == daemon)
        .find_map(|p| p.standing().map(|s| (s, Some(p))))
        .unwrap_or((Standing::Unknown, None))
}

/// Pins a choice from the local setup screen. Neither ID is identity evidence.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub local_node_id: String,
    pub node_id: String,
}

/// The arguments of `kernel.daemon.enroll.v1`: the tailnet address of the peer to enrol,
/// none to enrol this daemon itself, the roles the person approves, a display name, and
/// `identity: new` to bind only an ID nobody holds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollArguments {
    #[serde(default)]
    pub peer: Option<String>,
    pub roles: Vec<Role>,
    #[serde(default)]
    pub identity: Option<String>,
    pub selection: Option<Selection>,
    #[serde(default)]
    pub display_name: Option<String>,
}

/// Whether an enrolment asks for an ID nobody holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fresh {
    Any,
    New,
}

impl EnrollArguments {
    /// The arguments, checked beyond their schema.
    pub fn parse(arguments: &serde_json::Value) -> Result<(Self, Fresh), EffectError> {
        let bad = |message: String| failed(Code::Failed, reason::SW_ENROLL_ARGUMENTS, message);
        let a: EnrollArguments =
            serde_json::from_value(arguments.clone()).map_err(|e| bad(e.to_string()))?;
        if a.roles.is_empty() {
            return Err(bad(
                "name at least one role: authority, catalogue or both".into()
            ));
        }
        let fresh = match a.identity.as_deref() {
            None => Fresh::Any,
            Some("new") => Fresh::New,
            Some(other) => {
                return Err(bad(format!("identity is new or absent, not {other:?}")));
            }
        };
        if let Some(peer) = &a.peer
            && (peer.trim() != peer || peer.is_empty())
        {
            return Err(bad(
                "the peer's address is empty or has surrounding space".into()
            ));
        }
        if let Some(selected) = &a.selection
            && (a.peer.is_none()
                || fresh != Fresh::New
                || selected.local_node_id.is_empty()
                || selected.node_id.is_empty()
                || selected.node_id == selected.local_node_id)
        {
            return Err(bad("select two distinct nodes for a new peer".into()));
        }
        Ok((a, fresh))
    }
}

pub(crate) fn failed(code: Code, reason: Reason, message: impl Into<String>) -> EffectError {
    EffectError {
        code,
        reason,
        message: message.into(),
        chain: Vec::new(),
        retryable: false,
    }
}

/// The refusal while the host's node has not joined the tailnet.
pub fn not_joined(detail: &str) -> EffectError {
    failed(
        Code::Failed,
        reason::SW_TAILNET_NOT_JOINED,
        format!(
            "This daemon's tailnet node has not joined the tailnet, so it has no Tailscale identity to enrol: {detail}. Start swd with --tailnet once the host's tailscaled is logged in; sw readiness daemon shows the step."
        ),
    )
}

/// What enrolment decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bound {
    /// The row to record: the daemon is `Enrolled`.
    Enrolled(Peer),
    /// The claim of an ID another identity holds: the quarantined row to record and the
    /// refusal to end the enrolment with.
    Duplicate { row: Peer, refusal: EffectError },
}

/// Enrolment's rule (the transition to `Enrolled`): the row binding `claim` to the identity
/// `presented`, with `arguments`' roles, at `now`. `this` is this daemon enrolling itself.
pub fn bind(
    peers: &[Peer],
    claim: &Claim,
    presented: &PeerIdentity,
    arguments: &EnrollArguments,
    fresh: Fresh,
    this: bool,
    now: Timestamp,
) -> Result<Bound, EffectError> {
    if !claim.daemon.starts_with("dmn_") {
        return Err(failed(
            Code::Failed,
            reason::SW_ENROLL_CLAIM,
            format!("the daemon presented no daemon ID: {:?}", claim.daemon),
        ));
    }
    if presented.node.is_empty() {
        return Err(not_joined("the node has no stable ID"));
    }
    let mut roles = arguments.roles.clone();
    roles.sort();
    roles.dedup();
    let display_name = arguments
        .display_name
        .clone()
        .or_else(|| claim.display_name.clone())
        .or_else(|| (!presented.host.is_empty()).then(|| presented.host.clone()));
    // The node's MagicDNS name is the one its certificate names; the name the person typed
    // is kept when the tailnet reports none.
    let address = (!this).then(|| {
        if presented.host.is_empty() {
            arguments.peer.clone().unwrap_or_default()
        } else {
            presented.host.clone()
        }
    });
    let row = Peer {
        daemon: claim.daemon.clone(),
        epoch: claim.epoch,
        node: presented.node.clone(),
        login: presented.login.clone(),
        tags: presented.tags.clone(),
        roles,
        display_name,
        address,
        endpoints: claim.endpoints.clone(),
        build: Some(claim.build.clone()),
        this,
        enrolled_at: now,
        revoked_at: None,
        quarantined: None,
        node_role: claim.node_role,
        account_scopes: claim.account_scopes.clone(),
        release: claim.release.clone(),
        protocols: claim.protocols.clone(),
        contexts: claim.contexts.clone(),
        bundles: claim.bundles.clone(),
        update_status: claim.update_status.clone(),
    };
    let (standing, held) = standing(peers, &claim.daemon);
    match (standing, held) {
        (Standing::Enrolled | Standing::Revoked { .. }, Some(held)) => {
            if !nodes_match(&held.node, &presented.node) {
                return Ok(duplicate(held, claim, presented, now));
            }
            if claim.epoch < held.epoch {
                return Err(failed(
                    Code::StaleGeneration,
                    reason::SW_ENROLL_EPOCH,
                    format!(
                        "{} presented epoch {}, below the epoch {} it was enrolled at: its store is older than the one enrolled, as a restored backup is. Nothing ran.",
                        claim.daemon, claim.epoch, held.epoch
                    ),
                ));
            }
            if fresh == Fresh::New && standing == Standing::Enrolled {
                return Err(failed(
                    Code::Failed,
                    reason::SW_ENROLL_NOT_NEW,
                    format!(
                        "{} is enrolled already, so it is not a new identity. Give the machine a new daemon ID first: move its store away and start swd again.",
                        claim.daemon
                    ),
                ));
            }
            Ok(Bound::Enrolled(row))
        }
        _ => Ok(Bound::Enrolled(row)),
    }
}

/// A claim of `held`'s ID from another identity: its quarantined row, keyed apart, and the
/// refusal. The holder's row is never touched.
fn duplicate(held: &Peer, claim: &Claim, presented: &PeerIdentity, now: Timestamp) -> Bound {
    let quarantine = Quarantine {
        claimed: claim.daemon.clone(),
        held_by: held.identity().named(),
        presented: presented.named(),
        quarantined: true,
        since: now,
    };
    let refusal = duplicate_refusal(held, &quarantine);
    Bound::Duplicate {
        row: quarantined(&quarantine, presented),
        refusal,
    }
}

/// The duplicate-identity refusal of `quarantine`, a claim of `held`'s ID.
pub fn duplicate_refusal(held: &Peer, quarantine: &Quarantine) -> EffectError {
    let name = held
        .display_name
        .clone()
        .unwrap_or_else(|| held.daemon.clone());
    failed(
        Code::DuplicateIdentity,
        reason::SW_IDENTITY_DUPLICATE,
        format!(
            "{} claimed {}, which is enrolled to {}. The machine was probably cloned from an image that kept {name}'s daemon ID: its claim is quarantined and {name} keeps the ID. Enrol it with a new identity. Nothing ran.",
            quarantine.presented, quarantine.claimed, quarantine.held_by
        ),
    )
}

/// The quarantined row of a refused claim, keyed apart from the holder's, with no roles.
pub fn quarantined(quarantine: &Quarantine, presented: &PeerIdentity) -> Peer {
    Peer {
        daemon: quarantine.claimed.clone(),
        epoch: 0,
        node: presented.node.clone(),
        login: presented.login.clone(),
        tags: presented.tags.clone(),
        roles: Vec::new(),
        display_name: (!presented.host.is_empty()).then(|| presented.host.clone()),
        address: None,
        endpoints: Vec::new(),
        build: None,
        this: false,
        enrolled_at: quarantine.since,
        revoked_at: None,
        quarantined: Some(quarantine.clone()),
        node_role: NodeRole::default(),
        account_scopes: Vec::new(),
        release: None,
        protocols: None,
        contexts: Vec::new(),
        bundles: Vec::new(),
        update_status: None,
    }
}

/// Revocation's rule (the transition `Enrolled` to `Revoked`): `daemon`'s row, revoked at
/// `now`. This daemon itself, a revoked daemon and an unknown one are refused.
pub fn revoke(peers: &[Peer], daemon: &str, now: Timestamp) -> Result<Peer, EffectError> {
    match standing(peers, daemon) {
        (Standing::Enrolled, Some(held)) if held.this => Err(failed(
            Code::Failed,
            reason::SW_REVOKE_SELF,
            format!(
                "{daemon} is this daemon; a daemon is revoked by its peers. Run sw daemon revoke on each daemon that enrolled it."
            ),
        )),
        (Standing::Enrolled, Some(held)) => Ok(Peer {
            revoked_at: Some(now),
            ..held.clone()
        }),
        (Standing::Revoked { at }, _) => Err(failed(
            Code::Failed,
            reason::SW_REVOKE_DONE,
            format!("{daemon} was revoked at {at}."),
        )),
        _ => Err(failed(
            Code::Failed,
            reason::SW_PEER_UNKNOWN,
            format!("{daemon} is not enrolled here."),
        )),
    }
}

/// What a peer session's claim stands as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Session {
    /// The caller named no claim: it is answered as any node of the tailnet is.
    Anonymous,
    /// The enrolled peer the identity is.
    Peer(Box<Peer>),
    /// A caller that claims an ID nobody here holds: answered, since enrolment starts with
    /// its hello.
    Unenrolled,
    /// The identity is enrolled and revoked: refused.
    Revoked(EffectError),
    /// The claim of an ID enrolled to another identity: refused, and quarantined with this
    /// claim.
    Duplicate {
        quarantine: Quarantine,
        refusal: EffectError,
    },
}

/// The session of the identity `presented` claiming `claimed` among `peers`, at `now`.
pub fn session(
    peers: &[Peer],
    presented: &PeerIdentity,
    claimed: Option<&str>,
    now: Timestamp,
) -> Session {
    let Some(claimed) = claimed else {
        return Session::Anonymous;
    };
    match standing(peers, claimed) {
        (Standing::Unknown, _) | (_, None) => Session::Unenrolled,
        (_, Some(held)) if !nodes_match(&held.node, &presented.node) => {
            let quarantine = Quarantine {
                claimed: claimed.to_owned(),
                held_by: held.identity().named(),
                presented: presented.named(),
                quarantined: true,
                since: now,
            };
            let refusal = duplicate_refusal(held, &quarantine);
            Session::Duplicate {
                quarantine,
                refusal,
            }
        }
        (Standing::Revoked { at }, Some(_)) => Session::Revoked(failed(
            Code::DecisionDenied,
            reason::SW_PEER_REVOKED,
            format!("{claimed} was revoked here at {at}."),
        )),
        (Standing::Enrolled, Some(held)) => Session::Peer(Box::new(held.clone())),
    }
}

/// The rows of a `peers` View page, in the form the View keeps each, `{"key", "peer"}`.
pub fn rows_of(page: &sw_kernel::ViewPage) -> Vec<Peer> {
    page.rows
        .iter()
        .filter_map(|row| row.pointer("/current/peer"))
        .filter_map(|peer| serde_json::from_value(peer.clone()).ok())
        .collect()
}

/// A row as a result records it, `{"key", "peer"}`, which the View is keyed by.
pub fn recorded(peer: &Peer) -> serde_json::Value {
    serde_json::json!({"key": peer.key(), "peer": peer})
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "dmn_01M6FYH37WM416B4G08RYAJBBG";
    const B: &str = "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW";

    fn at(s: &str) -> Timestamp {
        format!("2026-11-08T10:00:{s}Z").parse().unwrap()
    }

    fn node(id: &str, host: &str) -> PeerIdentity {
        PeerIdentity {
            node: id.into(),
            login: Some("person@example.com".into()),
            tags: Vec::new(),
            host: host.into(),
        }
    }

    fn claim(daemon: &str, epoch: u64) -> Claim {
        Claim {
            daemon: daemon.into(),
            epoch,
            build: "dev".into(),
            display_name: None,
            endpoints: vec!["https://b.example.ts.net:7443/".into()],
            heartbeat_at: None,
            node_role: NodeRole::default(),
            account_scopes: Vec::new(),
            hlc: None,
            release: None,
            protocols: None,
            contexts: Vec::new(),
            bundles: Vec::new(),
            update_status: None,
            draining: false,
        }
    }

    fn args(peer: Option<&str>) -> EnrollArguments {
        EnrollArguments {
            peer: peer.map(str::to_owned),
            roles: vec![Role::Catalogue, Role::Authority, Role::Catalogue],
            identity: None,
            selection: None,
            display_name: None,
        }
    }

    fn enrolled(bound: Bound) -> Peer {
        match bound {
            Bound::Enrolled(peer) => peer,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn enrolment_binds_the_claim_to_the_identity_that_answered() {
        let b = node("nB", "b.example.ts.net");
        let row = enrolled(
            bind(
                &[],
                &claim(B, 3),
                &b,
                &args(Some("b")),
                Fresh::Any,
                false,
                at("00"),
            )
            .unwrap(),
        );
        assert_eq!(row.node, "nB");
        assert_eq!(row.epoch, 3);
        assert_eq!(row.roles, [Role::Authority, Role::Catalogue]);
        assert_eq!(row.address.as_deref(), Some("b.example.ts.net"));
        assert_eq!(row.display_name.as_deref(), Some("b.example.ts.net"));
        assert_eq!(row.standing(), Some(Standing::Enrolled));
        assert!(row.active_peer());
        let this = enrolled(
            bind(
                &[],
                &claim(A, 1),
                &node("nA", "a"),
                &args(None),
                Fresh::Any,
                true,
                at("00"),
            )
            .unwrap(),
        );
        assert!(this.this && this.address.is_none() && !this.active_peer());
        let wire = serde_json::to_value(&this).unwrap();
        assert_eq!(wire["self"], true);
        assert_eq!(wire["roles"], serde_json::json!(["authority", "catalogue"]));
    }

    #[test]
    fn a_claim_from_another_identity_is_quarantined_and_the_holder_kept() {
        let b = node("nB", "b");
        let held = enrolled(
            bind(
                &[],
                &claim(B, 3),
                &b,
                &args(Some("b")),
                Fresh::Any,
                false,
                at("00"),
            )
            .unwrap(),
        );
        let stranger = node("nC", "c");
        let peers = vec![held.clone()];
        match bind(
            &peers,
            &claim(B, 9),
            &stranger,
            &args(Some("c")),
            Fresh::Any,
            false,
            at("05"),
        )
        .unwrap()
        {
            Bound::Duplicate { row, refusal } => {
                assert_eq!(refusal.code, Code::DuplicateIdentity);
                assert_eq!(refusal.reason, reason::SW_IDENTITY_DUPLICATE);
                assert_eq!(row.key(), format!("quarantine:nC:{B}"));
                assert_ne!(row.key(), held.key());
                let q = row.quarantined.as_ref().unwrap();
                assert_eq!(
                    (q.held_by.as_str(), q.presented.as_str()),
                    ("tailscale:nB", "tailscale:nC")
                );
                assert!(row.roles.is_empty() && row.standing().is_none());
            }
            other => panic!("{other:?}"),
        }
        // Revocation does not release the ID.
        let revoked = revoke(&peers, B, at("06")).unwrap();
        assert!(matches!(
            bind(
                &[revoked],
                &claim(B, 9),
                &stranger,
                &args(Some("c")),
                Fresh::Any,
                false,
                at("07")
            )
            .unwrap(),
            Bound::Duplicate { .. }
        ));
    }

    #[test]
    fn an_earlier_epoch_is_stale_and_a_new_identity_must_be_new() {
        let b = node("nB", "b");
        let held = enrolled(
            bind(
                &[],
                &claim(B, 3),
                &b,
                &args(Some("b")),
                Fresh::Any,
                false,
                at("00"),
            )
            .unwrap(),
        );
        let stale = bind(
            std::slice::from_ref(&held),
            &claim(B, 2),
            &b,
            &args(Some("b")),
            Fresh::Any,
            false,
            at("01"),
        )
        .unwrap_err();
        assert_eq!(
            (stale.code, stale.reason),
            (Code::StaleGeneration, reason::SW_ENROLL_EPOCH)
        );
        let again = enrolled(
            bind(
                std::slice::from_ref(&held),
                &claim(B, 4),
                &b,
                &args(Some("b")),
                Fresh::Any,
                false,
                at("02"),
            )
            .unwrap(),
        );
        assert_eq!(again.epoch, 4);
        let not_new = bind(
            &[held],
            &claim(B, 4),
            &b,
            &args(Some("b")),
            Fresh::New,
            false,
            at("02"),
        )
        .unwrap_err();
        assert_eq!(not_new.reason, reason::SW_ENROLL_NOT_NEW);
    }

    #[test]
    fn revocation_moves_enrolled_to_revoked_once_and_never_this_daemon() {
        let b = enrolled(
            bind(
                &[],
                &claim(B, 3),
                &node("nB", "b"),
                &args(Some("b")),
                Fresh::Any,
                false,
                at("00"),
            )
            .unwrap(),
        );
        let a = enrolled(
            bind(
                &[],
                &claim(A, 1),
                &node("nA", "a"),
                &args(None),
                Fresh::Any,
                true,
                at("00"),
            )
            .unwrap(),
        );
        let peers = vec![a, b];
        let revoked = revoke(&peers, B, at("10")).unwrap();
        assert_eq!(revoked.standing(), Some(Standing::Revoked { at: at("10") }));
        assert_eq!(
            revoke(&peers, A, at("10")).unwrap_err().reason,
            reason::SW_REVOKE_SELF
        );
        assert_eq!(
            revoke(std::slice::from_ref(&revoked), B, at("11"))
                .unwrap_err()
                .reason,
            reason::SW_REVOKE_DONE
        );
        assert_eq!(
            revoke(&[], B, at("11")).unwrap_err().reason,
            reason::SW_PEER_UNKNOWN
        );
        // Enrolled again after a revocation, from the same identity.
        let back = enrolled(
            bind(
                &[revoked],
                &claim(B, 3),
                &node("nB", "b"),
                &args(Some("b")),
                Fresh::Any,
                false,
                at("12"),
            )
            .unwrap(),
        );
        assert_eq!(back.standing(), Some(Standing::Enrolled));
    }

    #[test]
    fn a_session_is_the_enrolled_peer_or_refused() {
        let b = enrolled(
            bind(
                &[],
                &claim(B, 3),
                &node("nB", "b"),
                &args(Some("b")),
                Fresh::Any,
                false,
                at("00"),
            )
            .unwrap(),
        );
        let peers = vec![b.clone()];
        assert_eq!(
            session(&peers, &node("nB", "b"), None, at("01")),
            Session::Anonymous
        );
        assert_eq!(
            session(&peers, &node("nB", "b"), Some(B), at("01")),
            Session::Peer(Box::new(b.clone()))
        );
        assert_eq!(
            session(&peers, &node("nA", "a"), Some(A), at("01")),
            Session::Unenrolled
        );
        match session(&peers, &node("nC", "c"), Some(B), at("02")) {
            Session::Duplicate {
                quarantine,
                refusal,
            } => {
                assert_eq!(quarantine.presented, "tailscale:nC");
                assert_eq!(refusal.code, Code::DuplicateIdentity);
            }
            other => panic!("{other:?}"),
        }
        let revoked = revoke(&peers, B, at("03")).unwrap();
        assert!(matches!(
            session(&[revoked], &node("nB", "b"), Some(B), at("04")),
            Session::Revoked(refusal) if refusal.reason == reason::SW_PEER_REVOKED
        ));
    }

    #[test]
    fn node_ids_are_namespaced_by_carrier_and_never_collide_across_carriers() {
        assert_eq!(canonical_node_id("nB"), "tailscale:nB");
        assert_eq!(canonical_node_id("tailscale:nB"), "tailscale:nB");
        assert_eq!(canonical_node_id("iroh:abc"), "iroh:abc");
        assert_eq!(node("nB", "b").named(), "tailscale:nB");
        assert_eq!(node("tailscale:nB", "b").named(), "tailscale:nB");
        assert_eq!(node("iroh:abc", "b").named(), "iroh:abc");
        assert!(nodes_match("nB", "tailscale:nB"));
        assert!(nodes_match("tailscale:nB", "nB"));
        assert!(nodes_match("nB", "nB"));
        assert!(!nodes_match("iroh:nB", "nB"));
        assert!(!nodes_match("iroh:nB", "tailscale:nB"));
        assert!(!nodes_match("nA", "nB"));
    }

    #[test]
    fn a_legacy_row_matches_its_namespaced_identity_and_no_other_carrier() {
        let held = enrolled(
            bind(
                &[],
                &claim(B, 3),
                &node("nB", "b"),
                &args(Some("b")),
                Fresh::Any,
                false,
                at("00"),
            )
            .unwrap(),
        );
        let peers = vec![held.clone()];
        assert_eq!(
            session(&peers, &node("tailscale:nB", "b"), Some(B), at("01")),
            Session::Peer(Box::new(held.clone()))
        );
        let again = bind(
            &peers,
            &claim(B, 4),
            &node("tailscale:nB", "b"),
            &args(Some("b")),
            Fresh::Any,
            false,
            at("01"),
        )
        .unwrap();
        assert!(matches!(again, Bound::Enrolled(_)));
        match session(&peers, &node("iroh:nB", "b"), Some(B), at("02")) {
            Session::Duplicate { quarantine, .. } => {
                assert_eq!(quarantine.held_by, "tailscale:nB");
                assert_eq!(quarantine.presented, "iroh:nB");
            }
            other => panic!("{other:?}"),
        }
        match bind(
            &peers,
            &claim(B, 9),
            &node("iroh:nB", "b"),
            &args(Some("b")),
            Fresh::Any,
            false,
            at("03"),
        )
        .unwrap()
        {
            Bound::Duplicate { row, refusal } => {
                assert_eq!(row.key(), format!("quarantine:iroh:nB:{B}"));
                assert_eq!(refusal.reason, reason::SW_IDENTITY_DUPLICATE);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(held.standing(), Some(Standing::Enrolled));
    }

    #[test]
    fn the_arguments_are_checked_beyond_their_schema() {
        let ok =
            EnrollArguments::parse(&serde_json::json!({"roles": ["authority"], "identity": "new"}))
                .unwrap();
        assert_eq!(ok.1, Fresh::New);
        for bad in [
            serde_json::json!({"roles": []}),
            serde_json::json!({"roles": ["boss"]}),
            serde_json::json!({"roles": ["authority"], "identity": "old"}),
            serde_json::json!({"roles": ["authority"], "peer": " b"}),
        ] {
            assert!(EnrollArguments::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn claim_and_peer_are_backward_compatible_with_older_peers() {
        let legacy_claim = serde_json::json!({
            "daemon": A,
            "epoch": 2,
            "build": "dev",
            "endpoints": ["https://a.example.ts.net:7443/"]
        });
        let decoded_claim: Claim =
            serde_json::from_value(legacy_claim).expect("legacy claim decodes");
        assert_eq!(decoded_claim.node_role, NodeRole::Workstation);
        assert!(decoded_claim.account_scopes.is_empty());
        assert_eq!(decoded_claim.hlc, None);
        let wire_claim = serde_json::to_value(&decoded_claim).expect("encode claim");
        assert!(wire_claim.get("node_role").is_none());
        assert!(wire_claim.get("account_scopes").is_none());
        assert!(wire_claim.get("hlc").is_none());

        let legacy_peer = serde_json::json!({
            "daemon": B,
            "epoch": 3,
            "node": "nB",
            "roles": ["authority"],
            "enrolled_at": "2026-11-08T10:00:00Z"
        });
        let decoded_peer: Peer = serde_json::from_value(legacy_peer).expect("legacy peer decodes");
        assert_eq!(decoded_peer.node_role, NodeRole::Workstation);
        assert!(decoded_peer.account_scopes.is_empty());
        let wire_peer = serde_json::to_value(&decoded_peer).expect("encode peer");
        assert!(wire_peer.get("node_role").is_none());
        assert!(wire_peer.get("account_scopes").is_none());
    }
}

//! `kernel.daemon.enroll.v1`, `kernel.daemon.revoke.v1` and `kernel.daemon.quarantine.v1`,
//! and the `peers` View they fold into.
//!
//! Enrolment and revocation are a person's idempotent writes, which the shipped default
//! layer asks about like any other write; the quarantine is the daemon's own, which only
//! the daemon may submit. Each records the row it decided as `{"key", "peer"}` under
//! `/peers` of its output, and the `peers` View is the keyed-latest fold of those rows:
//! the quarantine's results are its reads, and the enrolment's and revocation's update the
//! rows they name, so a refused enrolment leaves the View's coverage as it was. Enrolment
//! and revocation hold the `peers` workflow Lease, so two of them never read the View and
//! decide over each other.

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_core::Composer;
use sw_kernel::describe::{Describe, Prerequisite, arguments};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, Intent, IntentKey, LeaseDecl, Mode, Principal, Receipt, ResourceKind, SchemaDoc,
    ViewDecl, ViewRequest, ViewUpdate,
};

use crate::peers::{
    self, Bound, Claim, EnrollArguments, Peer, PeerIdentity, Quarantine, failed, reason,
};
use crate::{ADAPTER, Federation, RegisterError};

pub const ENROLL: &str = sw_kernel::proxy::ENROLL;
pub const REVOKE: &str = sw_kernel::proxy::REVOKE;
pub const QUARANTINE: &str = sw_kernel::proxy::QUARANTINE;
pub const PEERS_VIEW: &str = "peers";

const ENROLL_INPUT: &str = r#"{"type":"object","required":["roles"],"additionalProperties":false,"properties":{"peer":{"type":"string"},"roles":{"type":"array","items":{"type":"string","enum":["authority","catalogue"]}},"identity":{"type":"string","enum":["new"]},"selection":{"type":"object","additionalProperties":false,"required":["local_node_id","node_id"],"properties":{"local_node_id":{"type":"string"},"node_id":{"type":"string"}}},"display_name":{"type":"string"}}}"#;
const REVOKE_INPUT: &str = r#"{"type":"object","required":["daemon"],"additionalProperties":false,"properties":{"daemon":{"type":"string"}}}"#;
const QUARANTINE_INPUT: &str = r#"{"type":"object","required":["claim","presented"],"additionalProperties":false,"properties":{"claim":{"type":"object"},"presented":{"type":"object"}}}"#;
const OUTPUT: &str =
    r#"{"type":"object","properties":{"machine":{"type":"object"},"peers":{"type":"array"}}}"#;

/// The Intent key of the quarantine of `claimed` presented by `presented`: one Operation per
/// identity and ID, so a claim quarantined already keeps its first time.
pub fn quarantine_key(presented: &PeerIdentity, claimed: &str) -> String {
    format!("quarantine/{}/{claimed}", presented.node)
}

/// The rows of the `peers` View now, cached by the local log cursor to avoid redundant
/// driver round-trips on idle peer exchanges.
pub(crate) async fn peers_now_cached(
    federation: &Federation,
) -> Result<(u64, Arc<Vec<Peer>>), EffectError> {
    let daemon = federation.daemon()?;
    let newest = daemon.feed().newest();
    if let Some(cached) = federation.cached_peers(newest) {
        return Ok(cached);
    }
    let page = daemon
        .view(ViewRequest {
            view: PEERS_VIEW.into(),
            operation: None,
            budget: sw_kernel::Budget {
                rows: None,
                bytes: None,
            },
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .map_err(|e| {
            failed(
                Code::Failed,
                reason::SW_PEER_UNKNOWN,
                format!("the peers View: {e}"),
            )
        })?;
    let rows = peers::rows_of(&page);
    Ok(federation.store_peers(newest, rows))
}

/// The rows of the `peers` View now, read through the daemon (cursor-cached).
pub async fn peers_now(federation: &Federation) -> Result<Vec<Peer>, EffectError> {
    Ok(peers_now_cached(federation).await?.1.as_ref().clone())
}

/// Submits the quarantine of `quarantine`, presented by `presented`, as the daemon itself.
pub(crate) async fn submit_quarantine(
    federation: &Federation,
    quarantine: &Quarantine,
    presented: &PeerIdentity,
) {
    let Ok(daemon) = federation.daemon() else {
        return;
    };
    let (Ok(key), Ok(capability)) = (
        IntentKey::new(quarantine_key(presented, &quarantine.claimed)),
        CapabilityName::new(QUARANTINE),
    ) else {
        return;
    };
    let intent = Intent {
        principal: Principal::Daemon(daemon.info().id),
        delegation: None,
        parent: None,
        key,
        capability,
        arguments: json!({"claim": quarantine, "presented": presented}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    match daemon.submit(intent).await {
        Ok(submitted) => {
            federation.invalidate_peers_cache();
            tracing::info!(claimed = %quarantine.claimed, presented = %quarantine.presented, outcome = ?submitted, "federation.quarantine")
        }
        Err(error) => {
            tracing::warn!(%error, claimed = %quarantine.claimed, "the quarantine was refused")
        }
    }
}

fn receipt(row: &Peer, native: Value, summary: String) -> Receipt {
    let mut output = Map::new();
    // The row as a client reads it, under `machine` as every write's answer is, and as the
    // `peers` View folds it, keyed.
    output.insert("machine".into(), json!({"peer": row}));
    output.insert("peers".into(), json!([peers::recorded(row)]));
    Receipt {
        provider: ADAPTER.into(),
        native,
        output,
        summary,
        resource_generation: None,
    }
}

fn roles(row: &Peer) -> String {
    row.roles
        .iter()
        .map(|r| r.as_str())
        .collect::<Vec<_>>()
        .join(" and ")
}

fn verify_selection(
    selected: &peers::Selection,
    local: &PeerIdentity,
    remote: &PeerIdentity,
    known: &[Peer],
) -> Result<(), EffectError> {
    if !peers::nodes_match(&selected.local_node_id, &local.node)
        || !peers::nodes_match(&selected.node_id, &remote.node)
        || known
            .iter()
            .any(|row| peers::nodes_match(&row.node, &remote.node))
    {
        return Err(failed(
            Code::DecisionDenied,
            reason::SW_ENROLL_CLAIM,
            "The selected devices or their trust changed. Refresh device setup before connecting.",
        ));
    }
    Ok(())
}

struct Enroll {
    federation: Arc<Federation>,
}

impl Enroll {
    async fn run(&self, arguments: &Value) -> Result<Receipt, EffectError> {
        let (arguments, fresh) = EnrollArguments::parse(arguments)?;
        let federation = &self.federation;
        let daemon = federation.daemon()?;
        let node = federation.node()?;
        let own = daemon.info().id.to_string();
        let (claim, presented, this) = match &arguments.peer {
            None => {
                let identity = node.identity().await?;
                (federation.claim().await?, identity, true)
            }
            Some(address) => {
                if let Some(selected) = &arguments.selection
                    && !peers::nodes_match(&selected.local_node_id, &node.identity().await?.node)
                {
                    return Err(failed(
                        Code::DecisionDenied,
                        reason::SW_ENROLL_CLAIM,
                        "The local Tailscale account changed. Refresh device setup.",
                    ));
                }
                let hello = node
                    .client
                    .hello(address, None, crate::client::HELLO_TIMEOUT)
                    .await
                    .map_err(crate::hello_failed)?;
                let claim = Claim {
                    daemon: hello.claim.daemon.to_string(),
                    epoch: hello.claim.epoch.get(),
                    build: hello.claim.build.clone(),
                    display_name: hello.claim.display_name.clone(),
                    endpoints: hello.claim.endpoints.clone(),
                    heartbeat_at: hello.claim.heartbeat_at,
                    node_role: hello.node_role,
                    account_scopes: hello.account_scopes.clone(),
                    release: hello.v2.release,
                    protocols: hello.v2.protocols,
                    contexts: hello.v2.contexts,
                    bundles: hello.v2.bundles,
                    update_status: hello.v2.update_status,
                    draining: hello.draining,
                    lifecycle_seq: hello.lifecycle_seq,
                };
                if claim.daemon == own {
                    return Err(failed(
                        Code::Failed,
                        reason::SW_ENROLL_CLAIM,
                        format!("{address} is this daemon, {own}: enrol it without --peer."),
                    ));
                }
                (claim, hello.identity, false)
            }
        };
        let peers = peers_now(federation).await?;
        if let Some(selected) = &arguments.selection {
            verify_selection(selected, &node.identity().await?, &presented, &peers)?;
        }
        let now = daemon.now();
        match peers::bind(&peers, &claim, &presented, &arguments, fresh, this, now)? {
            Bound::Enrolled(row) => {
                federation.invalidate_peers_cache();
                federation.links.know(&row, now);
                let summary = format!(
                    "Enrolled {} at epoch {} to {} as {}.",
                    row.daemon,
                    row.epoch,
                    presented.named(),
                    roles(&row)
                );
                Ok(receipt(
                    &row,
                    json!({"node": presented, "claim": {"daemon": claim.daemon, "epoch": claim.epoch, "build": claim.build}}),
                    summary,
                ))
            }
            Bound::Duplicate { row, refusal } => {
                if let Some(quarantine) = &row.quarantined {
                    submit_quarantine(federation, quarantine, &presented).await;
                }
                Err(refusal)
            }
        }
    }
}

impl Execute for Enroll {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(self.run(call.arguments))
    }
}

struct Revoke {
    federation: Arc<Federation>,
}

impl Revoke {
    async fn run(&self, arguments: &Value) -> Result<Receipt, EffectError> {
        let daemon_id = arguments
            .get("daemon")
            .and_then(Value::as_str)
            .filter(|d| d.starts_with("dmn_"))
            .ok_or_else(|| {
                failed(
                    Code::Failed,
                    reason::SW_ENROLL_ARGUMENTS,
                    "name the daemon to revoke by its ID, dmn_...",
                )
            })?;
        let federation = &self.federation;
        let now = federation.daemon()?.now();
        let peers = peers_now(federation).await?;
        let row = peers::revoke(&peers, daemon_id, now)?;
        federation.invalidate_peers_cache();
        federation.links.forget(daemon_id, now);
        federation.notify_peer_revoked(daemon_id);
        federation.drain_revoked_transfer_aborts().await;
        Ok(receipt(&row, json!({}), format!("Revoked {daemon_id}.")))
    }
}

impl Execute for Revoke {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(self.run(call.arguments))
    }
}

struct QuarantineClaim;

impl Execute for QuarantineClaim {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let bad = |e: serde_json::Error| {
                failed(
                    Code::Failed,
                    reason::SW_ENROLL_ARGUMENTS,
                    format!("a quarantine: {e}"),
                )
            };
            let quarantine: Quarantine =
                serde_json::from_value(call.arguments.get("claim").cloned().unwrap_or_default())
                    .map_err(bad)?;
            let presented: PeerIdentity = serde_json::from_value(
                call.arguments.get("presented").cloned().unwrap_or_default(),
            )
            .map_err(bad)?;
            if presented.node.is_empty() || !quarantine.claimed.starts_with("dmn_") {
                return Err(failed(
                    Code::Failed,
                    reason::SW_ENROLL_ARGUMENTS,
                    "a quarantine names the identity that presented the claim and the ID it claimed",
                ));
            }
            let row = peers::quarantined(&quarantine, &presented);
            let summary = format!(
                "Quarantined the claim of {} from {}.",
                quarantine.claimed, quarantine.presented
            );
            Ok(receipt(&row, json!({}), summary))
        })
    }
}

fn decl(name: &str, input: &str, effect: Effect) -> Result<CapabilityDecl, RegisterError> {
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(name)?,
        SchemaDoc::parse(input)?,
        SchemaDoc::parse(OUTPUT)?,
        effect,
        ADAPTER,
    );
    decl.publishes = vec![PEERS_VIEW.into(), "operation".into()];
    decl.describe = describe(name);
    Ok(decl)
}

/// What each capability does, when to use it, what must hold first, one example and what
/// each argument means: the registry View's descriptor, which Describe, the MCP export and
/// the generated skills read. The guidance is the Go registrations'.
fn describe(name: &str) -> Describe {
    let peers_read = || {
        Prerequisite {
        name: "the peers are read".into(),
        detail: Some(
            "sw://views/peers shows who holds each daemon ID; a claim of a held ID from another identity is quarantined, never merged."
                .into(),
        ),
    }
    };
    let mut d = Describe::default();
    match name {
        ENROLL => {
            d.summary = "Enrol a daemon, this one or a peer by its tailnet name, with the roles it serves, bound to its Tailscale identity.".into();
            d.use_when = Some("Joining a host to the fleet: enrol the daemon on itself with the roles it serves, then enrol each peer by its tailnet name on every daemon that will replicate it.".into());
            d.avoid_when = Some("Before the daemon's tailnet node has joined; to rename a daemon or change its address, which are mutable attributes, not identity.".into());
            d.prerequisites = vec![
                Prerequisite {
                    name: "the tailnet is joined".into(),
                    detail: Some("sw://views/readiness?subject=daemon shows the daemon serving its peer routes on the host's node; its identity is derived from it, never from what a request sends.".into()),
                },
                peers_read(),
            ];
            d.example = Some(json!({"roles": ["authority", "catalogue"]}));
            d.arguments = arguments(&[
                (
                    "peer",
                    "The peer's tailnet name or address; this daemon itself when absent.",
                ),
                (
                    "roles",
                    "The roles the person approves: authority, catalogue or both.",
                ),
                ("identity", "new to bind only a daemon ID nobody holds yet."),
                (
                    "selection",
                    "Optional local_node_id and node_id from device setup, checked against the live Tailscale identities.",
                ),
                (
                    "display_name",
                    "A name people read; it is not the daemon's identity.",
                ),
            ]);
        }
        REVOKE => {
            d.summary = "Revoke an enrolled daemon: its sessions are refused and its rows leave the catalogue Views.".into();
            d.use_when = Some("A host is retired, lost or no longer trusted.".into());
            d.avoid_when = Some("A host that is only unreachable: its rows stay with their age, labelled stale, and come back current when it answers.".into());
            d.prerequisites = vec![Prerequisite {
                name: "the peer is enrolled".into(),
                detail: Some(
                    "sw://views/peers lists the daemon, not revoked and not this daemon itself."
                        .into(),
                ),
            }];
            d.example = Some(json!({"daemon": "dmn_01JBQ6F1A3C5E7G9J173N5P7R9"}));
            d.arguments = arguments(&[(
                "daemon",
                "The daemon's ID, dmn_..., as the peers View names it.",
            )]);
        }
        _ => {
            d.summary = "Quarantine a peer session's claim of a daemon ID another Tailscale identity holds.".into();
            d.use_when = Some("Never directly: the daemon records it when a peer claims a held daemon ID; read sw://views/peers for the quarantined row.".into());
            d.avoid_when = Some("To remove a peer: revoke it.".into());
            d.prerequisites = vec![peers_read()];
            d.example = Some(json!({
                "claim": {"daemon": "dmn_01JBQ6F1A3C5E7G9J173N5P7R9", "epoch": 2},
                "presented": {"node": "nK3v8Qp2Lw11CNTRL"}
            }));
            d.arguments = arguments(&[
                (
                    "claim",
                    "The daemon ID, epoch and build the session claimed.",
                ),
                ("presented", "The Tailscale identity the session presented."),
            ]);
        }
    }
    d
}

/// The `peers` workflow Lease enrolment and revocation hold while they run.
fn workflow() -> Vec<LeaseDecl> {
    vec![LeaseDecl::fixed(
        ResourceKind::Workflow,
        Mode::Owner,
        PEERS_VIEW,
        SignedDuration::from_mins(10),
    )]
}

/// Registers the three capabilities and the `peers` View.
pub(crate) fn register(
    composer: &mut Composer,
    federation: &Arc<Federation>,
) -> Result<(), RegisterError> {
    let mut enroll = decl(
        ENROLL,
        ENROLL_INPUT,
        Effect::IdempotentWrite(Arc::new(Enroll {
            federation: federation.clone(),
        })),
    )?;
    // One hello that may wait for the peer's certificate to be issued, and the View.
    enroll.timeout = SignedDuration::from_mins(3);
    enroll.leases = workflow();
    composer.capability(enroll);
    let mut revoke = decl(
        REVOKE,
        REVOKE_INPUT,
        Effect::IdempotentWrite(Arc::new(Revoke {
            federation: federation.clone(),
        })),
    )?;
    revoke.timeout = SignedDuration::from_mins(1);
    revoke.leases = workflow();
    composer.capability(revoke);
    let mut quarantine = decl(
        QUARANTINE,
        QUARANTINE_INPUT,
        Effect::IdempotentWrite(Arc::new(QuarantineClaim)),
    )?;
    quarantine.timeout = SignedDuration::from_mins(1);
    composer.capability(quarantine);
    let mut view = ViewDecl::new(
        FoldSpec {
            view: PEERS_VIEW.into(),
            key: "/key".into(),
            replace: false,
            // Enrolment is a binding, not an observation: no row goes stale.
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new(QUARANTINE)?,
        "/peers",
    );
    for capability in [ENROLL, REVOKE] {
        view.updates
            .push(ViewUpdate::rows(CapabilityName::new(capability)?, "/peers"));
    }
    composer.fold(view);
    Ok(())
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    #[test]
    fn setup_checks_both_ends_and_never_reactivates_revoked_trust() {
        let selection = json!({"local_node_id": "nA", "node_id": "nB"});
        let mut args = json!({"peer":"linux.example.ts.net", "roles":["authority"],
            "identity":"new", "selection":selection});
        let (parsed, _) = EnrollArguments::parse(&args).unwrap();
        let selected = parsed.selection.unwrap();
        let identity = |node: &str| PeerIdentity {
            node: node.into(),
            ..Default::default()
        };
        let local = identity("nA");
        let remote = identity("tailscale:nB");
        assert!(verify_selection(&selected, &local, &remote, &[]).is_ok());
        assert!(verify_selection(&selected, &identity("nC"), &remote, &[]).is_err());
        assert!(verify_selection(&selected, &local, &identity("nC"), &[]).is_err());
        assert!(verify_selection(&selected, &local, &identity("iroh:nB"), &[]).is_err());
        let revoked: Peer = serde_json::from_value(json!({
            "daemon":"dmn_b", "epoch":1, "node":"nB", "roles":["authority"],
            "enrolled_at":"2026-01-01T00:00:00Z", "revoked_at":"2026-01-02T00:00:00Z"
        }))
        .unwrap();
        assert!(verify_selection(&selected, &local, &remote, &[revoked]).is_err());
        args["identity"] = Value::Null;
        assert!(EnrollArguments::parse(&args).is_err());
        args["identity"] = json!("new");
        args["peer"] = Value::Null;
        assert!(EnrollArguments::parse(&args).is_err());
    }
}

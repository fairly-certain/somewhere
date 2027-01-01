//! The proxy over the tailnet (rust-r2.md, "forge-federation", "The proxy"; core-and-federation.md,
//! "Replication"; sw_kernel::proxy for the rules and records).
//!
//! - **Carrying.** A client talks only to the daemon on its own host. A root Intent whose
//!   machine another enrolled daemon owns, by the catalogue's `machines` row, is carried
//!   there: this daemon records a `kernel.delegation.proxy.v1` Operation as its own, presents
//!   the credential naming it on the owner's `POST /v1/peers/intents` in [`PROXY_HEADER`], and
//!   answers the client with the Operation the owner admitted, the owner as its authority.
//!   An Operation Intent for such an Operation, an answer or a cancel, is carried the same
//!   way with the Operation as its parent. The owner's answer triggers the replication of the
//!   owner at once, so the Operation is served here from the replica's proxied index within
//!   the exchange.
//! - **Admitting.** The owner verifies the credential against the presenter's enrolled
//!   identity and recorded login, records it as its own Operation of the same capability,
//!   and admits the one Intent its scope names as the person under a proxy delegation, so its
//!   own policy decides it and an ask lands in the person's queue there. A machine it does not
//!   own is refused, so relays are never chained.
//! - **Remote children.** A composite's child at another authority is carried by a proxy
//!   record the kernel dispatches as the composite's child (sw_kernel::proxy::carrier).
//!   Its handler runs off the step loop: it looks the child up in the replica, then at the
//!   authority by key, presents it when the authority holds none, and waits, storing the wait
//!   in the record's journal, until the child settles, when the record settles as it did. An
//!   authority that cannot be reached is a wait on `daemon:<id>:reachable` with a backoff,
//!   never a reason for another daemon to run the composite.
//!
//! A proxy record is driven by its explicit state, [`sw_kernel::proxy::ProxyAt`]; what a
//! remote child's carrier found is [`Found`].

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_contract as wire;
use sw_core::{Carried, Daemon, OperationRead, Remote};
use sw_kernel::proxy::{
    self as kernel_proxy, Credential, Issued, LIFETIME, ProxiedRef, ProxyArguments, ProxyAt,
};
use sw_kernel::{
    Await, CapabilityDecl, CapabilityName, Code, ContextId, Effect, EffectCall, EffectError,
    EffectFuture, Execute, Intent, IntentKey, Interacted, InteractionReply, OperationId, Principal,
    Receipt, Refusal, SchemaDoc, WaitSubject,
};

use crate::client::PeerError;
use crate::peers::{Peer, Role};
use crate::proxy_keyed::CarriedKey;
use crate::proxy_wire::kernel_intent;
use crate::{ADAPTER, Federation, RegisterError};

/// The header a proxy credential travels in: its JSON as base64url without padding.
pub const PROXY_HEADER: &str = "Sw-Proxy";

/// How long one presentation, lookup or notice may take.
pub const RELAY_TIMEOUT: Duration = Duration::from_secs(10);

/// The most a credential's JSON may be.
const MAX_CREDENTIAL: usize = 16 << 10;

pub mod reason {
    use sw_kernel::Reason;

    pub const SW_PROXY_MISSING: Reason = Reason::new("SW_PROXY_MISSING");
    pub const SW_PROXY_RUN_GRANT: Reason = Reason::new("SW_PROXY_RUN_GRANT");
    pub const SW_PROXY_RUN_CEILING: Reason = Reason::new("SW_PROXY_RUN_CEILING");
    pub const SW_RELAY_OWNER_UNAVAILABLE: Reason = Reason::new("SW_RELAY_OWNER_UNAVAILABLE");
    pub const SW_RELAY_CHAINED: Reason = Reason::new("SW_RELAY_CHAINED");
}

/// A credential as [`PROXY_HEADER`] carries it.
pub fn encode(credential: &Credential) -> String {
    let text = serde_json::to_vec(credential).unwrap_or_default();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text)
}

/// The credential a peer request presents.
pub fn decode(header: &str) -> Result<Credential, Refusal> {
    let bad = |why: String| {
        Refusal::new(
            Code::Failed,
            sw_kernel::reason::SW_PROXY_CREDENTIAL,
            format!("{PROXY_HEADER} is not a proxy credential: {why}"),
        )
    };
    let text = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header.trim())
        .map_err(|e| bad(e.to_string()))?;
    if text.len() > MAX_CREDENTIAL {
        return Err(bad("it is too long".into()));
    }
    let wired: wire::ProxyCredential =
        serde_json::from_slice(&text).map_err(|e| bad(e.to_string()))?;
    serde_json::to_value(wired)
        .and_then(serde_json::from_value)
        .map_err(|e| bad(e.to_string()))
}

fn refusal(code: Code, reason: sw_kernel::Reason, message: String) -> Refusal {
    Refusal::new(code, reason, message)
}

fn core_refusal(error: &sw_core::CoreError) -> Refusal {
    sw_transport::errors::refusal_of(error)
}

/// The refusal of a carry the owner did not answer: authority-unavailable, naming it.
pub(crate) fn unanswered(owner: &str, capability: &str, error: &dyn std::fmt::Display) -> Refusal {
    let mut r = refusal(
        Code::AuthorityUnavailable,
        reason::SW_RELAY_OWNER_UNAVAILABLE,
        format!("{capability} for {owner} was not delivered: {error}"),
    );
    r.retryable = true;
    r
}

/// What an answered wire Operation says it ran, as a proxy record records it.
fn ran_of(operation: &Value) -> Option<ProxiedRef> {
    Some(ProxiedRef {
        operation: operation.get("id")?.as_str()?.parse().ok()?,
        authority: operation
            .pointer("/authority/daemon")?
            .as_str()?
            .parse()
            .ok()?,
        capability: CapabilityName::new(operation.get("capability")?.as_str()?).ok()?,
        key: IntentKey::new(operation.pointer("/intent/key")?.as_str()?).ok()?,
        state: operation.get("state")?.as_str()?.to_owned(),
    })
}

/// Whether a wire Operation's state is terminal.
fn settled(operation: &Value) -> bool {
    matches!(
        operation.get("state").and_then(Value::as_str),
        Some("succeeded" | "failed" | "cancelled" | "faulted" | "outcome_unknown")
    )
}

/// `read` as the contract writes it, at `info`'s authority.
fn wired(
    daemon: &Daemon,
    read: &OperationRead,
    info: &sw_core::DaemonInfo,
) -> Result<Value, Refusal> {
    sw_transport::mapping::operation(read, info, &|name| daemon.schema(name).map(|s| s.class))
        .and_then(serde_json::to_value)
        .map_err(|e| {
            refusal(
                Code::Failed,
                sw_kernel::Reason::new("SW_DAEMON_ERROR"),
                format!("the Operation does not fit the contract: {e}"),
            )
        })
}

/// The Intent as the authority receives it on the peer route.
fn wire_intent(daemon: &Daemon, intent: &Intent, authority: &str) -> Result<Value, Refusal> {
    let digest = intent.payload_digest().map_err(|e| {
        refusal(
            Code::Failed,
            sw_kernel::reason::SW_PROXY_CREDENTIAL,
            e.to_string(),
        )
    })?;
    let schema = daemon
        .schema_digest(&intent.capability)
        .or_else(|| {
            sw_kernel::describe::operation_intent_digest(intent.capability.as_str())
                .map(|d| d.to_string())
        })
        .unwrap_or_default();
    let mut body = json!({
        "contract_version": wire::CONTRACT_VERSION,
        "key": intent.key,
        "capability": intent.capability,
        "schema": schema,
        "authority": authority,
        "principal": intent.principal.to_string(),
        "arguments": intent.arguments,
        "payload_digest": digest.to_string(),
    });
    if let Some(expires) = intent.expires {
        body["expires"] = json!(expires);
    }
    if !intent.context.is_default() {
        body["context"] = json!(intent.context.as_str());
    }
    Ok(body)
}

fn cred_failed(message: impl Into<String>) -> EffectError {
    crate::peers::failed(
        Code::Failed,
        sw_kernel::reason::SW_PROXY_CREDENTIAL,
        message,
    )
}

/// Whether `capability` is an Operation Intent, delivered to the Operation its parent names.
fn operation_intent(capability: &str) -> bool {
    capability.starts_with("kernel.operation.")
}

/// What a remote child's carrier found of its child.
#[derive(Debug, Clone, PartialEq)]
pub enum Found {
    /// The authority holds no child under its key: present it.
    Absent,
    /// The child is admitted and has not settled.
    Open { operation: OperationId },
    /// The child settled: its Operation as the contract writes it.
    Settled(Box<Value>),
    /// The authority could not be reached, or did not answer within the bound.
    Unreachable(String),
}

impl Federation {
    /// The login this daemon's enrolment of itself recorded for its node, the person a proxy
    /// carries across daemons; none for a tagged node or before it enrolled itself.
    async fn self_login(&self, daemon: &Daemon) -> Option<String> {
        let me = daemon.info().id.to_string();
        crate::capabilities::peers_now(self)
            .await
            .ok()?
            .into_iter()
            .find(|p| {
                p.this
                    && p.daemon == me
                    && p.quarantined.is_none()
                    && p.standing() == Some(crate::peers::Standing::Enrolled)
            })
            .and_then(|p| p.login)
    }

    /// The enrolled authority `owner` and the address it is reached at.
    pub(crate) fn owner_peer(
        &self,
        owner: &str,
        capability: &str,
    ) -> Result<(Peer, String), Refusal> {
        let peer = self
            .links
            .peer(owner)
            .filter(|p| p.active_peer() && p.roles.contains(&Role::Authority))
            .ok_or_else(|| {
                unanswered(
                    owner,
                    capability,
                    &"it is not enrolled here as an authority this daemon reaches",
                )
            })?;
        let silent = match self.links.link(owner) {
            Some(ref link @ crate::links::Link::Failing { ref error, .. })
                if !link.is_reachable(self.now()) =>
            {
                Some(error.clone())
            }
            Some(crate::links::Link::Revoked { .. }) => Some("it is revoked here".to_owned()),
            _ => None,
        };
        if let Some(error) = silent {
            let seen = self
                .replicas
                .heartbeat_at(owner)
                .map_or_else(|| "never seen".to_owned(), |at| format!("last seen {at}"));
            return Err(unanswered(
                owner,
                capability,
                &format!("it did not answer the last exchange ({seen}): {error}"),
            ));
        }
        let address = crate::sync::address_of(&peer)
            .map_err(|e| unanswered(owner, capability, &e.message))?;
        Ok((peer, address))
    }

    /// Records a proxy this daemon carries as its own Operation, keyed `key`, and answers the
    /// record's ID and the Decision it was accepted with.
    async fn record(
        &self,
        daemon: &Daemon,
        key: String,
        arguments: &ProxyArguments,
        context: ContextId,
    ) -> Result<(OperationId, sw_kernel::DecisionId), Refusal> {
        let bad = |e: String| refusal(Code::Failed, sw_kernel::reason::SW_PROXY_CREDENTIAL, e);
        let intent = Intent {
            principal: Principal::Daemon(daemon.info().id),
            delegation: None,
            parent: None,
            key: IntentKey::new(key).map_err(|e| bad(e.to_string()))?,
            capability: CapabilityName::new(kernel_proxy::PROXY).map_err(|e| bad(e.to_string()))?,
            arguments: serde_json::to_value(arguments).map_err(|e| bad(e.to_string()))?,
            expires: None,
            preconditions: Vec::new(),
            context,
        };
        let answered = daemon
            .submit_read(intent)
            .await
            .map_err(|e| core_refusal(&e))?;
        let read = answered
            .read
            .ok_or_else(|| bad("the proxy record was not read back".into()))?;
        let decision = read.record.decisions.first().copied().ok_or_else(|| {
            bad(format!(
                "the proxy record {} has no Decision",
                read.record.id
            ))
        })?;
        Ok((read.record.id, decision))
    }

    /// The credential of the record `record`, accepted with `granted_by`, for `issued`, valid
    /// for [`LIFETIME`] from now and never past a carried run's grant.
    fn credential(
        &self,
        daemon: &Daemon,
        record: OperationId,
        granted_by: sw_kernel::DecisionId,
        issued: &Issued,
        login: Option<String>,
    ) -> Credential {
        let info = daemon.info();
        let mut expires = issued.expires.unwrap_or_else(|| daemon.now() + LIFETIME);
        if let Some(run) = &issued.run {
            expires = expires.min(run.expires);
        }
        let person = issued
            .run
            .as_ref()
            .map_or_else(|| issued.principal.clone(), |r| r.for_person.clone());
        Credential {
            proxy: record,
            issuer: info.id,
            epoch: info.epoch.get(),
            audience: issued.audience,
            principal: issued.principal.clone(),
            person: Some(kernel_proxy::Person {
                local: person,
                login: login.or_else(|| issued.login.clone()),
            }),
            run: issued.run.clone(),
            scope: issued.scope.clone(),
            expires,
            granted_by,
        }
    }

    /// Checks a delegated run's Intent before anything is carried: its grant must be in force
    /// here and the Intent within its ceiling here, so the proxy never reaches past the grant.
    async fn check_run(
        &self,
        daemon: &Daemon,
        intent: &Intent,
    ) -> Result<Option<kernel_proxy::Run>, Refusal> {
        if !matches!(intent.principal, Principal::Agent { .. }) {
            return Ok(None);
        }
        let Some(delegation) = intent.delegation.clone() else {
            return Err(refusal(
                Code::DecisionDenied,
                reason::SW_PROXY_RUN_GRANT,
                format!(
                    "{} acts under no grant here, so nothing is carried to another daemon for it",
                    intent.principal
                ),
            ));
        };
        let grant = daemon
            .check_delegation(
                intent.principal.clone(),
                delegation.clone(),
                sw_kernel::delegation::Acting::Sending,
            )
            .await
            .map_err(|e| {
                let r = core_refusal(&e);
                refusal(
                    Code::DecisionDenied,
                    reason::SW_PROXY_RUN_GRANT,
                    format!(
                        "{} has no grant in force here: {}",
                        intent.principal, r.message
                    ),
                )
            })?;
        if let Some(check) = daemon
            .ceiling_of(intent.clone())
            .await
            .map_err(|e| core_refusal(&e))?
            && !check.within
        {
            return Err(refusal(
                Code::DecisionDenied,
                reason::SW_PROXY_RUN_CEILING,
                format!(
                    "{} is outside the ceiling {} of {}'s grant here: {}",
                    intent.capability, check.ceiling, intent.principal, check.detail
                ),
            ));
        }
        Ok(Some(kernel_proxy::Run {
            grant: Some(grant.operation),
            granted_by: delegation.granted_by,
            for_person: delegation.for_person,
            ceiling: delegation.ceiling,
            expires: delegation.expires,
        }))
    }

    /// Carries `intent` to `owner` under a proxy and answers what the owner admitted.
    pub(crate) async fn carry_intent(
        &self,
        daemon: &Daemon,
        owner: &str,
        intent: Intent,
    ) -> Result<Carried, Refusal> {
        let capability = intent.capability.to_string();
        let (peer, address) = self.owner_peer(owner, &capability)?;
        let node = self
            .node()
            .map_err(|e| unanswered(owner, &capability, &e.message))?
            .clone();
        let run = self.check_run(daemon, &intent).await?;
        let audience = owner
            .parse()
            .map_err(|e| unanswered(owner, &capability, &e))?;
        let scope = kernel_proxy::intent_scope(&intent)?;
        let login = self.self_login(daemon).await;
        let issued = Issued {
            audience,
            principal: intent.principal.clone(),
            login: login.clone(),
            run,
            scope,
            expires: Some(daemon.now() + LIFETIME),
            child: None,
        };
        let arguments = ProxyArguments::Issued(issued.clone());
        // The same request carried again names the same record: its key is a digest of
        // what it carries, its expiry aside.
        let named = Intent {
            arguments: json!({"audience": issued.audience, "principal": issued.principal, "scope": issued.scope, "context": intent.context.as_str()}),
            ..intent.clone()
        };
        let hex = named
            .payload_digest()
            .map_err(|e| {
                refusal(
                    Code::Failed,
                    sw_kernel::reason::SW_PROXY_CREDENTIAL,
                    e.to_string(),
                )
            })?
            .to_string();
        let key = format!(
            "proxy-{}",
            hex.trim_start_matches("sha256:")
                .get(..32)
                .unwrap_or_default()
        );
        let (record, granted_by) = self
            .record(daemon, key, &arguments, intent.context.clone())
            .await?;
        let credential = self.credential(daemon, record, granted_by, &issued, login);
        let mut body = wire_intent(daemon, &intent, owner)?;
        if let Some(members) = body.as_object_mut() {
            members.remove("delegation");
        }
        let me = daemon.info().id.to_string();
        let parent = intent.parent.map(|p| p.to_string());
        let answered = node
            .client
            .submit_intent_in_context(
                &address,
                &me,
                parent.as_deref(),
                &encode(&credential),
                &intent.context,
                &body,
                RELAY_TIMEOUT,
            )
            .await
            .map_err(|e| match e {
                PeerError::Refused {
                    code,
                    reason,
                    message,
                    ..
                } => {
                    let mut r = refusal(
                        serde_json::from_value(Value::String(code)).unwrap_or(Code::Failed),
                        sw_kernel::Reason::read(reason),
                        format!("{owner} refused it: {message}"),
                    );
                    r.retryable = false;
                    r
                }
                other => unanswered(owner, &capability, &other),
            })?;
        if answered.identity.node != peer.node {
            return Err(unanswered(
                owner,
                &capability,
                &format!(
                    "it was answered by tailscale:{}, not the enrolled tailscale:{}",
                    answered.identity.node, peer.node
                ),
            ));
        }
        if let Some(ran) = ran_of(&answered.operation)
            && let Err(e) = daemon.record_proxied(record, ran).await
        {
            tracing::warn!(%e, %record, "federation.proxy: what the proxy ran was not recorded");
        }
        // The Operation is followed here from the replica: read the owner now.
        self.links.trigger(owner);
        Ok(Carried {
            operation: answered.operation,
            existing: answered.existing,
        })
    }

    /// The Operation `id` another daemon owns and this one carried there: replicated, else
    /// as its owner answers it by key. `hydrate_max_bytes` travels to the owner, which hydrates
    /// its own answer, so an `Answered` body carries the same shape a local read does.
    pub(crate) async fn remote_operation(
        &self,
        daemon: &Daemon,
        id: OperationId,
        hydrate_max_bytes: Option<usize>,
    ) -> Option<Remote> {
        if let Some((origin, epoch, journal)) = self.replicas.proxied(id) {
            let record = sw_kernel::fold(&journal).ok()?;
            let authority = origin.parse().ok()?;
            // A replica retains the journal, but settled artifact bodies may already
            // have been released. Only the owner can apply the evidence read policy.
            if let Some(budget) = hydrate_max_bytes.filter(|bytes| *bytes > 0)
                && let Some(result) = &record.result
                && !result.artifacts.is_empty()
                && let Some(answer) = self
                    .owner_operation(
                        daemon,
                        id,
                        authority,
                        CarriedKey::from(&record),
                        Some(budget),
                    )
                    .await
            {
                return Some(answer);
            }
            let decisions = record.decisions.clone();
            return Some(Remote::Replicated {
                authority,
                epoch: sw_kernel::Epoch::new(epoch),
                read: Box::new(OperationRead {
                    record,
                    journal,
                    decisions,
                }),
            });
        }
        self.read_issued_operation(daemon, id, hydrate_max_bytes)
            .await
    }

    /// Admits an Intent `peer` carried here under the credential `proxy`, and answers the
    /// Operation it names here and whether the key already named it.
    pub(crate) async fn admit_carried(
        &self,
        peer: &Peer,
        proxy: Option<&str>,
        parent: Option<OperationId>,
        context: ContextId,
        body: &wire::Intent,
    ) -> Result<(Value, bool), Refusal> {
        let daemon = self
            .daemon()
            .map_err(|e| refusal(e.code, e.reason.clone(), e.message.clone()))?;
        let header = proxy.ok_or_else(|| {
            refusal(
                Code::DecisionDenied,
                reason::SW_PROXY_MISSING,
                format!("an Intent on the peer routes is carried under a proxy credential in {PROXY_HEADER}"),
            )
        })?;
        let credential = decode(header)?;
        let presenter = peer.daemon.parse().map_err(|e| {
            refusal(
                Code::DecisionDenied,
                sw_kernel::reason::SW_PROXY_ISSUER,
                format!("{e}"),
            )
        })?;
        let admission = kernel_proxy::admit(
            credential,
            daemon.info().id,
            presenter,
            peer.login.as_deref(),
            daemon.now(),
        )?;
        let c = &admission.credential;
        let (record, granted_by) = self
            .record(
                daemon,
                format!("proxy/{}/{}", c.issuer, c.proxy),
                &ProxyArguments::Admitted(c.clone()),
                context.clone(),
            )
            .await?;
        let mut intent = kernel_intent(daemon, body, parent, context)?;
        intent.principal = c.principal.clone();
        intent.delegation = Some(admission.delegation(granted_by));
        admission.check_scope(&intent)?;
        let answered = match parent {
            Some(to) if operation_intent(intent.capability.as_str()) => {
                let delivered = sw_transport::mapping::operation_intent_of(
                    intent.capability.as_str(),
                    intent.key.clone(),
                    &intent.arguments,
                )?;
                daemon
                    .deliver_read(to, delivered, intent.principal.clone())
                    .await
            }
            Some(_) => daemon.submit_read(intent).await,
            None => {
                if let Some(owner) = daemon.owner_of(&intent).await? {
                    return Err(refusal(
                        Code::Failed,
                        reason::SW_RELAY_CHAINED,
                        format!(
                            "{owner} owns what {} acts on, not this daemon; a carried Intent is never carried on",
                            intent.capability
                        ),
                    ));
                }
                daemon.submit_read(intent).await
            }
        }
        .map_err(|e| core_refusal(&e))?;
        let existing = matches!(
            answered.submitted,
            sw_kernel::Submitted::Existing { .. } | sw_kernel::Submitted::Delivered { .. }
        );
        let read = answered.read.ok_or_else(|| {
            refusal(
                Code::Failed,
                sw_kernel::reason::SW_OPERATION_UNKNOWN,
                "the admitted Operation was not read back".into(),
            )
        })?;
        let operation = wired(daemon, &read, daemon.info())?;
        if let Some(ran) = ran_of(&operation)
            && let Err(e) = daemon.record_proxied(record, ran).await
        {
            tracing::warn!(%e, %record, "federation.proxy: what the admitted proxy ran was not recorded");
        }
        self.notices.watch(read.record.id, &peer.daemon);
        Ok((operation, existing))
    }

    /// The Operation `peer` carried here under `key`: only one admitted under a proxy that
    /// peer issued is found, so a peer never reads another's Intents by key. `hydrate_max_bytes`
    /// bounds the answer's spilled-output rehydration, as the same query bounds a local read.
    pub(crate) async fn carried_by_key(
        &self,
        peer: &Peer,
        key: &str,
        parent: Option<OperationId>,
        principal: Option<&str>,
        context: ContextId,
        hydrate_max_bytes: Option<usize>,
    ) -> Result<Option<Value>, Refusal> {
        let daemon = self
            .daemon()
            .map_err(|e| refusal(e.code, e.reason.clone(), e.message.clone()))?;
        let key = IntentKey::new(key).map_err(|e| {
            refusal(
                Code::Failed,
                sw_kernel::reason::SW_INTENT_KEY,
                e.to_string(),
            )
        })?;
        let scope = match (parent, principal) {
            (Some(parent), _) => sw_kernel::Scope::Child(parent),
            (None, Some(principal)) => sw_kernel::Scope::root_in(
                context.clone(),
                principal
                    .parse()
                    .map_err(|e: sw_kernel::InvalidPrincipal| {
                        refusal(
                            Code::Failed,
                            sw_kernel::Reason::new("SW_REQUEST_QUERY"),
                            e.to_string(),
                        )
                    })?,
            ),
            (None, None) => return Ok(None),
        };
        let Some(id) = daemon
            .by_key(scope, key)
            .await
            .map_err(|e| core_refusal(&e))?
        else {
            return Ok(None);
        };
        let Some(mut read) = daemon.operation(id).await.map_err(|e| core_refusal(&e))? else {
            return Ok(None);
        };
        if read.record.context != context {
            return Ok(None);
        }
        let via = read
            .record
            .delegation
            .as_ref()
            .and_then(|d| d.proxy.as_ref())
            .map(|p| p.via.to_string());
        if via.as_deref() != Some(peer.daemon.as_str()) {
            return Ok(None);
        }
        if let Some(limit) = hydrate_max_bytes {
            let _ = daemon.hydrate_operation_result(&mut read, limit).await;
        }
        wired(daemon, &read, daemon.info()).map(Some)
    }

    /// What a remote child's carrier finds of its child at `authority`: in the replica, else
    /// at the authority by key.
    async fn find_child(
        &self,
        daemon: &Daemon,
        authority: &str,
        context: &ContextId,
        issued: &Issued,
    ) -> Found {
        let key = issued
            .scope
            .key
            .as_ref()
            .map(IntentKey::as_str)
            .unwrap_or_default();
        let parent = issued.scope.parent;
        if let Some((id, read)) = self
            .replicas
            .proxied_by_key_in_context(authority, context, parent, key)
        {
            let info = sw_core::DaemonInfo {
                id: authority.parse().unwrap_or(daemon.info().id),
                ..daemon.info().clone()
            };
            if read.record.settled() {
                return match wired(daemon, &read, &info) {
                    Ok(op) => Found::Settled(Box::new(op)),
                    Err(e) => Found::Unreachable(e.message),
                };
            }
            return Found::Open { operation: id };
        }
        let Ok((peer, address)) = self.owner_peer(authority, &issued.scope.action) else {
            return Found::Unreachable(format!("{authority} is not reached from this daemon now"));
        };
        let Ok(node) = self.node() else {
            return Found::Unreachable("this daemon runs without --tailnet".into());
        };
        let me = daemon.info().id.to_string();
        match node
            .client
            .get_intent_in_context(
                &address,
                &me,
                key,
                parent.map(|p| p.to_string()).as_deref(),
                &issued.principal.to_string(),
                context,
                RELAY_TIMEOUT,
            )
            .await
        {
            Ok(found) if found.identity.node != peer.node => Found::Unreachable(format!(
                "{address} was answered by tailscale:{}, not the enrolled tailscale:{}",
                found.identity.node, peer.node
            )),
            Ok(found) => match found.body {
                None => Found::Absent,
                Some(body) if settled(&body) => Found::Settled(Box::new(body)),
                Some(body) => match ran_of(&body) {
                    Some(ran) => Found::Open {
                        operation: ran.operation,
                    },
                    None => Found::Unreachable("the authority's answer names no Operation".into()),
                },
            },
            Err(e) => Found::Unreachable(e.to_string()),
        }
    }

    /// Presents a remote child its carrier `record` carries, and answers what the authority
    /// admitted.
    async fn present_child(
        &self,
        daemon: &Daemon,
        record: OperationId,
        context: &ContextId,
        issued: &Issued,
        child: &kernel_proxy::Carried,
    ) -> Result<Found, EffectError> {
        let authority = issued.audience.to_string();
        let granted_by = daemon
            .operation(record)
            .await
            .ok()
            .flatten()
            .and_then(|r| r.record.decisions.first().copied())
            .ok_or_else(|| {
                crate::peers::failed(
                    Code::Failed,
                    sw_kernel::reason::SW_PROXY_CREDENTIAL,
                    format!("the proxy record {record} has no Decision"),
                )
            })?;
        let login = self.self_login(daemon).await;
        let credential = self.credential(daemon, record, granted_by, issued, login);
        let key = issued
            .scope
            .key
            .clone()
            .ok_or_else(|| cred_failed("a carried child's scope names no key"))?;
        let intent = Intent {
            principal: issued.principal.clone(),
            delegation: None,
            parent: issued.scope.parent,
            key,
            capability: child.capability.clone(),
            arguments: child.arguments.clone(),
            expires: None,
            preconditions: Vec::new(),
            context: context.clone(),
        };
        let Ok((peer, address)) = self.owner_peer(&authority, child.capability.as_str()) else {
            return Ok(Found::Unreachable(format!(
                "{authority} is not reached from this daemon now"
            )));
        };
        let node = self.node()?;
        let body = wire_intent(daemon, &intent, &authority)
            .map_err(|r| crate::peers::failed(r.code, r.reason, r.message))?;
        let me = daemon.info().id.to_string();
        let parent = intent.parent.map(|p| p.to_string());
        match node
            .client
            .submit_intent_in_context(
                &address,
                &me,
                parent.as_deref(),
                &encode(&credential),
                context,
                &body,
                RELAY_TIMEOUT,
            )
            .await
        {
            Ok(answered) if answered.identity.node != peer.node => Ok(Found::Unreachable(format!(
                "{address} was answered by tailscale:{}, not the enrolled tailscale:{}",
                answered.identity.node, peer.node
            ))),
            Ok(answered) => {
                let Some(ran) = ran_of(&answered.operation) else {
                    return Ok(Found::Unreachable(
                        "the authority's answer names no Operation".into(),
                    ));
                };
                if let Err(e) = daemon.record_proxied(record, ran.clone()).await {
                    tracing::warn!(%e, %record, "federation.proxy: what the carrier ran was not recorded");
                }
                self.links.trigger(&authority);
                if settled(&answered.operation) {
                    Ok(Found::Settled(Box::new(answered.operation)))
                } else {
                    Ok(Found::Open {
                        operation: ran.operation,
                    })
                }
            }
            Err(PeerError::Refused {
                code,
                reason,
                message,
                ..
            }) => Err(crate::peers::failed(
                serde_json::from_value(Value::String(code)).unwrap_or(Code::Failed),
                sw_kernel::Reason::read(reason),
                format!("{authority} refused the child: {message}"),
            )),
            Err(e) => Ok(Found::Unreachable(e.to_string())),
        }
    }
}

/// How long a carrier waits before it looks at its child again: a quarter of the child's
/// age, at least a second and at most thirty, so a young child is seen settle at once and
/// one that waits on a person for an hour is not read every second.
fn poll(accepted: Timestamp, now: Timestamp) -> SignedDuration {
    let age = now.duration_since(accepted);
    (age / 4).clamp(SignedDuration::from_secs(1), SignedDuration::from_secs(30))
}

/// The receipt of a remote child that succeeded, or the error of one that did not.
fn outcome(operation: &Value, authority: &str) -> Result<Interacted, EffectError> {
    let state = operation
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let result = operation.get("result").cloned().unwrap_or(Value::Null);
    let id = operation.get("id").cloned().unwrap_or(Value::Null);
    if state != "succeeded" {
        let error = result.get("error");
        let text = |name: &str| error.and_then(|e| e.get(name)).and_then(Value::as_str);
        return Err(EffectError {
            code: text("code")
                .and_then(|c| serde_json::from_value(Value::String(c.to_owned())).ok())
                .unwrap_or(Code::Failed),
            reason: sw_kernel::Reason::read(
                text("reason")
                    .unwrap_or("SW_CHILD_REMOTE_FAILED")
                    .to_owned(),
            ),
            message: format!(
                "the child {} at {authority} ended {state}: {}",
                id.as_str().unwrap_or_default(),
                text("message").unwrap_or("it gave no reason")
            ),
            chain: Vec::new(),
            retryable: false,
        });
    }
    let mut output = Map::new();
    if let Some(members) = result.as_object() {
        for (name, value) in members {
            if !matches!(
                name.as_str(),
                "state" | "summary" | "artifacts" | "error" | "last_entry"
            ) {
                output.insert(name.clone(), value.clone());
            }
        }
    }
    output.insert(
        "child".into(),
        json!({"operation": id, "authority": authority, "state": state}),
    );
    let summary = result.get("summary").and_then(Value::as_str).map_or_else(
        || format!("The child at {authority} succeeded."),
        str::to_owned,
    );
    Ok(Interacted::Done(Receipt {
        provider: ADAPTER.into(),
        native: json!({"operation": id, "authority": authority, "state": state}),
        output,
        summary,
        resource_generation: None,
    }))
}

/// The handler of `kernel.delegation.proxy.v1`: a record holds until its credential expires,
/// and a carrier carries its remote child until the child settles.
struct Records {
    federation: Arc<Federation>,
}

impl Execute for Records {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let future = self.interact(call, None);
        Box::pin(async move {
            match future.await? {
                Interacted::Done(receipt) => Ok(receipt),
                _ => Err(cred_failed(
                    "a proxy record waits; it runs through its wait",
                )),
            }
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        _latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        Box::pin(async move {
            let federation = &self.federation;
            let daemon = federation.daemon()?;
            let now = daemon.now();
            let arguments = ProxyArguments::parse(call.arguments).map_err(cred_failed)?;
            match arguments.at(now) {
                ProxyAt::Holds { until } => Ok(Interacted::Await(Await {
                    on: WaitSubject::Time(until),
                    until,
                    purpose: Some("proxy expiry".into()),
                })),
                ProxyAt::Expired { at } => Ok(Interacted::Done(Receipt {
                    provider: ADAPTER.into(),
                    native: json!({"expired": at}),
                    output: Map::new(),
                    summary: format!("The proxy expired at {at}."),
                    resource_generation: None,
                })),
                ProxyAt::Carries(child) => {
                    let ProxyArguments::Issued(issued) = &arguments else {
                        return Err(cred_failed("only an issued proxy carries a child"));
                    };
                    let authority = issued.audience.to_string();
                    let mut found = federation
                        .find_child(daemon, &authority, call.context, issued)
                        .await;
                    if found == Found::Absent {
                        found = federation
                            .present_child(
                                daemon,
                                call.attempt.operation,
                                call.context,
                                issued,
                                &child,
                            )
                            .await?;
                    }
                    let until = now + poll(call.accepted, now);
                    match found {
                        Found::Settled(operation) => outcome(&operation, &authority),
                        Found::Open { operation } => Ok(Interacted::Await(Await {
                            on: WaitSubject::OperationSettled(operation),
                            until,
                            purpose: Some(format!("the child at {authority} settles")),
                        })),
                        Found::Absent | Found::Unreachable(_) => {
                            let why = match &found {
                                Found::Unreachable(why) => why.clone(),
                                _ => "it holds no child yet".into(),
                            };
                            Ok(Interacted::Await(Await {
                                on: WaitSubject::DaemonReachable(issued.audience),
                                until,
                                purpose: Some(format!("{authority} cannot be reached: {why}")),
                            }))
                        }
                    }
                }
            }
        })
    }
}

/// The record's input, as the kernel's arguments check reads it; the kernel parses it whole.
const INPUT: &str = r#"{"type":"object","additionalProperties":false,"properties":{"issued":{"type":"object"},"admitted":{"type":"object"}}}"#;
const OUTPUT: &str = r#"{"type":"object"}"#;

/// Registers `kernel.delegation.proxy.v1` with its handler.
pub(crate) fn register(
    composer: &mut sw_core::Composer,
    federation: &Arc<Federation>,
) -> Result<(), RegisterError> {
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(kernel_proxy::PROXY)?,
        SchemaDoc::parse(INPUT)?,
        SchemaDoc::parse(OUTPUT)?,
        Effect::IdempotentWrite(Arc::new(Records {
            federation: federation.clone(),
        })),
        ADAPTER,
    );
    decl.timeout = SignedDuration::from_mins(1);
    decl.publishes = vec!["operation".into()];
    decl.describe = sw_kernel::describe::Describe {
        summary: "Record a proxy: one Intent a daemon carries for a person to the daemon that owns what it acts on, or a composite's child it carries there.".into(),
        use_when: Some("Never directly: a daemon records it when it carries an Intent to another daemon or admits one from another daemon.".into()),
        avoid_when: Some(
            "To act on another host's machine: send the Intent to this daemon, which carries it."
                .into(),
        ),
        ..Default::default()
    };
    composer.capability(decl);
    Ok(())
}

#[cfg(test)]
#[path = "proxy_context_tests.rs"]
mod proxy_context_tests;

#[cfg(test)]
#[path = "proxy_hydrate_tests.rs"]
mod proxy_hydrate_tests;

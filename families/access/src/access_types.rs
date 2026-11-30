//! Data types and state-transition helpers for [`crate::Access`].

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Arc;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel_types::{ContextId, Reason, Secret};

use crate::context::{ContextBindings, secret_key_in_context};
use crate::destination::Destinations;

/// How many refusals each principal's row keeps as evidence.
pub const REFUSALS_KEPT: usize = 20;

/// One request the broker asks about: who it came from, on which socket, and what it asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ask {
    pub principal: String,
    /// The socket's epoch: the listener the request came on.
    pub epoch: String,
    pub destination: String,
    pub method: String,
    /// The path after the destination's segment, with its query.
    pub path: String,
}

/// The answer to an [`Ask`].
#[derive(Clone, PartialEq, Eq)]
pub enum Answer {
    /// Send the request to `base` with `header` added.
    Allow {
        base: String,
        header: (String, String),
    },
    /// Refuse it, with the reason and a sentence the guest sees.
    Refuse { reason: Reason, message: String },
}

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Answer::Allow { base, header } => f
                .debug_struct("Allow")
                .field("base", base)
                .field("header", &header.0)
                .finish_non_exhaustive(),
            Answer::Refuse { reason, message } => f
                .debug_struct("Refuse")
                .field("reason", reason)
                .field("message", message)
                .finish(),
        }
    }
}

pub(crate) fn refuse(reason: Reason, message: impl Into<String>) -> Answer {
    Answer::Refuse {
        reason,
        message: message.into(),
    }
}

/// A grant as the `access` View's grant row holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRow {
    /// `grant:<principal>/<destination>` (or `grant:ctx:<context>/<principal>/<destination>`).
    pub key: String,
    pub kind: String,
    pub principal: String,
    pub destination: String,
    /// `active` or `revoked`.
    pub state: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    /// The channel the machine had when the grant was made: its incarnation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// The Operation that wrote the row; a newer one wins.
    pub operation: String,
    pub at: Timestamp,
}

impl GrantRow {
    pub fn key_of(principal: &str, destination: &str) -> String {
        format!("grant:{principal}/{destination}")
    }

    /// Context-scoped grant row key: unchanged for `"default"`, and
    /// `grant:ctx:<context>/<principal>/<destination>` for any non-default Context.
    pub fn key_in_context(context: &ContextId, principal: &str, destination: &str) -> String {
        format!(
            "grant:{}",
            context.scoped(&format!("{principal}/{destination}"))
        )
    }

    /// The `ContextId` encoded in this grant row's key (`"default"` when unprefixed).
    pub fn context_id(&self) -> ContextId {
        self.key
            .strip_prefix("grant:ctx:")
            .and_then(|rest| rest.split_once('/'))
            .and_then(|(ctx, _)| ContextId::new(ctx).ok())
            .unwrap_or_default()
    }

    pub(crate) fn active(&self) -> bool {
        self.state == "active"
    }
}

/// The counts of one grant since `forged` started.
#[derive(Debug, Clone, Default)]
pub(crate) struct Usage {
    pub(crate) requests: u64,
    pub(crate) allowed: u64,
    pub(crate) refused: BTreeMap<String, u64>,
    pub(crate) bytes: u64,
    pub(crate) last: Option<Timestamp>,
}

/// One refusal, as a principal's row keeps it.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Refusal {
    pub(crate) at: Timestamp,
    pub(crate) destination: String,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) reason: String,
}

/// A provider bundle's process as the broker knows it (K3): the destinations its manifest
/// declares, and its channel, the executable's digest.
#[derive(Debug, Clone)]
pub(crate) struct BundleEntry {
    pub(crate) channel: String,
    pub(crate) destinations: Destinations,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedSecret {
    pub(crate) secret: Arc<Secret>,
    pub(crate) expires_at: Option<Timestamp>,
}

impl CachedSecret {
    pub(crate) fn valid_at(&self, now: Timestamp) -> bool {
        self.expires_at.is_none_or(|exp| now < exp)
    }
}

#[derive(Debug, Default)]
pub(crate) struct State {
    /// Each machine with a channel, by principal, and its channel.
    pub(crate) machines: BTreeMap<String, String>,
    /// Each bundle whose process runs now, by principal.
    pub(crate) bundles: BTreeMap<String, BundleEntry>,
    /// The epoch of the socket open for each principal now.
    pub(crate) listening: BTreeMap<String, String>,
    pub(crate) grants: BTreeMap<String, GrantRow>,
    pub(crate) secrets: BTreeMap<String, CachedSecret>,
    pub(crate) usage: BTreeMap<String, Usage>,
    pub(crate) refusals: BTreeMap<String, VecDeque<Refusal>>,
    pub(crate) since: Option<Timestamp>,
    pub(crate) contexts: ContextBindings,
}

/// The channel `principal` has now: a machine's directory, or a running bundle's digest.
pub(crate) fn channel_of<'a>(state: &'a State, principal: &str) -> Option<&'a String> {
    state
        .machines
        .get(principal)
        .or_else(|| state.bundles.get(principal).map(|b| &b.channel))
}

pub(crate) fn active_grant_in_other_context(
    state: &State,
    context: &ContextId,
    destination: &str,
) -> Option<ContextId> {
    state
        .grants
        .values()
        .find(|g| g.active() && g.destination == destination && g.context_id() != *context)
        .map(GrantRow::context_id)
}

pub(crate) fn destination_claimed_by_other(
    state: &State,
    context: &ContextId,
    destination: &str,
) -> Option<ContextId> {
    state
        .contexts
        .destination_bound_in_other_context(context, destination)
        .cloned()
        .or_else(|| active_grant_in_other_context(state, context, destination))
}

fn secret_key_of_row(state: &State, row: &GrantRow) -> String {
    let ctx = row.context_id();
    if !ctx.is_default() {
        return secret_key_in_context(&ctx, &row.principal, &row.destination);
    }
    state.contexts.secret_key(&row.principal, &row.destination)
}

pub(crate) fn apply(state: &mut State, row: GrantRow) {
    match state.grants.get(&row.key) {
        Some(held) if held.operation > row.operation => {}
        _ => {
            if !row.active() {
                // A revoke drops the secret once nothing in the same (context, destination) uses it.
                let secret = secret_key_of_row(state, &row);
                let key = row.key.clone();
                state.grants.insert(key, row);
                if !state
                    .grants
                    .values()
                    .any(|g| g.active() && secret_key_of_row(state, g) == secret)
                {
                    state.secrets.remove(&secret);
                }
                return;
            }
            state.grants.insert(row.key.clone(), row);
        }
    }
}

pub(crate) fn view_rows(state: &State) -> Vec<Value> {
    let since = state.since;
    let mut rows = Vec::new();
    let mut keys: Vec<&String> = state.grants.keys().chain(state.usage.keys()).collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        let grant = state.grants.get(key);
        let usage = state.usage.get(key).cloned().unwrap_or_default();
        let standing = match grant {
            None => "never granted",
            Some(g) if !g.active() => "revoked",
            Some(g) if g.channel.as_ref() != channel_of(state, &g.principal) => {
                "ended: the machine it was made for is gone"
            }
            Some(_) => "in force",
        };
        let grant_name = key.strip_prefix("grant:").unwrap_or(key);
        rows.push(json!({
            "key": format!("usage:{grant_name}"),
            "kind": "usage",
            "grant": grant_name,
            "standing": standing,
            "requests": usage.requests,
            "allowed": usage.allowed,
            "refused": usage.refused,
            "bytes": usage.bytes,
            "last_used": usage.last,
            "counted_since": since,
        }));
    }
    let mut principals: Vec<&String> = state.machines.keys().chain(state.refusals.keys()).collect();
    principals.sort();
    principals.dedup();
    for principal in principals {
        let refusals: Vec<&Refusal> = state
            .refusals
            .get(principal)
            .map(|r| r.iter().collect())
            .unwrap_or_default();
        rows.push(json!({
            "key": format!("principal:{principal}"),
            "kind": "principal",
            "principal": principal,
            "channel": state.machines.get(principal),
            "listening": state.listening.contains_key(principal),
            "refusals": refusals,
            "counted_since": since,
        }));
    }
    rows
}

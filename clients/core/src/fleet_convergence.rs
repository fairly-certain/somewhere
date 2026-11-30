//! Stage 7 fleet convergence tree builder and cross-device decision intent builders.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Core;
use crate::core::ViewPage;
use crate::error::{CoreError, Result};
pub use crate::fleet_convergence_types::{
    PeerBundle, PeerClaimV2, PeerNodeRole, PeerProtocols, PeerRelease, PeerRow, PeerUpdateStatus,
    QuarantineRow, RiskTierAutonomy, RiskTierAutonomyConfig, SnoozeRow,
};
use crate::fleet_convergence_types::{default_on_null, deserialize_lenient_vec};
use crate::updates::{ClientPresence, HostUpdateStatus, UPDATES_VIEW};

pub const PEERS_VIEW: &str = "peers";
pub const MACHINES_VIEW: &str = "machines";
pub const DECISIONS_VIEW: &str = "decisions";

fn parse_view_rows(page: &ViewPage, view_name: &str) -> Result<Vec<Value>> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct RawView {
        #[serde(deserialize_with = "default_on_null")]
        rows: Vec<Value>,
    }
    let raw: RawView = serde_json::from_str(&page.body).map_err(|e| CoreError::Protocol {
        detail: format!("a {view_name} View page that is not JSON: {e}"),
    })?;
    Ok(raw.rows)
}

fn decode_row<T: serde::de::DeserializeOwned>(row: Value, ignored: &mut usize) -> Option<T> {
    let cur = row.get("current").unwrap_or(&row).clone();
    serde_json::from_value(cur).map_err(|_| *ignored += 1).ok()
}

/// Convergence-relevant `updates` View contents (`release`, `client`, `quarantine:*`, `snooze:*`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UpdatesConvergenceSnapshot {
    pub cursor: Option<String>,
    pub host: Option<HostUpdateStatus>,
    pub clients: Vec<ClientPresence>,
    pub quarantines: Vec<QuarantineRow>,
    pub snoozes: Vec<SnoozeRow>,
    pub ignored_rows: usize,
}

impl UpdatesConvergenceSnapshot {
    /// Decodes `updates` View rows leniently for host, clients, quarantines, and snoozes.
    pub fn from_view_page(page: &ViewPage) -> Result<Self> {
        let mut out = Self {
            cursor: page.cursor.clone(),
            ..Self::default()
        };
        for row in parse_view_rows(page, UPDATES_VIEW)? {
            let kind = row
                .get("current")
                .unwrap_or(&row)
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("");
            match kind {
                "release" => {
                    if let Some(h) = decode_row(row, &mut out.ignored_rows) {
                        out.host = Some(h);
                    }
                }
                "client" => {
                    if let Some(c) = decode_row(row, &mut out.ignored_rows) {
                        out.clients.push(c);
                    }
                }
                "quarantine" => {
                    if let Some(q) = decode_row(row, &mut out.ignored_rows) {
                        out.quarantines.push(q);
                    }
                }
                "snooze" => {
                    if let Some(s) = decode_row(row, &mut out.ignored_rows) {
                        out.snoozes.push(s);
                    }
                }
                _ => out.ignored_rows += 1,
            }
        }
        Ok(out)
    }
}

/// Sandbox (`machines` View) convergence node carrying guest agent version status.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SandboxConvergenceNode {
    pub owner: Option<String>,
    pub host: String,
    pub machine: String,
    pub name: String,
    pub provider: String,
    pub state: String,
    pub guestd_version: Option<String>,
    pub guest_update_available: Option<bool>,
}

/// Pending cross-device decision row from the `decisions` View.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PendingDecision {
    #[serde(deserialize_with = "default_on_null")]
    pub operation: String,
    #[serde(deserialize_with = "default_on_null")]
    pub tree_root: String,
    #[serde(deserialize_with = "default_on_null")]
    pub action: String,
    #[serde(deserialize_with = "default_on_null")]
    pub summary: String,
    #[serde(deserialize_with = "default_on_null")]
    pub answer_key: String,
    #[serde(deserialize_with = "deserialize_lenient_vec")]
    pub replies: Vec<String>,
    pub save_pattern: Option<String>,
    pub authority: Option<String>,
    pub deadline: Option<String>,
}

/// One peer daemon node in [`FleetConvergenceTree`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerConvergenceNode {
    pub daemon: String,
    pub display_name: Option<String>,
    pub address: Option<String>,
    pub is_self: bool,
    pub node_role: Option<PeerNodeRole>,
    pub build: Option<String>,
    pub release: Option<PeerRelease>,
    pub protocols: Option<PeerProtocols>,
    pub contexts: Vec<String>,
    pub bundles: Vec<PeerBundle>,
    pub update_status: Option<PeerUpdateStatus>,
    pub quarantined_identity: bool,
    pub revoked: bool,
    pub sandboxes: Vec<SandboxConvergenceNode>,
}

/// Cursor-aligned unified fleet convergence tree across peers, sandboxes, clients,
/// quarantines, snoozes, and non-snoozed pending decisions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FleetConvergenceTree {
    pub cursor: Option<String>,
    pub peers_cursor: Option<String>,
    pub updates_cursor: Option<String>,
    pub machines_cursor: Option<String>,
    pub decisions_cursor: Option<String>,
    pub host: Option<HostUpdateStatus>,
    pub peers: Vec<PeerConvergenceNode>,
    pub sandboxes: Vec<SandboxConvergenceNode>,
    pub clients: Vec<ClientPresence>,
    pub quarantines: Vec<QuarantineRow>,
    pub snoozes: Vec<SnoozeRow>,
    pub decisions: Vec<PendingDecision>,
    pub snoozed_decision_count: usize,
    pub ignored_rows: usize,
}

fn decode_peers(page: &ViewPage) -> Result<(Vec<PeerConvergenceNode>, usize)> {
    let (mut out, mut ignored) = (Vec::new(), 0usize);
    for row in parse_view_rows(page, PEERS_VIEW)? {
        match decode_row::<PeerRow>(row, &mut ignored) {
            Some(p) if !p.daemon.is_empty() => out.push(PeerConvergenceNode {
                daemon: p.daemon,
                display_name: p.display_name,
                address: p.address,
                is_self: p.is_self,
                node_role: p.node_role,
                build: p.build,
                release: p.release,
                protocols: p.protocols,
                contexts: p.contexts,
                bundles: p.bundles,
                update_status: p.update_status,
                quarantined_identity: p.quarantined.is_some(),
                revoked: p.revoked_at.is_some(),
                sandboxes: Vec::new(),
            }),
            Some(_) => ignored += 1,
            None => {}
        }
    }
    Ok((out, ignored))
}

fn decode_sandboxes(page: &ViewPage) -> Result<(Vec<SandboxConvergenceNode>, usize)> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct RawFleet {
        #[serde(deserialize_with = "default_on_null")]
        name: String,
        #[serde(deserialize_with = "default_on_null")]
        provider: String,
        #[serde(deserialize_with = "default_on_null")]
        state: String,
    }
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct RawMachine {
        #[serde(deserialize_with = "default_on_null")]
        host: String,
        #[serde(deserialize_with = "default_on_null")]
        machine: String,
        #[serde(deserialize_with = "default_on_null")]
        observed: String,
        guestd_version: Option<String>,
        guest_update_available: Option<bool>,
        fleet: RawFleet,
    }
    let (mut out, mut ignored) = (Vec::new(), 0usize);
    for row in parse_view_rows(page, MACHINES_VIEW)? {
        let owner = row
            .get("owner")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let Some(cur) = decode_row::<RawMachine>(row, &mut ignored) else {
            continue;
        };
        if cur.machine.is_empty() && cur.fleet.name.is_empty() {
            ignored += 1;
            continue;
        }
        out.push(SandboxConvergenceNode {
            owner,
            host: cur.host,
            name: if cur.fleet.name.is_empty() {
                cur.machine.clone()
            } else {
                cur.fleet.name
            },
            machine: cur.machine,
            provider: cur.fleet.provider,
            state: if cur.fleet.state.is_empty() {
                cur.observed
            } else {
                cur.fleet.state
            },
            guestd_version: cur.guestd_version,
            guest_update_available: cur.guest_update_available,
        });
    }
    Ok((out, ignored))
}

impl FleetConvergenceTree {
    /// Builds a cursor-aligned convergence tree from the `peers`, `updates`, `machines`, and
    /// `decisions` View pages at `now_ms`, filtering active snoozes from `decisions` while
    /// keeping raw active snoozes visible.
    pub fn build(
        cursor: Option<&str>,
        peers: &ViewPage,
        updates: &ViewPage,
        machines: &ViewPage,
        decisions: &ViewPage,
        now_ms: i64,
    ) -> Result<Self> {
        let (mut peer_nodes, mut ignored) = decode_peers(peers)?;
        let updates_snap = UpdatesConvergenceSnapshot::from_view_page(updates)?;
        ignored += updates_snap.ignored_rows;
        let quarantines: Vec<QuarantineRow> = updates_snap
            .quarantines
            .into_iter()
            .filter(|q| q.quarantined)
            .collect();
        let snoozes: Vec<SnoozeRow> = updates_snap
            .snoozes
            .into_iter()
            .filter(|s| s.is_active(now_ms))
            .collect();
        let snoozed_ops: BTreeSet<String> = snoozes.iter().map(|s| s.operation.clone()).collect();
        let (sandboxes, machine_ignored) = decode_sandboxes(machines)?;
        ignored += machine_ignored;
        let mut by_owner: BTreeMap<String, Vec<SandboxConvergenceNode>> = BTreeMap::new();
        for sb in &sandboxes {
            if let Some(owner) = &sb.owner {
                by_owner.entry(owner.clone()).or_default().push(sb.clone());
            }
        }
        for peer in &mut peer_nodes {
            if let Some(owned) = by_owner.remove(&peer.daemon) {
                peer.sandboxes = owned;
            }
        }
        let (mut pending, mut snoozed_decision_count) = (Vec::new(), 0usize);
        for row in parse_view_rows(decisions, DECISIONS_VIEW)? {
            match decode_row::<PendingDecision>(row, &mut ignored) {
                Some(d) if !d.operation.is_empty() => {
                    if snoozed_ops.contains(&d.operation) {
                        snoozed_decision_count += 1;
                    } else {
                        pending.push(d);
                    }
                }
                Some(_) => ignored += 1,
                None => {}
            }
        }
        let aligned = cursor
            .map(str::to_owned)
            .or_else(|| updates.cursor.clone())
            .or_else(|| peers.cursor.clone())
            .or_else(|| machines.cursor.clone())
            .or_else(|| decisions.cursor.clone());
        Ok(Self {
            cursor: aligned,
            peers_cursor: peers.cursor.clone(),
            updates_cursor: updates.cursor.clone(),
            machines_cursor: machines.cursor.clone(),
            decisions_cursor: decisions.cursor.clone(),
            host: updates_snap.host,
            peers: peer_nodes,
            sandboxes,
            clients: updates_snap.clients,
            quarantines,
            snoozes,
            decisions: pending,
            snoozed_decision_count,
            ignored_rows: ignored,
        })
    }
}

/// Builds a `kernel.operation.answer.v1` approval intent descriptor (`once` or `always`).
pub fn approve_intent_body(operation: &str, attempt: &str, always: bool) -> Value {
    json!({
        "capability": sw_names::KERNEL_OPERATION_ANSWER_V1,
        "operation": operation,
        "key": attempt,
        "arguments": { "reply": if always { "always" } else { "once" } }
    })
}

/// Builds a `kernel.operation.answer.v1` rejection intent descriptor (`reject`).
pub fn deny_intent_body(operation: &str, attempt: &str) -> Value {
    json!({
        "capability": sw_names::KERNEL_OPERATION_ANSWER_V1,
        "operation": operation,
        "key": attempt,
        "arguments": { "reply": "reject" }
    })
}

/// Builds an `updates.decision.snooze.v1` intent descriptor for `operation`.
pub fn snooze_intent_body(
    operation: &str,
    duration_seconds: Option<u64>,
    reason: Option<&str>,
) -> Value {
    let mut args = serde_json::Map::new();
    args.insert("operation".into(), json!(operation));
    if let Some(secs) = duration_seconds {
        args.insert("duration_seconds".into(), json!(secs.clamp(1, 604_800)));
    }
    if let Some(why) = reason.map(str::trim).filter(|s| !s.is_empty()) {
        args.insert("reason".into(), json!(why));
    }
    json!({
        "capability": sw_names::UPDATES_DECISION_SNOOZE_V1,
        "operation": operation,
        "arguments": Value::Object(args),
    })
}

impl Core {
    /// Reads `peers`, `updates`, `machines`, and `decisions` Views and builds [`FleetConvergenceTree`].
    pub fn fleet_convergence_tree(&self, now_ms: Option<i64>) -> Result<FleetConvergenceTree> {
        let peers = self.inner.view(PEERS_VIEW, None, None, None)?;
        let updates = self.inner.view(UPDATES_VIEW, None, None, None)?;
        let machines = self.inner.view(MACHINES_VIEW, None, None, None)?;
        let decisions = self.inner.view(DECISIONS_VIEW, None, None, None)?;
        let ts = now_ms.unwrap_or_else(|| self.inner.now());
        FleetConvergenceTree::build(
            updates.cursor.as_deref(),
            &peers,
            &updates,
            &machines,
            &decisions,
            ts,
        )
    }
}

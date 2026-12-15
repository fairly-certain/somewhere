//! Context-aware grant synchronization between the partitioned `access` View, `Access`, and
//! `BrokerContextGate`.

use std::collections::BTreeSet;

use serde_json::Value;
use sw_core::Daemon;
use sw_family_access::Access;
use sw_kernel::{Body, ContextId, Seq};

use crate::contexts::{BrokerContextGate, read_broker_view_in_context};

/// Active and explicitly revoked `(principal, destination)` pairs observed from the `access` View.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct GrantSyncSnapshot {
    pub(crate) active: BTreeSet<(String, String)>,
    pub(crate) revoked: BTreeSet<(String, String)>,
}

/// Extracts active and revoked `(principal, destination)` sets from raw `access` View rows.
pub(crate) fn snapshot_grants(rows: &[Value]) -> GrantSyncSnapshot {
    let mut snap = GrantSyncSnapshot::default();
    for row in rows {
        let Some(principal) = row.get("principal").and_then(Value::as_str) else {
            continue;
        };
        let Some(destination) = row.get("destination").and_then(Value::as_str) else {
            continue;
        };
        match row.get("state").and_then(Value::as_str) {
            Some("active") => {
                snap.active
                    .insert((principal.to_owned(), destination.to_owned()));
            }
            Some("revoked") => {
                snap.revoked
                    .insert((principal.to_owned(), destination.to_owned()));
            }
            _ => {}
        }
    }
    snap
}

/// Advances `previous_active` to `current.active` and returns every `(principal, destination)`
/// pair whose live broker streams must be interrupted.
pub(crate) fn diff_revoked_grants(
    previous_active: &mut BTreeSet<(String, String)>,
    current: GrantSyncSnapshot,
    emit_revocations: bool,
) -> Vec<(String, String)> {
    let mut to_revoke = BTreeSet::new();
    if emit_revocations {
        for pair in previous_active.iter() {
            if !current.active.contains(pair) {
                to_revoke.insert(pair.clone());
            }
        }
        for pair in &current.revoked {
            if !current.active.contains(pair) {
                to_revoke.insert(pair.clone());
            }
        }
    }
    *previous_active = current.active;
    to_revoke.into_iter().collect()
}

/// Reads the feed after `*seen`, advances `*seen`, and reports whether `machines` or `access`
/// Views were published (or the follower fell behind).
pub(crate) fn touched_views(daemon: &Daemon, seen: &mut Seq) -> (bool, bool) {
    let follow = daemon.feed().after(*seen, usize::MAX, |c| {
        matches!(
            &c.entry.body,
            Body::Published(p)
                if p.views
                    .iter()
                    .any(|v| v == "machines" || v == sw_family_access::VIEW)
        )
    });
    let touched = match follow {
        sw_core::Follow::Entries { entries, .. } => {
            if let Some(last) = entries.last() {
                *seen = last.cursor.seq;
            }
            let mut machines = false;
            let mut access = false;
            for item in &entries {
                if let Body::Published(p) = &item.entry.body {
                    machines |= p.views.iter().any(|v| v == "machines");
                    access |= p.views.iter().any(|v| v == sw_family_access::VIEW);
                }
            }
            (machines, access)
        }
        sw_core::Follow::Behind => (true, true),
    };
    if let Some(newest) = daemon.feed().newest() {
        *seen = (*seen).max(newest.seq);
    }
    touched
}

/// Reads the partitioned `access` View across `default` and every configured context,
/// synchronizing grant context ownership into `gate` and optionally loading into `access`.
pub(crate) async fn sync_grants(
    gate: &BrokerContextGate,
    access: &Access,
    daemon: &Daemon,
    load_into_access: bool,
) -> GrantSyncSnapshot {
    let mut contexts = vec![ContextId::default()];
    for name in gate.config_contexts.keys() {
        if let Ok(ctx) = name.parse::<ContextId>()
            && !ctx.is_default()
        {
            contexts.push(ctx);
        }
    }
    let mut scoped_grants = Vec::new();
    let mut raw_grants = Vec::new();
    for ctx in contexts {
        let rows = read_broker_view_in_context(daemon, sw_family_access::VIEW, ctx.clone()).await;
        for row in rows {
            let grant = row.get("current").cloned().unwrap_or(row);
            scoped_grants.push((ctx.clone(), grant.clone()));
            raw_grants.push(grant);
        }
    }
    gate.replace_grants_from_rows(&scoped_grants);
    if load_into_access {
        access.load(&raw_grants);
    }
    snapshot_grants(&raw_grants)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn revoking_or_dropping_an_active_grant_emits_broker_revocation() {
        let mut active = BTreeSet::new();
        let initial = snapshot_grants(&[
            json!({"principal": "machine:boat/s1", "destination": "boat", "state": "active"}),
            json!({"principal": "machine:boat/s1", "destination": "github", "state": "active"}),
        ]);
        assert!(diff_revoked_grants(&mut active, initial, false).is_empty());
        assert_eq!(active.len(), 2);

        let after_revoke = snapshot_grants(&[
            json!({"principal": "machine:boat/s1", "destination": "boat", "state": "revoked"}),
            json!({"principal": "machine:boat/s1", "destination": "github", "state": "active"}),
        ]);
        let revoked = diff_revoked_grants(&mut active, after_revoke, true);
        assert_eq!(
            revoked,
            vec![("machine:boat/s1".to_owned(), "boat".to_owned())]
        );
        assert_eq!(active.len(), 1);
        assert!(active.contains(&("machine:boat/s1".to_owned(), "github".to_owned())));
    }
}

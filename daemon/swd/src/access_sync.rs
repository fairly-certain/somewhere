//! Context-aware grant synchronization between the partitioned `access` View, `Access`, and
//! `BrokerContextGate`.

use sw_core::Daemon;
use sw_family_access::Access;
use sw_kernel::{Body, ContextId, Seq};

use crate::contexts::{BrokerContextGate, read_broker_view_in_context};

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
) {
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
}

//! Complete, multi-context, deduplicated, strict-sleeping count of pending guest upgrades
//! across the daemon's `machines` View.

use std::collections::{BTreeSet, HashSet};
use std::future::Future;

use serde_json::Value;

const MAX_SLEEPING_VIEW_PAGES: usize = 10_000;
const SLEEPING_VIEW_PAGE_SIZE: usize = 256;

pub(super) fn is_strict_sleeping_state(obs: &str) -> bool {
    matches!(
        obs.trim().to_ascii_lowercase().as_str(),
        "stopped" | "sleeping" | "suspended" | "hibernated" | "paused"
    )
}

pub(super) fn machine_dedupe_key(row: &Value) -> (String, String, String, String) {
    let cur = row.get("current").unwrap_or(row);
    let owner = cur
        .get("owner")
        .or_else(|| cur.get("host"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let provider_instance = cur
        .get("provider_instance")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let machine = cur
        .get("machine")
        .or_else(|| cur.get("resource").and_then(|r| r.get("id")))
        .or_else(|| row.get("key"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let context = cur
        .get("context")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_owned();
    (owner, provider_instance, machine, context)
}

async fn collect_all_contexts(daemon: &sw_core::Daemon) -> Vec<sw_kernel::ContextId> {
    let mut contexts = BTreeSet::new();
    contexts.insert(sw_kernel::ContextId::default());
    let mut offset = 0usize;
    for _ in 0..MAX_SLEEPING_VIEW_PAGES {
        let Ok(page) = daemon
            .view(sw_kernel::ViewRequest {
                view: "contexts".into(),
                budget: sw_kernel::Budget {
                    rows: Some(SLEEPING_VIEW_PAGE_SIZE),
                    bytes: None,
                },
                offset,
                ..sw_kernel::ViewRequest::default()
            })
            .await
        else {
            break;
        };
        let batch = page.rows.len();
        for row in page.rows {
            let cur = row.get("current").unwrap_or(&row);
            if let Some(name) = cur.get("name").and_then(Value::as_str)
                && let Ok(ctx) = sw_kernel::ContextId::new(name)
            {
                contexts.insert(ctx);
            }
        }
        if page.omissions.continuation.is_none() || batch == 0 {
            break;
        }
        let next = offset.saturating_add(batch);
        if next == offset {
            break;
        }
        offset = next;
    }
    contexts.into_iter().collect()
}

pub(super) async fn count_sleeping_pending_with<F, Fut>(
    contexts: Vec<sw_kernel::ContextId>,
    mut fetch: F,
) -> u64
where
    F: FnMut(sw_kernel::ContextId, usize) -> Fut,
    Fut: Future<Output = Option<(Vec<Value>, bool)>>,
{
    let mut seen = HashSet::new();
    for ctx in contexts {
        let mut offset = 0usize;
        for _ in 0..MAX_SLEEPING_VIEW_PAGES {
            let Some((rows, has_more)) = fetch(ctx.clone(), offset).await else {
                break;
            };
            let batch = rows.len();
            for row in rows {
                let cur = row.get("current").unwrap_or(&row);
                let obs = cur.get("observed").and_then(Value::as_str).unwrap_or("");
                let pending = cur
                    .get("guest_update_pending")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if pending && is_strict_sleeping_state(obs) {
                    seen.insert(machine_dedupe_key(&row));
                }
            }
            if !has_more || batch == 0 {
                break;
            }
            let next = offset.saturating_add(batch);
            if next == offset {
                break;
            }
            offset = next;
        }
    }
    seen.len() as u64
}

pub(super) async fn count_sleeping_pending_from_view(daemon: Option<&sw_core::DaemonSlot>) -> u64 {
    let Some(daemon) = daemon.and_then(sw_core::DaemonSlot::get) else {
        return 0;
    };
    let contexts = collect_all_contexts(daemon).await;
    count_sleeping_pending_with(contexts, |context, offset| {
        let daemon = daemon.clone();
        async move {
            let page = daemon
                .view(sw_kernel::ViewRequest {
                    view: "machines".into(),
                    budget: sw_kernel::Budget {
                        rows: Some(SLEEPING_VIEW_PAGE_SIZE),
                        bytes: None,
                    },
                    offset,
                    context,
                    ..sw_kernel::ViewRequest::default()
                })
                .await
                .ok()?;
            Some((page.rows, page.omissions.continuation.is_some()))
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn sleeping_pending_count_paginates_dedupes_includes_contexts_and_filters_states() {
        let default_ctx = sw_kernel::ContextId::default();
        let vsware_ctx = sw_kernel::ContextId::new("vsware").expect("vsware");

        // 2,049 unique sleeping pending rows in default context (spans 9 pages > 8-page old cap).
        let mut default_rows: Vec<Value> = (0..2_049)
            .map(|i| {
                json!({
                    "key": format!("res_fc_{i}"),
                    "current": {
                        "host": "gate",
                        "provider_instance": "fc-a",
                        "machine": format!("firecracker/sleep-{i}"),
                        "observed": "stopped",
                        "guest_update_pending": true
                    }
                })
            })
            .collect();
        // Duplicate of sleep-0 (same owner/instance/machine/context).
        default_rows.push(default_rows[0].clone());
        // Non-sleeping states that MUST be excluded even with guest_update_pending = true.
        for bad_state in [
            "running",
            "destroyed",
            "unknown",
            "failed",
            "error",
            "broken",
            "creating",
            "starting",
            "stopping",
        ] {
            default_rows.push(json!({
                "key": format!("res_bad_{bad_state}"),
                "current": {
                    "host": "gate",
                    "provider_instance": "fc-a",
                    "machine": format!("firecracker/bad-{bad_state}"),
                    "observed": bad_state,
                    "guest_update_pending": true
                }
            }));
        }

        // Non-default context rows: 2 distinct valid sleeping states + 1 duplicate of default row.
        let vsware_rows = vec![
            json!({
                "key": "res_vs_1",
                "current": {
                    "host": "gate",
                    "provider_instance": "fc-b",
                    "machine": "firecracker/vs-1",
                    "context": "vsware",
                    "observed": "suspended",
                    "guest_update_pending": true
                }
            }),
            json!({
                "key": "res_vs_2",
                "current": {
                    "host": "gate",
                    "provider_instance": "fc-b",
                    "machine": "firecracker/vs-2",
                    "context": "vsware",
                    "observed": "paused",
                    "guest_update_pending": true
                }
            }),
            // Same machine as default_rows[0] (unpartitioned view echo) -> must dedupe!
            default_rows[0].clone(),
        ];

        let count = count_sleeping_pending_with(
            vec![default_ctx.clone(), vsware_ctx.clone()],
            |ctx, offset| {
                let rows = if ctx == vsware_ctx {
                    &vsware_rows
                } else {
                    &default_rows
                };
                let slice: Vec<Value> = rows
                    .iter()
                    .skip(offset)
                    .take(SLEEPING_VIEW_PAGE_SIZE)
                    .cloned()
                    .collect();
                let has_more = offset + slice.len() < rows.len();
                async move { Some((slice, has_more)) }
            },
        )
        .await;
        assert_eq!(
            count, 2_051,
            "2,049 default + 2 vsware, deduped and filtered"
        );
    }
}

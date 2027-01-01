//! Context-aware grant synchronization between the partitioned `access` View, `Access`, and
//! `BrokerContextGate`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;
use sw_core::Daemon;
use sw_family_access::{Access, Destination, Destinations};
use sw_kernel::{Body, ContextId, OperationId, Seq};

use crate::SwdError;
use crate::contexts::{BrokerContextGate, read_broker_view_in_context};

/// The file beside `forge.yaml` that configures brokered access.
pub const FILE: &str = "access.yaml";

/// The socket's name in a machine's channel directory.
pub const SOCKET: &str = "broker.sock";

/// `access.yaml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessFile {
    /// PEM certificates the broker trusts beside the system's, such as a local stand-in's;
    /// a relative path is read from the directory access.yaml is in.
    #[serde(default)]
    pub roots: Option<PathBuf>,
    /// The `forge-broker` executable; beside `forged`'s own when unset.
    #[serde(default)]
    pub broker: Option<PathBuf>,
    #[serde(default)]
    pub destinations: Vec<Destination>,
}

fn config_error(message: String) -> SwdError {
    SwdError::Config {
        reason: "SW_CONFIG_VALIDATION_FAILED",
        message,
    }
}

/// Reads `access.yaml` beside the configuration; a missing file configures nothing.
pub fn load(config: &Path) -> Result<(AccessFile, Destinations), SwdError> {
    let path = config.parent().unwrap_or(Path::new(".")).join(FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((AccessFile::default(), Destinations::default()));
        }
        Err(e) => return Err(config_error(format!("{}: {e}", path.display()))),
    };
    let mut file: AccessFile = if text.trim().is_empty() {
        AccessFile::default()
    } else {
        serde_saphyr::from_str(&text)
            .map_err(|e| config_error(format!("{}: {e}", path.display())))?
    };
    // A relative path is read from the directory access.yaml is in.
    let dir = path.parent().unwrap_or(Path::new("."));
    for named in [&mut file.roots, &mut file.broker].into_iter().flatten() {
        if named.is_relative() {
            *named = dir.join(&*named);
        }
    }
    let destinations = Destinations::new(file.destinations.clone())
        .map_err(|e| config_error(format!("{}: {e}", path.display())))?;
    Ok((file, destinations))
}

/// The channel directories under `<state>/access`: one for each Operation that makes a
/// machine, named by a digest of the instance, the machine and the Operation.
#[derive(Debug, Clone)]
pub struct ChannelDirs {
    pub root: PathBuf,
}

impl sw_family_machines::Channels for ChannelDirs {
    fn directory(
        &self,
        instance: &sw_compute::InstanceId,
        machine: &str,
        operation: sw_kernel::OperationId,
    ) -> Result<String, String> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let digest = sw_digest::digest::<sw_digest::Payload>(
            &serde_json::json!({"instance": instance.as_str(), "machine": machine, "operation": operation.to_string()})
                .to_string(),
        )
        .map_err(|e| e.to_string())?
        .to_string();
        let hex = digest.trim_start_matches("sha256:");
        let dir = self.root.join(&hex[..hex.len().min(16)]);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        // The root may have been made by a umask that hides it from the engine.
        std::fs::set_permissions(&self.root, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{}: {e}", self.root.display()))?;
        Ok(dir.display().to_string())
    }
}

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
    // Bound the cursor before scanning. A publication arriving after the scan
    // must remain visible to the next wake.
    let through = daemon.feed().newest();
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
    if let Some(newest) = through {
        *seen = (*seen).max(newest.seq);
    }
    touched
}

/// A default-context administrator can write a grant on behalf of another
/// context. The same grant key can then occur in two View partitions. Compare
/// their committed results, never context iteration order, wall time or ID.
async fn current_grants<F: Future<Output = Option<Seq>> + Send>(
    rows: Vec<(ContextId, Value)>,
    result_seq: impl Fn(OperationId) -> F + Send,
) -> Vec<(ContextId, Value)> {
    use std::collections::btree_map::Entry;
    let mut current = BTreeMap::<String, Option<(ContextId, Value)>>::new();
    for row in rows {
        let Some(key) = row.1["key"].as_str().filter(|_| row.1["kind"] == "grant") else {
            continue;
        };
        match current.entry(key.to_owned()) {
            Entry::Vacant(slot) => {
                slot.insert(Some(row));
            }
            Entry::Occupied(mut slot) => {
                let Some((_, prior)) = slot.get() else {
                    continue;
                };
                let operation =
                    |grant: &Value| grant["operation"].as_str()?.parse::<OperationId>().ok();
                let order = match (operation(prior), operation(&row.1)) {
                    (Some(a), Some(b)) => (result_seq(a).await, result_seq(b).await),
                    _ => (None, None),
                };
                match order {
                    (Some(a), Some(b)) if a < b => {
                        slot.insert(Some(row));
                    }
                    (Some(a), Some(b)) if a > b => {}
                    _ => {
                        // A pruned, unreadable or conflicting result cannot prove a grant.
                        tracing::warn!(key, "access.grant_order_unknown");
                        slot.insert(None);
                    }
                }
            }
        }
    }
    current.into_values().flatten().collect()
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
    for ctx in contexts {
        let rows = read_broker_view_in_context(daemon, sw_family_access::VIEW, ctx.clone()).await;
        for row in rows {
            let grant = row.get("current").cloned().unwrap_or(row);
            scoped_grants.push((ctx.clone(), grant));
        }
    }
    let grants = current_grants(scoped_grants, |id| async move {
        match daemon.operation(id).await {
            Ok(Some(op)) => op.record.result_seq,
            Ok(None) => None,
            Err(error) => {
                tracing::warn!(%error, "access.grant_result_unread");
                None
            }
        }
    })
    .await;
    gate.replace_grants_from_rows(&grants);
    let raw_grants: Vec<_> = grants.into_iter().map(|(_, grant)| grant).collect();
    if load_into_access {
        access.load(&raw_grants);
    }
    snapshot_grants(&raw_grants)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn a_cross_context_grant_replays_by_committed_result_only() {
        let at = "2026-11-14T09:00:00Z".parse().unwrap();
        let admin = OperationId::from_parts(at, 100);
        let local = OperationId::from_parts(at, 1);
        let row = |id: OperationId, state: &str| {
            json!({
                "kind": "grant", "key": "grant:ctx:work/machine:lane/a/gitlab",
                "operation": id, "principal": "machine:lane/a", "destination": "gitlab", "state": state,
            })
        };
        let active = (ContextId::default(), row(admin, "active"));
        let revoked = (ContextId::new("work").unwrap(), row(local, "revoked"));
        for rows in [
            vec![active.clone(), revoked.clone()],
            vec![revoked.clone(), active.clone()],
        ] {
            let read = |id| async move {
                Some(if id == admin {
                    Seq::new(1)
                } else {
                    Seq::new(2)
                })
            };
            assert_eq!(
                current_grants(rows.clone(), read).await,
                std::slice::from_ref(&revoked)
            );
            let regrant = |id| async move {
                Some(if id == admin {
                    Seq::new(3)
                } else {
                    Seq::new(2)
                })
            };
            assert_eq!(
                current_grants(rows.clone(), regrant).await,
                std::slice::from_ref(&active)
            );
            assert!(
                current_grants(rows, |id| std::future::ready(
                    (id == admin).then_some(Seq::new(1))
                ))
                .await
                .is_empty()
            );
        }
        // The common case uses the fold directly, even after Operation retention.
        assert_eq!(
            current_grants(
                vec![active.clone()],
                |_| -> std::future::Ready<Option<Seq>> { panic!("unique grant read the log") }
            )
            .await,
            [active]
        );
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(1000))]
        #[test]
        fn broker_replay_matches_the_last_committed_write(
            writes in proptest::collection::vec((proptest::bool::ANY, proptest::bool::ANY), 1..16),
            reverse in proptest::bool::ANY,
        ) {
            use futures_util::FutureExt;
            // Each partition remembers its last write. The reference is the last
            // write in the original journal, independent of partition and ID order.
            let at = "2026-11-14T09:00:00Z".parse().unwrap();
            let mut orders = BTreeMap::new();
            let mut views = BTreeMap::new();
            for (index, &(admin, active)) in writes.iter().enumerate() {
                let seq = u64::try_from(index).unwrap() + 1;
                let id = OperationId::from_parts(at, u128::from(30 - seq));
                orders.insert(id, Seq::new(seq));
                let context = if admin { ContextId::default() } else { ContextId::new("work").unwrap() };
                views.insert(context, json!({
                    "kind":"grant", "key":"grant:ctx:work/machine:lane/a/gitlab",
                    "state": if active { "active" } else { "revoked" }, "operation":id,
                }));
            }
            let mut rows: Vec<_> = views.into_iter().collect();
            if reverse { rows.reverse(); }
            let actual = current_grants(rows, |id| std::future::ready(orders.get(&id).copied())).now_or_never().unwrap();
            let expected = if writes.last().unwrap().1 { "active" } else { "revoked" };
            proptest::prop_assert_eq!(actual.len(), 1);
            proptest::prop_assert_eq!(&actual[0].1["state"], expected);
        }
    }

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

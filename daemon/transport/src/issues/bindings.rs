//! Actionable `issues` projection for broken service bindings in the `bindings` View.

use std::collections::BTreeMap;

use serde_json::Value;

use super::signals::bool_field;
use super::{CATEGORY_DRIFT, IssueRow, SEVERITY_WARN, str_field};

/// Projects broken service-binding rows (`incarnation_mismatch`, `target_stopped`, `unavailable`)
/// from the `bindings` View into `out`.
pub(super) fn collect_binding_issues(
    rows: &[Value],
    local_daemon_id: &str,
    peer_names: &BTreeMap<String, String>,
    out: &mut Vec<IssueRow>,
) {
    for row in rows {
        let cur = row.get("current").unwrap_or(row);
        let binding_id = str_field(cur, "binding_id");
        if binding_id.is_empty() {
            continue;
        }
        let status = str_field(cur, "status").to_ascii_lowercase();
        if !matches!(
            status.as_str(),
            "incarnation_mismatch" | "target_stopped" | "unavailable"
        ) {
            continue;
        }

        let machine = str_field(cur, "machine");
        let service = str_field(cur, "service");
        let consumer_scope = str_field(cur, "consumer_scope");
        let listen_url = str_field(cur, "listen_url");
        let last_error = str_field(cur, "last_error");
        let owner = match str_field(row, "owner") {
            "" => str_field(cur, "authority"),
            o => o,
        };
        let is_local =
            owner.is_empty() || owner == local_daemon_id || owner.eq_ignore_ascii_case("local");
        let host = (!is_local).then(|| {
            peer_names
                .get(owner)
                .cloned()
                .unwrap_or_else(|| owner.to_owned())
        });
        let target_label = if !machine.is_empty() && !service.is_empty() {
            format!("{machine}/{service}")
        } else if !machine.is_empty() {
            machine.to_owned()
        } else {
            binding_id.to_owned()
        };
        let scope_prefix = if !consumer_scope.is_empty() {
            format!("{consumer_scope} -> {target_label}")
        } else {
            target_label.clone()
        };

        let (title, detail, hint) = match status.as_str() {
            "incarnation_mismatch" => (
                format!("Backend restarted for {scope_prefix}"),
                format!(
                    "Pinned binding {binding_id} ({listen_url}) is refusing requests because {target_label} restarted with a new process."
                ),
                if is_local {
                    Some(format!("sw ingress rebind {binding_id}"))
                } else {
                    host.as_ref().map(|h| format!("Rebind {binding_id} on {h}"))
                },
            ),
            "target_stopped" => (
                format!("Backend unavailable for {scope_prefix}"),
                format!("Binding {binding_id} ({listen_url}) cannot reach {target_label}."),
                if is_local {
                    Some(format!("sw ingress witness {binding_id}"))
                } else {
                    host.as_ref()
                        .map(|h| format!("Check {target_label} on {h}"))
                },
            ),
            "unavailable" => (
                format!("Binding address in use for {binding_id}"),
                if !last_error.is_empty() {
                    format!(
                        "Binding {binding_id} ({listen_url}) could not bind its local listener: {last_error}"
                    )
                } else {
                    format!(
                        "Binding {binding_id} ({listen_url}) could not bind its local listener."
                    )
                },
                if is_local {
                    Some(format!("sw ingress unbind {binding_id}"))
                } else {
                    None
                },
            ),
            _ => continue,
        };

        out.push(IssueRow {
            id: format!(
                "binding:{}:{binding_id}:{status}",
                if is_local { "local" } else { owner }
            ),
            category: CATEGORY_DRIFT.to_owned(),
            severity: SEVERITY_WARN.to_owned(),
            host,
            machine: (!machine.is_empty()).then(|| machine.to_owned()),
            title,
            detail,
            hint,
            remediation: Some("open_access".to_owned()),
            stale: bool_field(row, "revoked"),
            ..IssueRow::default()
        });
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::issues::{IssuesInput, derive_issues};

    #[test]
    fn emits_issues_for_broken_binding_statuses_and_skips_healthy_ones() {
        let mut peer_names = BTreeMap::new();
        peer_names.insert("dmn_linux".into(), "actuallymaybe-linux".into());

        let input = IssuesInput {
            local_daemon_id: "dmn_mac".into(),
            peer_names,
            bindings_rows: vec![
                // Healthy/terminal/missing-id rows are ignored.
                json!({
                    "owner": "dmn_mac",
                    "current": {
                        "binding_id": "bnd_ok",
                        "status": "active",
                        "machine": "app",
                        "service": "api",
                        "listen_url": "http://127.0.0.1:4100/"
                    }
                }),
                json!({
                    "current": {
                        "binding_id": "bnd_exp",
                        "status": "expired",
                        "machine": "app",
                        "service": "api"
                    }
                }),
                json!({
                    "current": {
                        "binding_id": "bnd_rel",
                        "status": "released",
                        "machine": "app",
                        "service": "api"
                    }
                }),
                json!({
                    "current": {
                        "binding_id": "   ",
                        "status": "target_stopped"
                    }
                }),
                // Local incarnation_mismatch with consumer_scope and machine/service.
                json!({
                    "owner": "dmn_mac",
                    "current": {
                        "binding_id": "bnd_restart_local",
                        "status": "  INCARNATION_MISMATCH ",
                        "machine": "int-9709",
                        "service": "api",
                        "consumer_scope": "fe-master",
                        "listen_url": "http://127.0.0.1:4101/"
                    }
                }),
                // Remote incarnation_mismatch falling back to cur.authority and raw owner id.
                json!({
                    "current": {
                        "binding_id": "bnd_restart_peer",
                        "authority": "dmn_unmapped",
                        "status": "incarnation_mismatch",
                        "machine": "int-9709",
                        "listen_url": "http://127.0.0.1:4102/"
                    }
                }),
                // Remote target_stopped with resolved peer display name and revoked stale flag.
                json!({
                    "owner": "dmn_linux",
                    "revoked": true,
                    "current": {
                        "binding_id": "bnd_stopped_peer",
                        "status": "target_stopped",
                        "machine": "db-box",
                        "service": "pg",
                        "listen_url": "http://127.0.0.1:4103/"
                    }
                }),
                // Local target_stopped via "LOCAL" authority and no machine/service.
                json!({
                    "owner": "LOCAL",
                    "current": {
                        "binding_id": "bnd_stopped_local",
                        "status": "target_stopped",
                        "listen_url": "http://127.0.0.1:4104/"
                    }
                }),
                // Local unavailable with last_error.
                json!({
                    "current": {
                        "binding_id": "bnd_unavail_err",
                        "status": "unavailable",
                        "machine": "web",
                        "service": "vite",
                        "listen_url": "http://127.0.0.1:5173/",
                        "last_error": "address already in use"
                    }
                }),
                // Remote unavailable without last_error.
                json!({
                    "owner": "dmn_linux",
                    "current": {
                        "binding_id": "bnd_unavail_peer",
                        "status": "unavailable",
                        "listen_url": "http://127.0.0.1:5174/"
                    }
                }),
            ],
            ..IssuesInput::default()
        };

        let issues = derive_issues(&input);
        let by_id: BTreeMap<_, _> = issues.into_iter().map(|i| (i.id.clone(), i)).collect();
        assert_eq!(
            by_id.len(),
            6,
            "unexpected issues: {:?}",
            by_id.keys().collect::<Vec<_>>()
        );

        let restart_local = &by_id["binding:local:bnd_restart_local:incarnation_mismatch"];
        assert_eq!(restart_local.category, CATEGORY_DRIFT);
        assert_eq!(restart_local.severity, SEVERITY_WARN);
        assert_eq!(restart_local.host, None);
        assert_eq!(restart_local.machine.as_deref(), Some("int-9709"));
        assert_eq!(restart_local.remediation.as_deref(), Some("open_access"));
        assert!(!restart_local.stale);
        assert_eq!(
            restart_local.title,
            "Backend restarted for fe-master -> int-9709/api"
        );
        assert_eq!(
            restart_local.detail,
            "Pinned binding bnd_restart_local (http://127.0.0.1:4101/) is refusing requests because int-9709/api restarted with a new process."
        );
        assert_eq!(
            restart_local.hint.as_deref(),
            Some("sw ingress rebind bnd_restart_local")
        );

        let restart_peer = &by_id["binding:dmn_unmapped:bnd_restart_peer:incarnation_mismatch"];
        assert_eq!(restart_peer.host.as_deref(), Some("dmn_unmapped"));
        assert_eq!(restart_peer.title, "Backend restarted for int-9709");
        assert_eq!(
            restart_peer.hint.as_deref(),
            Some("Rebind bnd_restart_peer on dmn_unmapped")
        );

        let stopped_peer = &by_id["binding:dmn_linux:bnd_stopped_peer:target_stopped"];
        assert_eq!(stopped_peer.host.as_deref(), Some("actuallymaybe-linux"));
        assert_eq!(stopped_peer.machine.as_deref(), Some("db-box"));
        assert!(stopped_peer.stale);
        assert_eq!(stopped_peer.title, "Backend unavailable for db-box/pg");
        assert_eq!(
            stopped_peer.detail,
            "Binding bnd_stopped_peer (http://127.0.0.1:4103/) cannot reach db-box/pg."
        );
        assert_eq!(
            stopped_peer.hint.as_deref(),
            Some("Check db-box/pg on actuallymaybe-linux")
        );

        let stopped_local = &by_id["binding:local:bnd_stopped_local:target_stopped"];
        assert_eq!(stopped_local.host, None);
        assert_eq!(stopped_local.machine, None);
        assert_eq!(
            stopped_local.title,
            "Backend unavailable for bnd_stopped_local"
        );
        assert_eq!(
            stopped_local.hint.as_deref(),
            Some("sw ingress witness bnd_stopped_local")
        );

        let unavail_err = &by_id["binding:local:bnd_unavail_err:unavailable"];
        assert_eq!(
            unavail_err.title,
            "Binding address in use for bnd_unavail_err"
        );
        assert_eq!(
            unavail_err.detail,
            "Binding bnd_unavail_err (http://127.0.0.1:5173/) could not bind its local listener: address already in use"
        );
        assert_eq!(
            unavail_err.hint.as_deref(),
            Some("sw ingress unbind bnd_unavail_err")
        );

        let unavail_peer = &by_id["binding:dmn_linux:bnd_unavail_peer:unavailable"];
        assert_eq!(unavail_peer.host.as_deref(), Some("actuallymaybe-linux"));
        assert_eq!(
            unavail_peer.detail,
            "Binding bnd_unavail_peer (http://127.0.0.1:5174/) could not bind its local listener."
        );
        assert_eq!(unavail_peer.hint, None);
    }

    #[test]
    fn flat_row_shape_and_owner_precedence_over_authority() {
        let mut peer_names = BTreeMap::new();
        peer_names.insert("dmn_peer".into(), "linux-box".into());
        let mut out = Vec::new();
        collect_binding_issues(
            &[json!({
                "binding_id": "bnd_flat",
                "owner": "dmn_local",
                "authority": "dmn_peer",
                "status": "target_stopped",
                "machine": "app",
                "service": "web",
                "listen_url": "http://127.0.0.1:4200/"
            })],
            "dmn_local",
            &peer_names,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, "binding:local:bnd_flat:target_stopped");
        assert_eq!(out[0].host, None);
        assert_eq!(out[0].hint.as_deref(), Some("sw ingress witness bnd_flat"));
    }
}

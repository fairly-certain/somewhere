//! Actionable `issues` projection from `updates` View `component:*` rows.
//!
//! Only `restart_pending` and `path_shadow` emit issues. `dev_override` is purely a calm status
//! badge forever and MUST NEVER raise an issue row.

use std::collections::BTreeMap;

use serde_json::Value;

use super::{CATEGORY_DIAGNOSTIC, IssueRow, SEVERITY_WARN, str_field};

fn is_safe_systemd_unit(unit: &str) -> bool {
    !unit.is_empty()
        && !unit.starts_with('-')
        && unit.ends_with(".service")
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

fn is_safe_launchd_label(unit: &str) -> bool {
    unit.starts_with("dev.fairlycertain.")
        && unit.len() > "dev.fairlycertain.".len()
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn remote_host_info(
    row: &Value,
    local_daemon_id: &str,
    peer_names: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    let owner = str_field(row, "owner");
    let source = str_field(row, "source");
    let origin = if !owner.is_empty() && owner != local_daemon_id {
        owner
    } else if let Some((prefix, _)) = source.split_once('/')
        && !prefix.is_empty()
        && prefix != local_daemon_id
    {
        prefix
    } else {
        return None;
    };
    let label = peer_names
        .get(origin)
        .cloned()
        .unwrap_or_else(|| origin.to_owned());
    Some((origin.to_owned(), label))
}

fn restart_hint(service_unit: &str) -> String {
    if is_safe_systemd_unit(service_unit) {
        format!("systemctl --user restart {service_unit}")
    } else if is_safe_launchd_label(service_unit) {
        format!("launchctl kickstart -k gui/$(id -u)/{service_unit}")
    } else {
        "sw admin daemon status".into()
    }
}

pub(super) fn collect_update_issues(
    updates_rows: &[Value],
    local_daemon_id: &str,
    peer_names: &BTreeMap<String, String>,
    raw: &mut Vec<IssueRow>,
) {
    for row in updates_rows {
        let current = row.get("current").unwrap_or(row);
        let key = match str_field(current, "key") {
            "" => str_field(row, "key"),
            k => k,
        };
        let Some(key_component) = key.strip_prefix("component:") else {
            continue;
        };
        if str_field(current, "kind") != "component" {
            continue;
        }
        let component = match str_field(current, "component") {
            "" => key_component.trim(),
            c => c,
        };
        if component.is_empty() {
            continue;
        }

        let state = str_field(current, "state");
        let remote = remote_host_info(row, local_daemon_id, peer_names);
        let host_or_local = remote
            .as_ref()
            .map(|(id, _)| id.as_str())
            .unwrap_or("local");
        let host_label = remote.as_ref().map(|(_, label)| label.clone());

        match state {
            "restart_pending" => {
                let version = str_field(current, "version");
                let installed_path = str_field(current, "installed_path");
                let service_unit = str_field(current, "service_unit");
                let title = match &host_label {
                    Some(peer) => format!("{peer}: {component} needs restart"),
                    None => format!("{component} needs restart"),
                };
                let detail = match (version.is_empty(), installed_path.is_empty()) {
                    (false, false) => format!(
                        "The running {component} process is older than the installed binary {version} at {installed_path}."
                    ),
                    (false, true) => format!(
                        "The running {component} process is older than the installed binary ({version})."
                    ),
                    (true, false) => format!(
                        "The running {component} process is older than the installed binary at {installed_path}."
                    ),
                    (true, true) => format!(
                        "The running {component} process is older than the installed binary on disk."
                    ),
                };
                raw.push(IssueRow {
                    id: format!("update:restart:{host_or_local}:{component}"),
                    category: CATEGORY_DIAGNOSTIC.into(),
                    severity: SEVERITY_WARN.into(),
                    host: host_label,
                    title,
                    detail,
                    hint: Some(restart_hint(service_unit)),
                    ..IssueRow::default()
                });
            }
            "path_shadow" => {
                let shadow_path = str_field(current, "shadow_path");
                let installed_path = str_field(current, "installed_path");
                let title = match &host_label {
                    Some(peer) => format!("{peer}: Duplicate {component} binary on PATH"),
                    None => format!("Duplicate {component} binary on PATH"),
                };
                let detail = match (shadow_path.is_empty(), installed_path.is_empty()) {
                    (false, false) => format!(
                        "{shadow_path} appears earlier on PATH than {installed_path}, so commands run the wrong binary."
                    ),
                    (false, true) => {
                        format!("{shadow_path} appears earlier on PATH and shadows {component}.")
                    }
                    (true, false) => format!(
                        "Another {component} executable appears earlier on PATH than {installed_path}."
                    ),
                    (true, true) => format!(
                        "Another {component} executable appears earlier on PATH and shadows the installed binary."
                    ),
                };
                let hint = if !shadow_path.is_empty() {
                    format!("Remove or rename {shadow_path}")
                } else {
                    "Remove or rename the duplicate binary earlier on PATH".into()
                };
                raw.push(IssueRow {
                    id: format!("update:shadow:{host_or_local}:{component}"),
                    category: CATEGORY_DIAGNOSTIC.into(),
                    severity: SEVERITY_WARN.into(),
                    host: host_label,
                    title,
                    detail,
                    hint: Some(hint),
                    ..IssueRow::default()
                });
            }
            // LOCKED DECISION: `dev_override` is purely a calm status badge forever.
            // `ok`, `error`, and unknown states also emit nothing here.
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::issues::{IssuesInput, derive_issues};

    #[test]
    fn emits_crisp_issues_for_restart_pending_and_path_shadow_only() {
        let mut peer_names = BTreeMap::new();
        peer_names.insert("dmn_linux".into(), "actuallymaybe-linux".into());

        let input = IssuesInput {
            local_daemon_id: "dmn_mac".into(),
            peer_names,
            updates_rows: vec![
                // Host row and client row must be ignored.
                json!({
                    "key": "host",
                    "current": {
                        "key": "host",
                        "kind": "release",
                        "state": "available",
                        "dev_override": {"active": true, "return_channel": "canary"}
                    }
                }),
                json!({
                    "key": "client:mac-1",
                    "current": {
                        "key": "client:mac-1",
                        "kind": "client",
                        "state": "restart_pending"
                    }
                }),
                // Local dev_override MUST emit zero issues.
                json!({
                    "key": "component:somewhere-desktop",
                    "owner": "dmn_mac",
                    "current": {
                        "key": "component:somewhere-desktop",
                        "kind": "component",
                        "component": "somewhere-desktop",
                        "state": "dev_override",
                        "dev_override": true
                    }
                }),
                // Remote dev_override MUST emit zero issues.
                json!({
                    "key": "component:io-fabric",
                    "owner": "dmn_linux",
                    "current": {
                        "key": "component:io-fabric",
                        "kind": "component",
                        "component": "io-fabric",
                        "state": "dev_override",
                        "dev_override": true
                    }
                }),
                // ok and error states emit zero issues.
                json!({
                    "key": "component:plugged-in-agent",
                    "current": {
                        "key": "component:plugged-in-agent",
                        "kind": "component",
                        "component": "plugged-in-agent",
                        "state": "ok"
                    }
                }),
                json!({
                    "key": "component:broken",
                    "current": {
                        "key": "component:broken",
                        "kind": "component",
                        "component": "broken",
                        "state": "error"
                    }
                }),
                // Local restart_pending without service_unit -> sw admin daemon status.
                json!({
                    "key": "component:swd",
                    "current": {
                        "key": "component:swd",
                        "kind": "component",
                        "component": "swd",
                        "version": "0.2.0",
                        "state": "restart_pending",
                        "installed_path": "/Users/u/.local/share/somewhere/current/swd"
                    }
                }),
                // Remote restart_pending with service_unit -> systemctl hint + peer prefix.
                json!({
                    "key": "component:sw-artifact-cache",
                    "owner": "dmn_linux",
                    "current": {
                        "key": "component:sw-artifact-cache",
                        "kind": "component",
                        "component": "sw-artifact-cache",
                        "version": "0.2.0",
                        "state": "restart_pending",
                        "installed_path": "/home/u/.local/share/somewhere/current/sw-artifact-cache",
                        "service_unit": "sw-artifact-cache.service"
                    }
                }),
                // Local path_shadow.
                json!({
                    "key": "component:sw",
                    "current": {
                        "key": "component:sw",
                        "kind": "component",
                        "component": "sw",
                        "state": "path_shadow",
                        "installed_path": "/Users/u/.local/bin/sw",
                        "shadow_path": "/usr/local/bin/sw"
                    }
                }),
                // Remote path_shadow (flat row shape).
                json!({
                    "key": "component:somewhere",
                    "kind": "component",
                    "component": "somewhere",
                    "source": "dmn_linux/updates",
                    "state": "path_shadow",
                    "installed_path": "/home/u/.local/bin/somewhere",
                    "shadow_path": "/usr/local/bin/somewhere"
                }),
                // Unsafe service_unit falls back cleanly to sw admin daemon status.
                json!({
                    "key": "component:weird-unit",
                    "kind": "component",
                    "component": "weird-unit",
                    "state": "restart_pending",
                    "service_unit": "foo; rm -rf /"
                }),
            ],
            ..IssuesInput::default()
        };

        let issues = derive_issues(&input);
        let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids.len(), 5, "unexpected issues: {ids:?}");
        assert!(!ids.iter().any(|id| id.contains("desktop")));
        assert!(!ids.iter().any(|id| id.contains("io-fabric")));
        assert!(!ids.iter().any(|id| id.contains("plugged-in-agent")));
        assert!(!ids.iter().any(|id| id.contains("broken")));

        let by_id: BTreeMap<_, _> = issues.into_iter().map(|i| (i.id.clone(), i)).collect();

        let local_swd = &by_id["update:restart:local:swd"];
        assert_eq!(local_swd.category, CATEGORY_DIAGNOSTIC);
        assert_eq!(local_swd.severity, SEVERITY_WARN);
        assert_eq!(local_swd.host, None);
        assert_eq!(local_swd.title, "swd needs restart");
        assert_eq!(local_swd.hint.as_deref(), Some("sw admin daemon status"));

        let remote_cache = &by_id["update:restart:dmn_linux:sw-artifact-cache"];
        assert_eq!(remote_cache.host.as_deref(), Some("actuallymaybe-linux"));
        assert_eq!(
            remote_cache.title,
            "actuallymaybe-linux: sw-artifact-cache needs restart"
        );
        assert_eq!(
            remote_cache.hint.as_deref(),
            Some("systemctl --user restart sw-artifact-cache.service")
        );

        let local_shadow = &by_id["update:shadow:local:sw"];
        assert_eq!(local_shadow.title, "Duplicate sw binary on PATH");
        assert!(local_shadow.detail.contains("/usr/local/bin/sw"));
        assert!(local_shadow.detail.contains("/Users/u/.local/bin/sw"));
        assert_eq!(
            local_shadow.hint.as_deref(),
            Some("Remove or rename /usr/local/bin/sw")
        );

        let remote_shadow = &by_id["update:shadow:dmn_linux:somewhere"];
        assert_eq!(
            remote_shadow.title,
            "actuallymaybe-linux: Duplicate somewhere binary on PATH"
        );

        let weird = &by_id["update:restart:local:weird-unit"];
        assert_eq!(weird.hint.as_deref(), Some("sw admin daemon status"));
    }

    #[test]
    fn restart_hint_formats_systemd_launchd_and_safe_fallback() {
        assert_eq!(
            restart_hint("sw-artifact-cache.service"),
            "systemctl --user restart sw-artifact-cache.service"
        );
        assert_eq!(
            restart_hint("swd@1.service"),
            "systemctl --user restart swd@1.service"
        );
        assert_eq!(
            restart_hint("dev.fairlycertain.swd"),
            "launchctl kickstart -k gui/$(id -u)/dev.fairlycertain.swd"
        );
        assert_eq!(
            restart_hint("dev.fairlycertain.somewhere-desktop"),
            "launchctl kickstart -k gui/$(id -u)/dev.fairlycertain.somewhere-desktop"
        );
        for fallback in [
            "",
            "swd",
            "dev.fairlycertain.",
            "dev.fairlycertain.foo@bar",
            "com.example.swd",
            "-bad.service",
            "foo.service; id",
            "dev.fairlycertain.swd; id",
        ] {
            assert_eq!(
                restart_hint(fallback),
                "sw admin daemon status",
                "{fallback}"
            );
        }
    }

    #[test]
    fn dev_override_alone_produces_zero_issues() {
        let input = IssuesInput {
            local_daemon_id: "dmn_local".into(),
            updates_rows: vec![
                json!({
                    "key": "host",
                    "current": {
                        "key": "host",
                        "kind": "release",
                        "state": "up_to_date",
                        "dev_override": {"active": true, "commit": "abc1234", "return_channel": "canary"},
                        "return_to_channel_available": true
                    }
                }),
                json!({
                    "key": "component:swd",
                    "current": {
                        "key": "component:swd",
                        "kind": "component",
                        "component": "swd",
                        "state": "dev_override",
                        "dev_override": true
                    }
                }),
            ],
            ..IssuesInput::default()
        };
        assert!(derive_issues(&input).is_empty());
    }
}

//! `sw machine` command group (hidden legacy top-level).

pub(crate) mod checkpoint;
pub(crate) mod destroy;
pub(crate) mod extras;
pub(crate) mod lifecycle;
pub(crate) mod ops;
pub(crate) mod query;

use std::collections::HashMap;

use clap::{ArgMatches, Command};
use serde_json::Value;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{ResolvedMachine, read_view, unwrap_view_row};

/// Username reported for a provider kind that [`default_machine_username`] does not know,
/// such as a third-party bundle: never guessed, so no SSH target is built on one.
pub const UNKNOWN_MACHINE_USERNAME: &str = "-";

/// Returns the guest user for each in-tree provider kind under `providers/compute/*`.
/// Any unknown or out-of-tree kind returns [`UNKNOWN_MACHINE_USERNAME`].
pub fn default_machine_username(provider: &str) -> &'static str {
    match provider {
        "" | "firecracker" | "apple" | "exe" | "gcp" => "dev",
        "lima" | "hostdir" => UNKNOWN_MACHINE_USERNAME,
        "boat" | "e2b" | "instabox" => "user",
        "daytona" => "daytona",
        "fly-sprites" => "sprite",
        "vercel" => "vercel-sandbox",
        "modal" | "docker" | "boxlite" | "podman" | "fly-machines" | "browser-unkernel"
        | "freestyle" | "blaxel" | "unikraft-cloud" => "root",
        _ => UNKNOWN_MACHINE_USERNAME,
    }
}

/// Resolves a machine's guest username, preferring a provider manifest's optional
/// `default_username` when present and non-empty before falling back to
/// [`default_machine_username`].
pub fn resolve_machine_username<'a>(provider: &str, manifest_default: Option<&'a str>) -> &'a str
where
    'static: 'a,
{
    manifest_default
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_machine_username(provider))
}

/// Resolves a machine's guest username from a parsed [`sw_contract::BundleProvider`] manifest
/// when available, falling back to [`default_machine_username`].
pub fn machine_username_from_bundle<'a>(
    provider: &str,
    manifest: Option<&'a sw_contract::BundleProvider>,
) -> &'a str {
    resolve_machine_username(
        provider,
        manifest.and_then(|m| m.default_username.as_deref()),
    )
}

fn non_empty_trimmed(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn default_username_from_entry(entry: &Value) -> Option<String> {
    non_empty_trimmed(entry.get("default_username").and_then(Value::as_str)).or_else(|| {
        non_empty_trimmed(
            entry
                .get("provider")
                .and_then(|p| p.get("default_username"))
                .and_then(Value::as_str),
        )
    })
}

/// Extracts an optional `default_username` declared for `machine` from the machine row itself,
/// the `providers` View rows, or the `modules` View rows.
pub(crate) fn provider_default_username_from_views(
    machine: &ResolvedMachine,
    provider_rows: &[Value],
    module_rows: &[Value],
) -> Option<String> {
    if let Some(found) = default_username_from_entry(&machine.raw) {
        return Some(found);
    }
    if !machine.provider_instance.is_empty() {
        for row in provider_rows {
            let cur = unwrap_view_row(row);
            if cur.get("instance").and_then(Value::as_str)
                == Some(machine.provider_instance.as_str())
                && let Some(found) = default_username_from_entry(cur)
            {
                return Some(found);
            }
        }
    }
    if !machine.provider.is_empty() {
        for row in provider_rows {
            let cur = unwrap_view_row(row);
            if cur.get("kind").and_then(Value::as_str) == Some(machine.provider.as_str())
                && let Some(found) = default_username_from_entry(cur)
            {
                return Some(found);
            }
        }
        for row in module_rows {
            let cur = unwrap_view_row(row);
            let matches_provider = cur
                .get("provider")
                .and_then(|p| p.get("kind"))
                .and_then(Value::as_str)
                == Some(machine.provider.as_str())
                || cur.get("id").and_then(Value::as_str) == Some(machine.provider.as_str())
                || cur.get("bundle").and_then(Value::as_str) == Some(machine.provider.as_str());
            if matches_provider && let Some(found) = default_username_from_entry(cur) {
                return Some(found);
            }
        }
    }
    None
}

/// Looks up a machine's guest username via `providers` / `modules` View metadata when present,
/// falling back to [`default_machine_username`] when unavailable or unset.
pub(crate) fn lookup_machine_username(client: &DaemonClient, machine: &ResolvedMachine) -> String {
    if let Some(found) = default_username_from_entry(&machine.raw) {
        return resolve_machine_username(&machine.provider, Some(&found)).to_owned();
    }
    let provider_rows = read_view(client, "providers", false, HashMap::new())
        .map(|v| v.rows)
        .unwrap_or_default();
    if let Some(found) = provider_default_username_from_views(machine, &provider_rows, &[]) {
        return resolve_machine_username(&machine.provider, Some(&found)).to_owned();
    }
    let module_rows = read_view(client, "modules", false, HashMap::new())
        .map(|v| v.rows)
        .unwrap_or_default();
    let manifest_default =
        provider_default_username_from_views(machine, &provider_rows, &module_rows);
    resolve_machine_username(&machine.provider, manifest_default.as_deref()).to_owned()
}

/// Returns true for compute providers that allocate machines locally on this host.
pub fn is_local_compute_provider(provider: &str) -> bool {
    matches!(
        provider,
        "" | "firecracker" | "apple" | "docker" | "boxlite" | "podman" | "lima"
    )
}

/// Builds the `sw machine` clap command tree.
pub(crate) fn command() -> Command {
    Command::new("machine")
        .about("Manage isolated development machines")
        // Query & inspection
        .subcommand(query::list_command())
        .subcommand(query::status_command())
        .subcommand(query::inspect_command())
        .subcommand(query::show_command())
        .subcommand(query::detail_command())
        .subcommand(query::facts_command())
        .subcommand(query::diagnose_command())
        .subcommand(query::workspace_command())
        .subcommand(query::title_command())
        .subcommand(query::logs_command())
        .subcommand(query::events_command())
        .subcommand(query::ports_command())
        .subcommand(query::env_command())
        // Lifecycle & pools
        .subcommand(lifecycle::create_command())
        .subcommand(lifecycle::provision_command())
        .subcommand(lifecycle::refresh_command())
        .subcommand(lifecycle::wake_command())
        .subcommand(lifecycle::stop_command())
        .subcommand(destroy::destroy_command())
        .subcommand(lifecycle::resize_command())
        .subcommand(lifecycle::rename_command())
        .subcommand(lifecycle::claim_command())
        .subcommand(lifecycle::release_command())
        .subcommand(lifecycle::pool_command())
        // Checkpoints & base
        .subcommand(checkpoint::checkpoint_command())
        .subcommand(checkpoint::capture_command())
        .subcommand(checkpoint::restore_command())
        .subcommand(checkpoint::revert_command())
        .subcommand(checkpoint::fork_command())
        .subcommand(checkpoint::base_command())
        .subcommand(checkpoint::upgrade_guest_command())
        // Operations & access
        .subcommand(ops::ssh_command())
        .subcommand(ops::ssh_config_command())
        .subcommand(ops::exec_command())
        .subcommand(ops::cp_command())
        .subcommand(ops::url_command())
        .subcommand(ops::wait_command())
        .subcommand(ops::open_command())
        .subcommand(ops::top_command())
        .subcommand(ops::kill_command())
        .subcommand(ops::service_command())
        .subcommand(ops::component_command())
        .subcommand(extras::enroll_command())
        .subcommand(extras::detach_command())
        .subcommand(extras::forward_command())
        .subcommand(extras::sync_cli_command())
        .subcommand(extras::sync_docs_command())
        .subcommand(extras::sync_agent_tools_command())
        .subcommand(extras::sync_repo_command())
        .subcommand(extras::verify_isolation_command())
        .subcommand(extras::doctor_command())
}

/// Dispatches `sw machine <subcommand>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("list", sub)) => query::cmd_list(ctx, sub),
        Some(("status", sub)) => query::cmd_status(ctx, sub),
        Some(("inspect", sub)) => query::cmd_inspect(ctx, sub),
        Some(("show", sub)) => query::cmd_show(ctx, sub),
        Some(("detail", sub)) => query::cmd_inspect(ctx, sub),
        Some(("facts", sub)) => query::cmd_facts(ctx, sub),
        Some(("diagnose", sub)) => query::cmd_diagnose(ctx, sub),
        Some(("workspace", sub)) => query::cmd_workspace(ctx, sub),
        Some(("title", sub)) => query::cmd_title(ctx, sub),
        Some(("logs", sub)) => query::cmd_logs(ctx, sub),
        Some(("events", sub)) => query::cmd_events(ctx, sub),
        Some(("ports", sub)) => query::cmd_ports(ctx, sub),
        Some(("env", sub)) => query::cmd_env(ctx, sub),
        Some(("create", sub)) => lifecycle::cmd_lifecycle(ctx, sw_names::MACHINE_CREATE_V1, sub),
        Some(("provision", sub)) => {
            lifecycle::cmd_lifecycle(ctx, sw_names::MACHINE_PROVISION_V1, sub)
        }
        Some(("refresh", sub)) => lifecycle::cmd_lifecycle(ctx, sw_names::MACHINE_REFRESH_V1, sub),
        Some(("wake", sub)) => lifecycle::cmd_state_action(ctx, sw_names::MACHINE_START_V1, sub),
        Some(("stop", sub)) => lifecycle::cmd_state_action(ctx, sw_names::MACHINE_STOP_V1, sub),
        Some(("destroy", sub)) => destroy::cmd_destroy(ctx, sub),
        Some(("resize", sub)) => lifecycle::cmd_resize(ctx, sub),
        Some(("rename", sub)) => lifecycle::cmd_rename(ctx, sub),
        Some(("claim", sub)) => lifecycle::cmd_claim(ctx, sub),
        Some(("release", sub)) => lifecycle::cmd_release(ctx, sub),
        Some(("pool", sub)) => lifecycle::cmd_pool(ctx, sub),
        Some(("checkpoint", sub)) => checkpoint::dispatch_checkpoint(ctx, sub),
        Some(("capture", sub)) => checkpoint::cmd_capture(ctx, sub),
        Some(("restore", sub)) => checkpoint::cmd_restore(ctx, sub),
        Some(("revert", sub)) => checkpoint::cmd_revert(ctx, sub),
        Some(("fork", sub)) => checkpoint::cmd_fork(ctx, sub),
        Some(("base", sub)) => checkpoint::dispatch_base(ctx, sub),
        Some(("upgrade-guest", sub)) => checkpoint::cmd_upgrade_guest(ctx, sub),
        Some(("ssh", sub)) => ops::cmd_ssh(ctx, sub),
        Some(("ssh-config", sub)) => ops::cmd_ssh_config(ctx, sub),
        Some(("exec", sub)) => ops::cmd_exec(ctx, sub),
        Some(("cp", sub)) => ops::cmd_cp(ctx, sub),
        Some(("url", sub)) => ops::cmd_url(ctx, sub),
        Some(("wait", sub)) => ops::cmd_wait(ctx, sub),
        Some(("open", sub)) => ops::cmd_open(ctx, sub),
        Some(("top", sub)) => ops::cmd_top(ctx, sub),
        Some(("kill", sub)) => ops::cmd_kill(ctx, sub),
        Some(("service", sub)) => ops::cmd_service(ctx, sub),
        Some(("component", sub)) => ops::cmd_component(ctx, sub),
        Some(("enroll", sub)) => extras::cmd_enroll(ctx, sub),
        Some(("detach", sub)) => extras::cmd_detach(ctx, sub),
        Some(("forward", sub)) => extras::cmd_forward(ctx, sub),
        Some(("sync-cli", sub)) => extras::cmd_sync(ctx, "sync-cli", sub),
        Some(("sync-docs", sub)) => extras::cmd_sync(ctx, "sync-docs", sub),
        Some(("sync-agent-tools", sub)) => extras::cmd_sync(ctx, "sync-agent-tools", sub),
        Some(("sync-repo", sub)) => extras::cmd_sync(ctx, "sync-repo", sub),
        Some(("verify-isolation", sub)) => extras::cmd_verify_isolation(ctx, sub),
        Some(("doctor", sub)) => extras::cmd_doctor(ctx, sub),
        None => query::cmd_list(ctx, matches),
        Some((other, _)) => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown machine subcommand {other:?}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_machine_username_covers_every_providers_compute_directory() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers/compute");
        let entries = std::fs::read_dir(&dir).expect("read providers/compute");
        let mut seen = Vec::new();
        for entry in entries {
            let entry = entry.expect("dir entry");
            if !entry.file_type().expect("type").is_dir() {
                continue;
            }
            let kind = entry.file_name().to_string_lossy().into_owned();
            let user = default_machine_username(&kind);
            if matches!(kind.as_str(), "lima" | "hostdir") {
                assert_eq!(user, UNKNOWN_MACHINE_USERNAME, "kind {kind}");
            } else {
                assert_ne!(
                    user, UNKNOWN_MACHINE_USERNAME,
                    "missing default_machine_username case for providers/compute/{kind}"
                );
            }
            seen.push(kind);
        }
        assert!(
            seen.len() >= 4,
            "expected >= 4 native in-repo compute providers, got {}",
            seen.len()
        );
        for external in ["boat", "daytona", "modal"] {
            assert_ne!(
                default_machine_username(external),
                UNKNOWN_MACHINE_USERNAME,
                "missing default_machine_username for Blood provider {external}"
            );
        }
        assert_eq!(
            default_machine_username("acme-cloud"),
            UNKNOWN_MACHINE_USERNAME
        );
        assert_eq!(
            resolve_machine_username("acme-cloud", Some("sandbox")),
            "sandbox"
        );
        assert_eq!(resolve_machine_username("boat", Some("custom")), "custom");
        assert_eq!(resolve_machine_username("boat", Some("  ")), "user");
        assert_eq!(
            resolve_machine_username("acme-cloud", None),
            UNKNOWN_MACHINE_USERNAME
        );
        let bundle = sw_contract::BundleProvider {
            class: sw_contract::BundleProviderClass::EvidenceOnly,
            constraints: serde_json::Map::new(),
            default_username: Some("builder".to_owned()),
            economics: None,
            file_transfer: None,
            kind: "acme-cloud".parse().expect("kind"),
            narrowing: None,
            ready: Vec::new(),
            sealed: serde_json::from_value(serde_json::json!({
                "pointers": ["/id"],
                "pattern": "^[a-z]+$"
            }))
            .expect("sealed"),
            sockets: Vec::new(),
            tty_attach: None,
            verbs: vec![sw_contract::BundleProviderVerbsItem::Inventory],
        };
        assert_eq!(
            machine_username_from_bundle("acme-cloud", Some(&bundle)),
            "builder"
        );
        assert_eq!(machine_username_from_bundle("boat", None), "user");
        assert!(is_local_compute_provider("firecracker"));
        assert!(is_local_compute_provider("apple"));
        assert!(is_local_compute_provider("lima"));
        assert!(!is_local_compute_provider("boat"));
        assert!(!is_local_compute_provider("acme-cloud"));
    }

    #[test]
    fn custom_provider_default_username_flows_to_ssh_env_and_inspect() {
        let machine = ResolvedMachine {
            machine: "acme-1/box-1".to_owned(),
            name: "box-1".to_owned(),
            provider: "acme-cloud".to_owned(),
            provider_instance: "acme-1".to_owned(),
            host: "local".to_owned(),
            owner: "local".to_owned(),
            observed: "running".to_owned(),
            generation: Some(1),
            external_id: "ext-1".to_owned(),
            address: "10.20.30.40".to_owned(),
            raw: serde_json::json!({"machine": "acme-1/box-1"}),
        };

        // Without any view metadata, unknown provider stays UNKNOWN_MACHINE_USERNAME and SSH is bare.
        assert_eq!(
            provider_default_username_from_views(&machine, &[], &[]),
            None
        );
        assert_eq!(ops::ssh_destination(&machine, None), "10.20.30.40");
        assert_eq!(
            query::env_payload(&machine, None)["user"],
            serde_json::json!(UNKNOWN_MACHINE_USERNAME)
        );

        // From `providers` view row.
        let provider_rows = vec![serde_json::json!({
            "current": {
                "instance": "acme-1",
                "kind": "acme-cloud",
                "default_username": "builder",
            }
        })];
        let from_provider = provider_default_username_from_views(&machine, &provider_rows, &[]);
        assert_eq!(from_provider.as_deref(), Some("builder"));
        assert_eq!(
            ops::ssh_destination(&machine, from_provider.as_deref()),
            "builder@10.20.30.40"
        );
        assert_eq!(
            query::env_payload(&machine, from_provider.as_deref())["user"],
            serde_json::json!("builder")
        );
        assert_eq!(
            query::inspect_payload(&machine, from_provider.as_deref())["username"],
            serde_json::json!("builder")
        );

        // From `modules` view row (nested `provider.default_username`).
        let module_rows = vec![serde_json::json!({
            "current": {
                "id": "acme-bundle",
                "provider": {
                    "kind": "acme-cloud",
                    "default_username": "builder",
                }
            }
        })];
        let from_module = provider_default_username_from_views(&machine, &[], &module_rows);
        assert_eq!(from_module.as_deref(), Some("builder"));
        assert_eq!(
            ops::ssh_destination(&machine, from_module.as_deref()),
            "builder@10.20.30.40"
        );
        assert_eq!(
            query::env_payload(&machine, from_module.as_deref())["user"],
            serde_json::json!("builder")
        );
    }

    #[test]
    fn machine_command_accepts_expected_aliases() {
        let cmd = command();
        for argv in [
            vec!["machine", "start", "vm-1"],
            vec!["machine", "wake", "vm-1"],
            vec!["machine", "stop", "vm-1"],
            vec!["machine", "sleep", "vm-1"],
            vec!["machine", "rm", "vm-1"],
            vec!["machine", "delete", "vm-1"],
            vec!["machine", "destroy", "vm-1"],
            vec!["machine", "cp", "./a", "vm-1:/tmp/a", "--timeout", "1m30s"],
            vec!["machine", "wait", "vm-1", "--timeout", "45s"],
            vec![
                "machine",
                "exec",
                "vm-1",
                "--timeout",
                "2m",
                "--",
                "echo",
                "hi",
            ],
        ] {
            let parsed = cmd.clone().try_get_matches_from(argv);
            assert!(parsed.is_ok(), "failed to parse: {parsed:?}");
        }
    }
}

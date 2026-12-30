//! Admin, daemon, devices, seat, MCP, skills, config, dashboard, secrets, ingress, pool, and VPN commands.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod agent_setup;
mod agent_setup_mcp;
mod broker_cmd;
mod bundle_cmd;
mod config_cmd;
mod daemon_cmd;
mod daemon_maint;
mod daemon_units;
mod dashboard_cmd;
mod devices_cmd;
mod helpers;
mod host_cmd;
mod ingress_cmd;
mod ingress_validate;
mod mcp_cmd;
mod mcp_names;
mod mcp_relay;
mod net_cmd;
mod operation_cmd;
mod operation_extra;
mod qrterm;
mod seat_cmd;
mod secrets_cmd;
mod skills_cmd;
mod skills_install;
mod vpn_multi;
mod vpn_status;

use clap::{ArgMatches, Command};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::CliResult;

pub use mcp_names::{
    decode_safe_tool_name, encode_safe_tool_name, needs_safe_tool_names, prepare_inbound_message,
    rewrite_tool_call_name, rewrite_tools_list_response, validate_mcp_profile,
    validate_tool_name_mode,
};
pub use net_cmd::{NETD_ROOT_SOCKET_DARWIN, NETD_ROOT_SOCKET_LINUX, netd_socket_candidates};
pub use qrterm::{Code as QrCode, Level as QrLevel};

/// Returns the visible plumbing command groups (`admin`, `network`).
pub fn plumbing_commands() -> Vec<Command> {
    vec![admin_command(), net_cmd::network_command()]
}

/// Returns hidden legacy top-level aliases for all administrative and plumbing commands.
pub fn legacy_commands() -> Vec<Command> {
    raw_legacy_commands()
        .into_iter()
        .map(|cmd| cmd.hide(true))
        .collect()
}

/// Returns non-updater `sw internal` subcommands owned by `cli-admin`.
pub fn internal_admin_subcommands() -> Vec<Command> {
    vec![
        host_cmd::internal_host_role_cmd(),
        skills_cmd::internal_names_generate_cmd(),
        skills_cmd::internal_skills_generate_cmd(),
    ]
}

fn admin_command() -> Command {
    let mut cmd = Command::new("admin")
        .about("Host, daemon, bundle, fleet, MCP, skills, claim, and plumbing administration")
        .subcommand_required(true)
        .arg_required_else_help(true);
    for sub in raw_legacy_commands() {
        cmd = cmd.subcommand(sub);
    }
    cmd
}

fn raw_legacy_commands() -> Vec<Command> {
    vec![
        config_cmd::command(),
        daemon_cmd::command(),
        bundle_cmd::command(),
        host_cmd::command(),
        devices_cmd::command(),
        seat_cmd::command(),
        mcp_cmd::command(),
        skills_cmd::command(),
        operation_cmd::operation_command(),
        operation_cmd::generations_command(),
        operation_cmd::ownership_command(),
        operation_cmd::claim_command(),
        operation_cmd::view_command(),
        dashboard_cmd::command(),
        broker_cmd::access_command(),
        broker_cmd::accounts_command(),
        broker_cmd::aws_command(),
        broker_cmd::auth_command(),
        broker_cmd::secrets_command(),
        net_cmd::ingress_command(),
        net_cmd::pool_command(),
        net_cmd::vpn_command(),
        net_cmd::gateway_command(),
        net_cmd::pipelines_command(),
        net_cmd::agent_command(),
        net_cmd::uninstall_command(),
    ]
}

/// Dispatches `admin <sub>`, `network <sub>`, `internal <admin-sub>`, or any legacy top-level
/// command owned by this crate. Returns `Ok(true)` if handled, `Ok(false)` otherwise.
pub fn dispatch(ctx: &mut CliCtx<'_>, cmd_name: &str, matches: &ArgMatches) -> CliResult<bool> {
    if cmd_name == "admin" {
        if let Some((sub_name, sub_matches)) = matches.subcommand() {
            return dispatch_leaf(ctx, sub_name, sub_matches);
        }
        return Ok(false);
    }
    if cmd_name == "internal" {
        return match matches.subcommand() {
            Some(("host-role", sub)) => {
                host_cmd::dispatch_internal_host_role(ctx, sub)?;
                Ok(true)
            }
            Some(("names-generate", sub)) => {
                skills_cmd::dispatch_internal_names(ctx, sub)?;
                Ok(true)
            }
            Some(("skills-generate", sub)) => {
                skills_cmd::dispatch_internal_skills(ctx, sub)?;
                Ok(true)
            }
            _ => Ok(false),
        };
    }
    if cmd_name == "network" {
        net_cmd::dispatch_network(ctx, matches)?;
        return Ok(true);
    }
    dispatch_leaf(ctx, cmd_name, matches)
}

fn dispatch_leaf(ctx: &mut CliCtx<'_>, cmd_name: &str, matches: &ArgMatches) -> CliResult<bool> {
    match cmd_name {
        "config" => config_cmd::dispatch(ctx, matches)?,
        "daemon" => daemon_cmd::dispatch(ctx, matches)?,
        "bundle" => bundle_cmd::dispatch(ctx, matches)?,
        "host" => host_cmd::dispatch(ctx, matches)?,
        "devices" => devices_cmd::dispatch(ctx, matches)?,
        "seat" => seat_cmd::dispatch(ctx, matches)?,
        "mcp" => mcp_cmd::dispatch(ctx, matches)?,
        "skills" => skills_cmd::dispatch(ctx, matches)?,
        "operation" => operation_cmd::dispatch_operation(ctx, matches)?,
        "generations" => operation_cmd::dispatch_generations(ctx, matches)?,
        "ownership" => operation_cmd::dispatch_ownership(ctx, matches)?,
        "claim" => operation_cmd::dispatch_claim(ctx, matches)?,
        "view" => operation_cmd::dispatch_view(ctx, matches)?,
        "dashboard" => dashboard_cmd::dispatch(ctx, matches)?,
        "access" => broker_cmd::dispatch_access(ctx, matches)?,
        "accounts" => broker_cmd::dispatch_accounts(ctx, matches)?,
        "aws" => broker_cmd::dispatch_aws(ctx, matches)?,
        "auth" => broker_cmd::dispatch_auth(ctx, matches)?,
        "secrets" => broker_cmd::dispatch_secrets(ctx, matches)?,
        "ingress" => net_cmd::dispatch_ingress(ctx, matches)?,
        "pool" => net_cmd::dispatch_pool(ctx, matches)?,
        "vpn" => net_cmd::dispatch_vpn(ctx, matches)?,
        "gateway" => net_cmd::dispatch_gateway(ctx, matches)?,
        "pipelines" => net_cmd::dispatch_pipelines(ctx, matches)?,
        "agent" => net_cmd::dispatch_agent(ctx, matches)?,
        "uninstall" => net_cmd::dispatch_uninstall(ctx, matches)?,
        _ => return Ok(false),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use serde_json::{Value, json};
    use sw_client_cli_core::context::{CliIo, DaemonPaths, GlobalOptions};
    use sw_client_cli_core::output::Format;
    use sw_client_cli_core::process::ExecRunner;
    use sw_client_cli_core::role::Role;

    use super::*;

    fn run_cmd(cfg_path: &std::path::Path, args: &[&str]) -> (CliResult<bool>, String, String) {
        let root = Command::new("sw")
            .subcommands(plumbing_commands())
            .subcommands(legacy_commands());
        let matches = root.try_get_matches_from(args).expect("parse args");
        let (sub_name, sub_matches) = matches.subcommand().expect("subcommand");

        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                config_path: Some(cfg_path.to_path_buf()),
                output: "json".to_owned(),
                format: Format::Json,
                role: Role::Host,
                ..GlobalOptions::default()
            },
            daemon: DaemonPaths::from_env(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let res = dispatch(&mut ctx, sub_name, sub_matches);
        (
            res,
            String::from_utf8(stdout).expect("utf8"),
            String::from_utf8(stderr).expect("utf8"),
        )
    }

    #[test]
    fn config_validate_and_explain_match_smoke_test() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("fixture.yaml");
        std::fs::write(&cfg, "ports:\n  frontend: 30201\n").expect("write");

        let (res, out, _) = run_cmd(&cfg, &["sw", "config", "validate"]);
        assert!(res.expect("handled"));
        let valid: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(valid["valid"], true);
        let files = valid["files"].as_array().expect("files");
        assert!(
            files
                .iter()
                .any(|f| f.as_str() == Some(cfg.to_str().expect("str")))
        );

        let (res, out, _) = run_cmd(&cfg, &["sw", "config", "explain", "ports.frontend"]);
        assert!(res.expect("handled"));
        let setting: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(setting["value"], 30201);

        std::fs::write(&cfg, "smoke_unknown_key: true\n").expect("write invalid");
        let (res, out, _) = run_cmd(&cfg, &["sw", "config", "validate"]);
        let err = res.expect_err("unknown key must fail");
        assert!(
            format!("{out}{err}").contains("smoke_unknown_key"),
            "missing unknown key in {out} / {err}"
        );
    }

    #[test]
    fn mcp_tool_name_modes_and_auto_detection() {
        assert_eq!(validate_tool_name_mode("auto").expect("auto"), "auto");
        assert_eq!(validate_tool_name_mode("dots").expect("dots"), "dots");
        assert_eq!(validate_tool_name_mode("safe").expect("safe"), "safe");
        let bad = validate_tool_name_mode("bogus").expect_err("invalid mode");
        assert_eq!(bad.code, "SW_MCP_TOOL_NAMES");

        assert!(needs_safe_tool_names("Antigravity IDE"));
        assert!(needs_safe_tool_names("gemini-cli"));
        assert!(!needs_safe_tool_names("claude-code"));

        let safe_name = encode_safe_tool_name("workspace.read.v1");
        assert_eq!(safe_name, "workspace__read__v1");
        assert_eq!(decode_safe_tool_name(&safe_name), "workspace.read.v1");

        let safe_flag = AtomicBool::new(false);
        let init = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"Gemini CLI"}}}"#;
        let (_, is_list) = prepare_inbound_message(init, "auto", &safe_flag);
        assert!(!is_list);
        assert!(safe_flag.load(std::sync::atomic::Ordering::Acquire));

        let call = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"workspace__read__v1","arguments":{}}}"#;
        let (rewritten, _) = prepare_inbound_message(call, "auto", &safe_flag);
        let call_val: Value = serde_json::from_slice(&rewritten).expect("json");
        assert_eq!(call_val["params"]["name"], "workspace.read.v1");

        let list_resp =
            br#"{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"workspace.read.v1"}]}}"#;
        let encoded = rewrite_tools_list_response(list_resp, encode_safe_tool_name);
        let resp_val: Value = serde_json::from_slice(&encoded).expect("json");
        assert_eq!(
            resp_val["result"]["tools"][0]["name"],
            "workspace__read__v1"
        );

        // In explicit "dots" mode, "__" is not rewritten.
        let dots_flag = AtomicBool::new(false);
        let (unchanged, _) = prepare_inbound_message(call, "dots", &dots_flag);
        let unchanged_val: Value = serde_json::from_slice(&unchanged).expect("json");
        assert_eq!(unchanged_val["params"]["name"], "workspace__read__v1");
    }

    #[test]
    fn skills_generate_and_names_delegate_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg_path = dir.path().join("registry.json");
        let skills_out = dir.path().join("skills");
        let names_root = dir.path().join("names");
        let reg_json = json!({
            "registry": 1,
            "rows": [
                {
                    "capability": "claims.assert.v1",
                    "effect": "idempotent_write",
                    "summary": "Assert a claim.",
                    "selection": { "use_when": "Assert facts." },
                    "schema": { "type": "object", "properties": { "subject": { "type": "string" } } }
                }
            ]
        });
        std::fs::write(&reg_path, serde_json::to_vec(&reg_json).expect("json")).expect("write");

        let cfg_dummy = dir.path().join("cfg.toml");
        let (res, _, _) = run_cmd(
            &cfg_dummy,
            &[
                "sw",
                "admin",
                "skills",
                "generate",
                "--registry",
                reg_path.to_str().expect("str"),
                "--dir",
                skills_out.to_str().expect("str"),
            ],
        );
        assert!(res.expect("handled"));
        assert!(skills_out.join("sw-claims/SKILL.md").is_file());

        let (res, _, _) = run_cmd(
            &cfg_dummy,
            &[
                "sw",
                "admin",
                "skills",
                "names",
                "--registry",
                reg_path.to_str().expect("str"),
                "--root",
                names_root.to_str().expect("str"),
            ],
        );
        assert!(res.expect("handled"));
        assert!(names_root.join("core/names/src/generated.rs").is_file());
    }

    #[test]
    fn qrterm_encodes_and_renders_half_blocks() {
        let code = QrCode::encode("sw://pair?token=abc123", QrLevel::Low).expect("encode");
        assert!(code.size >= 21);
        assert!(code.dark(0, 0));
        let rendered = code.half_blocks(2, false);
        assert!(rendered.contains('█') || rendered.contains('▀') || rendered.contains('▄'));
    }

    #[test]
    fn vpn_preserves_canonical_netd_socket_paths() {
        assert_eq!(
            NETD_ROOT_SOCKET_DARWIN,
            "/var/run/somewhere/netd/control.sock"
        );
        assert_eq!(NETD_ROOT_SOCKET_LINUX, "/run/somewhere/netd/control.sock");
        let darwin = netd_socket_candidates("darwin", Some("/Users/dev"));
        assert_eq!(darwin[0], std::path::PathBuf::from(NETD_ROOT_SOCKET_DARWIN));
        let linux = netd_socket_candidates("linux", Some("/home/dev"));
        assert_eq!(linux[0], std::path::PathBuf::from(NETD_ROOT_SOCKET_LINUX));
    }

    #[tokio::test]
    async fn dashboard_router_serves_health_and_demo_fleet() {
        let app =
            dashboard_cmd::build_router(true, "0.2.0-test".to_owned(), DaemonPaths::from_env());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let get_body = |path: &str| {
            let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            async move {
                let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
                let mut written = 0usize;
                while written < req.len() {
                    stream.writable().await.expect("writable");
                    match stream.try_write(&req.as_bytes()[written..]) {
                        Ok(n) => written += n,
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(e) => panic!("write error: {e}"),
                    }
                }
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    stream.readable().await.expect("readable");
                    match stream.try_read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(e) => panic!("read error: {e}"),
                    }
                }
                let text = String::from_utf8(buf).expect("utf8");
                let (head, body) = text.split_once("\r\n\r\n").expect("http split");
                (head.to_owned(), body.to_owned())
            }
        };

        let (index_head, index_body) = get_body("/").await;
        assert!(
            index_head.contains("200 OK"),
            "unexpected status: {index_head}"
        );
        assert!(
            index_body.contains("<title>Somewhere</title>"),
            "dashboard root must serve clients/web/page.html"
        );
        assert!(
            !index_body.contains("{{.Title}}") && !index_body.contains("{{range"),
            "dashboard root must not contain unrendered Go template markers"
        );

        let (head, body) = get_body("/healthz").await;
        assert!(head.contains("200 OK"), "unexpected status: {head}");
        let val: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(val["status"], "ok");
        assert_eq!(val["demo"], true);
        assert_eq!(val["version"], "0.2.0-test");

        let (fleet_head, fleet_body) = get_body("/api/fleet").await;
        assert!(
            fleet_head.contains("200 OK"),
            "unexpected status: {fleet_head}"
        );
        let fleet_val: Value = serde_json::from_str(&fleet_body).expect("json");
        assert_eq!(fleet_val["source"], "demo");

        tasks.abort_all();
    }
}

//! Multi-VPN subcommands (`vpn list`, `vpn default`/`switch`, `vpn multi-start`).

use std::io::{self, Read as _, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Arg, ArgMatches, Command};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::{Format, encode};
use sw_client_cli_core::process::{CommandSpec, look_path};
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{flag_bool, observe_view, opt_str, refresh_arg, submit_and_emit, write_line};

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HDR: usize = 64 * 1024;
const MAX_GET: usize = 1024 * 1024;
const MAX_CTL: usize = 64 * 1024;
const MAX_ERR: usize = 4096;
const MULTI_HINT: &str = "Start the multi-VPN daemon with sw vpn multi-start.";

fn is_false(v: &bool) -> bool {
    !*v
}

/// Decodes one `kind: "profile:<id>"` row from `swd`'s `vpn` View or `--multi-socket`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VpnProfileRow {
    pub id: String,
    #[serde(default)]
    pub driver: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub placement: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub routing_mode: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub default: bool,
    #[serde(default)]
    pub state: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub switched_off: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub synthetic_prefix: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub socks_addr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub http_addr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mfa_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub otp_binding: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password_binding: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub problem: String,
}

fn multi_socket_arg(help: &'static str) -> Arg {
    Arg::new("multi-socket")
        .long("multi-socket")
        .value_name("PATH")
        .help(help)
}

pub(crate) fn list_command() -> Command {
    Command::new("list")
        .alias("ls")
        .about("List all configured VPN profiles and their live states")
        .arg(refresh_arg())
        .arg(multi_socket_arg(
            "Read directly from a sw-vpnd multi control socket",
        ))
}

pub(crate) fn default_command() -> Command {
    Command::new("default")
        .alias("switch")
        .about("Switch the default fallback VPN profile")
        .arg(Arg::new("name").required(true))
        .arg(multi_socket_arg(
            "Control socket for sw-vpnd multi (direct fallback)",
        ))
}

pub(crate) fn multi_start_command() -> Command {
    Command::new("multi-start")
        .about("Run the simultaneous userspace multi-VPN daemon (sw-netd)")
        .arg(Arg::new("vpn-config").long("vpn-config").value_name("PATH"))
        .arg(Arg::new("socket").long("socket").value_name("PATH"))
        .arg(Arg::new("http-proxy").long("http-proxy").value_name("ADDR"))
        .arg(
            Arg::new("socks-proxy")
                .long("socks-proxy")
                .value_name("ADDR"),
        )
}

pub(crate) fn dispatch_list(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let profiles = match opt_str(sub, "multi-socket").filter(|s| !s.is_empty()) {
        Some(sock) => fetch_multi_vpn_profiles(Path::new(sock))?,
        None => vpn_profiles_from_view(ctx, flag_bool(sub, "refresh"))?,
    };
    if ctx.opts.format.is_structured() {
        return encode(ctx.io.stdout, ctx.opts.format, &profiles);
    }
    render_vpn_profile_table(ctx.io.stdout, ctx.opts.no_color, &profiles)
}

pub(crate) fn dispatch_default(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let name = opt_str(sub, "name").unwrap_or_default().trim();
    if let Some(sock) = opt_str(sub, "multi-socket").filter(|s| !s.is_empty()) {
        let res = post_multi_vpn_control(Path::new(sock), "switch-default", name)?;
        if ctx.opts.format.is_structured() {
            return encode(ctx.io.stdout, ctx.opts.format, &res);
        }
        return write_line(ctx.io.stdout, &format!("Default VPN switched to {name}."));
    }
    submit_and_emit(
        ctx,
        sw_names::VPN_PROFILE_SWITCH_DEFAULT_V1,
        &json!({ "id": name }),
        None,
        false,
    )?;
    if !ctx.opts.format.is_structured() && ctx.opts.format != Format::Quiet {
        write_line(ctx.io.stdout, &format!("Default VPN switched to {name}."))?;
    }
    Ok(())
}

pub(crate) fn dispatch_multi_start(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let netd = find_netd()?;
    let mut args = vec!["serve".to_owned(), "--compat-vpnd".to_owned()];
    for (flag, netd_flag) in [
        ("vpn-config", "--vpns-config"),
        ("socket", "--compat-socket"),
        ("http-proxy", "--http-proxy"),
        ("socks-proxy", "--socks-proxy"),
    ] {
        if let Some(val) = opt_str(sub, flag).filter(|s| !s.is_empty()) {
            args.extend([netd_flag.to_owned(), val.to_owned()]);
        }
    }
    let spec = CommandSpec::new(netd.display().to_string()).args(args);
    let code = ctx.runner.run_interactive(&spec)?;
    if code != 0 {
        return Err(CliError::new(
            "SW_NETD_FAILED",
            format!("sw-netd exited with status {code}"),
        )
        .with_exit_code(code));
    }
    Ok(())
}

fn find_netd() -> CliResult<PathBuf> {
    if let Some(sibling) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("sw-netd")))
        .filter(|p| p.is_file())
    {
        return Ok(sibling);
    }
    look_path("sw-netd").ok_or_else(|| {
        CliError::new(
            "SW_NETD_NOT_FOUND",
            "sw-netd not found beside sw or on PATH",
        )
        .with_hint("Install sw-netd alongside sw or ensure it is on PATH.")
    })
}

fn vpn_profiles_from_view(ctx: &CliCtx<'_>, refresh: bool) -> CliResult<Vec<VpnProfileRow>> {
    let doc = observe_view(ctx, "vpn", refresh, &[])?;
    let mut out = Vec::new();
    for row in &doc.rows {
        let entry = row.get("current").unwrap_or(row);
        let Some(kind) = entry.get("kind").and_then(Value::as_str) else {
            continue;
        };
        if !kind.starts_with("profile:") {
            continue;
        }
        let Some(prof_val) = entry.get("profile") else {
            continue;
        };
        let prof: VpnProfileRow = serde_json::from_value(prof_val.clone())
            .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", format!("decode {kind}: {e}")))?;
        out.push(prof);
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

fn non_empty<'a>(s: &'a str, fallback: &'a str) -> &'a str {
    if s.is_empty() { fallback } else { s }
}

pub(crate) fn render_vpn_profile_table(
    out: &mut dyn Write,
    no_color: bool,
    profiles: &[VpnProfileRow],
) -> CliResult<()> {
    if profiles.is_empty() {
        return write_line(out, "No VPN profiles configured.");
    }
    let headers = [
        "NAME",
        "DRIVER",
        "ROUTING",
        "PLACEMENT",
        "STATE",
        "AUTH",
        "DOMAINS",
        "PROXY",
    ];
    let mut table = HumanTable::new(no_color, headers);
    for p in profiles {
        let name = if p.default {
            format!("{}*", p.id)
        } else {
            p.id.clone()
        };
        let auth = match (!p.otp_binding.is_empty(), !p.password_binding.is_empty()) {
            (true, true) => format!("otp:{},pw:{}", p.otp_binding, p.password_binding),
            (true, false) => format!("otp:{}", p.otp_binding),
            (false, true) => format!("pw:{}", p.password_binding),
            (false, false) if !p.mfa_mode.is_empty() && p.mfa_mode != "auto" => p.mfa_mode.clone(),
            _ => "-".to_owned(),
        };
        let proxy = match (!p.socks_addr.is_empty(), !p.http_addr.is_empty()) {
            (true, true) => format!("socks:{} http:{}", p.socks_addr, p.http_addr),
            (true, false) => format!("socks:{}", p.socks_addr),
            (false, true) => format!("http:{}", p.http_addr),
            _ => "-".to_owned(),
        };
        let domains = if p.domains.is_empty() {
            "-".to_owned()
        } else {
            p.domains.join(",")
        };
        table.add_row([
            name,
            p.driver.clone(),
            non_empty(&p.routing_mode, "split_gateway").to_owned(),
            non_empty(&p.placement, "userspace").to_owned(),
            non_empty(&p.state, "configured").to_owned(),
            auth,
            domains,
            proxy,
        ]);
    }
    table
        .render(out)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

fn normalize_netd_profile_state(state: &str) -> &str {
    match state {
        "needs_auth" => "needs_code",
        "reconnecting" => "connecting",
        "disconnected_guarded" => "disconnected",
        other => other,
    }
}

fn fetch_multi_vpn_profiles(socket_path: &Path) -> CliResult<Vec<VpnProfileRow>> {
    let (status, body) =
        unix_http_request(socket_path, "GET", "/v1/vpns", None, MAX_GET).map_err(|e| {
            CliError::new(
                "SW_VPN_MULTI_UNREACHABLE",
                format!("cannot reach VPN daemon at {}: {e}", socket_path.display()),
            )
            .with_hint(MULTI_HINT)
        })?;
    if status == 404 {
        return fetch_netd_status_profiles(socket_path);
    }
    if status != 200 {
        return Err(CliError::new(
            "SW_VPN_MULTI_FAILED",
            format!("GET /v1/vpns returned {status}: {}", error_snippet(&body)),
        ));
    }
    #[derive(Deserialize)]
    struct Payload {
        #[serde(default)]
        vpns: Vec<VpnProfileRow>,
    }
    serde_json::from_slice::<Payload>(&body)
        .map(|p| p.vpns)
        .map_err(|e| CliError::new("SW_VPN_MULTI_FAILED", format!("decode /v1/vpns: {e}")))
}

fn fetch_netd_status_profiles(socket_path: &Path) -> CliResult<Vec<VpnProfileRow>> {
    let (status, body) = unix_http_request(socket_path, "GET", "/v1/status", None, MAX_GET)
        .map_err(|e| {
            CliError::new(
                "SW_VPN_MULTI_UNREACHABLE",
                format!("cannot reach sw-netd status endpoint: {e}"),
            )
        })?;
    if status != 200 {
        return Err(CliError::new(
            "SW_VPN_MULTI_FAILED",
            format!("GET /v1/status returned {status}: {}", error_snippet(&body)),
        ));
    }
    let val: Value = serde_json::from_slice(&body)
        .map_err(|e| CliError::new("SW_VPN_MULTI_FAILED", format!("decode /v1/status: {e}")))?;
    let str_at = |obj: Option<&Value>, k: &str| {
        obj.and_then(|v| v.get(k))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let strs_at = |obj: Option<&Value>, k: &str| -> Vec<String> {
        obj.and_then(|v| v.get(k))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|i| i.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let items = val
        .get("profiles")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    Ok(items
        .iter()
        .map(|p| {
            let meta = p.get("meta");
            let cfg = meta.and_then(|m| m.get("config"));
            let bool_cfg = |k: &str, d: bool| {
                cfg.and_then(|c| c.get(k))
                    .and_then(Value::as_bool)
                    .unwrap_or(d)
            };
            let raw_drv = str_at(meta, "driver");
            let code = str_at(p.get("error"), "code");
            let msg = str_at(p.get("error"), "message");
            let problem = match (code.is_empty(), msg.is_empty()) {
                (false, false) => format!("{code}: {msg}"),
                (true, false) => msg,
                _ => code,
            };
            VpnProfileRow {
                id: str_at(meta, "id"),
                driver: if raw_drv == "hostiface" {
                    "host-interface".to_owned()
                } else {
                    raw_drv
                },
                routing_mode: str_at(cfg, "compat_routing_mode"),
                default: bool_cfg("compat_default", false),
                state: normalize_netd_profile_state(&str_at(Some(p), "state")).to_owned(),
                enabled: bool_cfg("compat_enabled", true),
                domains: strs_at(meta, "domains"),
                routes: strs_at(meta, "routes"),
                socks_addr: str_at(cfg, "compat_socks_listen"),
                http_addr: str_at(cfg, "compat_http_listen"),
                mfa_mode: str_at(cfg, "mfa_mode"),
                problem,
                ..VpnProfileRow::default()
            }
        })
        .collect())
}

fn post_multi_vpn_control(socket_path: &Path, action: &str, vpn: &str) -> CliResult<Value> {
    let payload = serde_json::to_vec(&json!({ "action": action, "vpn": vpn }))
        .map_err(|e| CliError::new("SW_JSON_ENCODE", e.to_string()))?;
    let (status, body) =
        unix_http_request(socket_path, "POST", "/v1/control", Some(&payload), MAX_CTL).map_err(
            |e| {
                CliError::new(
                    "SW_VPN_MULTI_UNREACHABLE",
                    format!(
                        "cannot reach sw-vpnd multi at {}: {e}",
                        socket_path.display()
                    ),
                )
                .with_hint(MULTI_HINT)
            },
        )?;
    if status != 200 {
        return Err(CliError::new(
            "SW_VPN_MULTI_FAILED",
            format!(
                "multi-vpn {action} {vpn} failed ({status}): {}",
                error_snippet(&body)
            ),
        ));
    }
    serde_json::from_slice(&body)
        .map_err(|e| CliError::new("SW_VPN_MULTI_FAILED", format!("decode /v1/control: {e}")))
}

fn error_snippet(body: &[u8]) -> String {
    String::from_utf8_lossy(&body[..body.len().min(MAX_ERR)])
        .trim()
        .to_owned()
}

#[cfg(unix)]
fn unix_http_request(
    socket_path: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    max_body: usize,
) -> io::Result<(u16, Vec<u8>)> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let head = match body {
        Some(b) => format!(
            "{method} {path} HTTP/1.1\r\nHost: unix\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            b.len()
        ),
        None => format!("{method} {path} HTTP/1.1\r\nHost: unix\r\nConnection: close\r\n\r\n"),
    };
    stream.write_all(head.as_bytes())?;
    if let Some(b) = body {
        stream.write_all(b)?;
    }
    stream.flush()?;
    let mut raw = Vec::new();
    stream
        .take(MAX_HDR.saturating_add(max_body).saturating_add(1024) as u64)
        .read_to_end(&mut raw)?;
    parse_http_response(&raw, max_body)
}

#[cfg(not(unix))]
fn unix_http_request(
    _: &Path,
    _: &str,
    _: &str,
    _: Option<&[u8]>,
    _: usize,
) -> io::Result<(u16, Vec<u8>)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Unix sockets are not supported on this platform",
    ))
}

fn parse_http_response(raw: &[u8], max_body: usize) -> io::Result<(u16, Vec<u8>)> {
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_owned());
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| invalid("incomplete HTTP response"))?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|e| invalid(&e.to_string()))?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid("invalid HTTP status line"))?;
    let (mut chunked, mut content_len) = (false, None);
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }
    let body = &raw[end + 4..];
    if chunked {
        return Ok((status, decode_chunked(body, max_body)?));
    }
    if let Some(len) = content_len {
        let take = len.min(max_body);
        if body.len() < take {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP body",
            ));
        }
        return Ok((status, body[..take].to_vec()));
    }
    Ok((status, body[..body.len().min(max_body)].to_vec()))
}

fn decode_chunked(mut data: &[u8], max_body: usize) -> io::Result<Vec<u8>> {
    let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_owned());
    let mut out = Vec::new();
    loop {
        let pos = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| invalid("truncated chunk header"))?;
        let line = std::str::from_utf8(&data[..pos]).map_err(|e| invalid(&e.to_string()))?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or_default().trim(), 16)
            .map_err(|e| invalid(&e.to_string()))?;
        data = &data[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > max_body {
            return Err(invalid("chunked response exceeds limit"));
        }
        if data.len() < size + 2 || &data[size..size + 2] != b"\r\n" {
            return Err(invalid("truncated chunk payload"));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    use sw_client_cli_core::context::{CliIo, DaemonPaths, GlobalOptions};
    use sw_client_cli_core::process::ExecRunner;
    use sw_client_cli_core::role::Role;

    use super::*;

    fn run_vpn_cli(format: Format, args: &[&str]) -> (CliResult<bool>, String) {
        let root = Command::new("sw").subcommand(crate::net_cmd::vpn_command());
        let matches = root.try_get_matches_from(args).expect("parse args");
        let (sub_name, sub_matches) = matches.subcommand().expect("subcommand");

        let mut stdin = io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                format,
                output: format.as_str().to_owned(),
                no_color: true,
                role: Role::Host,
                ..GlobalOptions::default()
            },
            daemon: DaemonPaths::from_env(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let res = crate::dispatch(&mut ctx, sub_name, sub_matches);
        (res, String::from_utf8(stdout).expect("utf8"))
    }

    fn read_http_req(stream: &mut std::os::unix::net::UnixStream) -> (String, String, Vec<u8>) {
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut line = String::new();
        reader.read_line(&mut line).expect("req line");
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_owned();
        let target = parts.next().unwrap_or_default().to_owned();
        let mut content_len = 0usize;
        loop {
            let mut hdr = String::new();
            reader.read_line(&mut hdr).expect("hdr");
            let trimmed = hdr.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).expect("read body");
        }
        (method, target, body)
    }

    fn write_http_resp(stream: &mut std::os::unix::net::UnixStream, status: &str, body: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(resp.as_bytes()).expect("write resp");
        stream.flush().expect("flush resp");
    }

    #[test]
    fn switch_default_and_list_against_multi_control_socket() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("multi.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        let default_id = Arc::new(Mutex::new("work".to_owned()));
        let default_srv = Arc::clone(&default_id);

        let srv = std::thread::spawn(move || {
            for conn in listener.incoming().take(3) {
                let mut stream = conn.expect("accept");
                let (method, target, body) = read_http_req(&mut stream);
                match (method.as_str(), target.as_str()) {
                    ("POST", "/v1/control") => {
                        let req: Value = serde_json::from_slice(&body).expect("control json");
                        assert_eq!(req["action"], "switch-default");
                        let vpn = req["vpn"].as_str().expect("vpn").to_owned();
                        *default_srv.lock().expect("lock") = vpn.clone();
                        write_http_resp(
                            &mut stream,
                            "200 OK",
                            &json!({ "ok": true, "default": vpn }).to_string(),
                        );
                    }
                    ("GET", "/v1/vpns") => {
                        let def = default_srv.lock().expect("lock").clone();
                        let vpns = json!({
                            "vpns": [
                                {
                                    "id": "work",
                                    "driver": "openvpn",
                                    "default": def == "work",
                                    "state": "connected",
                                    "domains": ["acme.example"]
                                },
                                {
                                    "id": "client-b",
                                    "driver": "wireguard",
                                    "default": def == "client-b",
                                    "state": "disconnected",
                                    "domains": ["corp.clientb.internal"],
                                    "socks_addr": "127.0.0.1:1082"
                                }
                            ]
                        });
                        write_http_resp(&mut stream, "200 OK", &vpns.to_string());
                    }
                    other => panic!("unexpected request: {other:?}"),
                }
            }
        });

        let sock_s = sock.to_str().expect("utf8 sock");
        let (res, out) = run_vpn_cli(
            Format::Table,
            &["sw", "vpn", "switch", "client-b", "--multi-socket", sock_s],
        );
        assert!(res.expect("switch ok"));
        assert_eq!(out, "Default VPN switched to client-b.\n");
        assert_eq!(*default_id.lock().expect("lock"), "client-b");

        let (res, table_out) = run_vpn_cli(
            Format::Table,
            &["sw", "vpn", "list", "--multi-socket", sock_s],
        );
        assert!(res.expect("list table ok"));
        for want in [
            "NAME",
            "DRIVER",
            "ROUTING",
            "PLACEMENT",
            "STATE",
            "AUTH",
            "DOMAINS",
            "PROXY",
            "client-b*",
            "work",
            "socks:127.0.0.1:1082",
        ] {
            assert!(
                table_out.contains(want),
                "missing {want:?} in:\n{table_out}"
            );
        }

        let (res, json_out) = run_vpn_cli(
            Format::Json,
            &["sw", "vpn", "list", "--multi-socket", sock_s],
        );
        assert!(res.expect("list json ok"));
        let decoded: Vec<VpnProfileRow> = serde_json::from_str(&json_out).expect("json array");
        assert_eq!(decoded.len(), 2);
        assert!(decoded[1].default);
        assert_eq!(decoded[1].id, "client-b");

        srv.join().expect("join server");
    }

    #[test]
    fn list_falls_back_to_netd_status_on_404_and_normalizes_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("netd.sock");
        let listener = UnixListener::bind(&sock).expect("bind");

        let srv = std::thread::spawn(move || {
            for conn in listener.incoming().take(2) {
                let mut stream = conn.expect("accept");
                let (method, target, _) = read_http_req(&mut stream);
                match (method.as_str(), target.as_str()) {
                    ("GET", "/v1/vpns") => {
                        write_http_resp(&mut stream, "404 Not Found", "not found");
                    }
                    ("GET", "/v1/status") => {
                        let status = json!({
                            "profiles": [
                                {
                                    "meta": {
                                        "id": "corp",
                                        "driver": "hostiface",
                                        "domains": ["corp.internal"],
                                        "config": {
                                            "compat_default": true,
                                            "compat_enabled": true,
                                            "compat_routing_mode": "proxy",
                                            "compat_http_listen": "127.0.0.1:8118",
                                            "mfa_mode": "totp"
                                        }
                                    },
                                    "state": "needs_auth",
                                    "error": { "code": "E_OTP", "message": "code required" }
                                },
                                {
                                    "meta": { "id": "lab", "driver": "wireguard" },
                                    "state": "reconnecting"
                                },
                                {
                                    "meta": { "id": "old", "driver": "openvpn" },
                                    "state": "disconnected_guarded"
                                }
                            ]
                        });
                        let body = status.to_string();
                        let chunked = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                            body.len()
                        );
                        stream.write_all(chunked.as_bytes()).expect("write chunked");
                        stream.flush().expect("flush chunked");
                    }
                    other => panic!("unexpected request: {other:?}"),
                }
            }
        });

        let sock_s = sock.to_str().expect("utf8 sock");
        let (res, json_out) =
            run_vpn_cli(Format::Json, &["sw", "vpn", "ls", "--multi-socket", sock_s]);
        assert!(res.expect("ls json ok"));
        let decoded: Vec<VpnProfileRow> = serde_json::from_str(&json_out).expect("json array");
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0].id, "corp");
        assert_eq!(decoded[0].driver, "host-interface");
        assert_eq!(decoded[0].state, "needs_code");
        assert!(decoded[0].default);
        assert_eq!(decoded[0].http_addr, "127.0.0.1:8118");
        assert_eq!(decoded[0].routing_mode, "proxy");
        assert_eq!(decoded[0].mfa_mode, "totp");
        assert_eq!(decoded[0].problem, "E_OTP: code required");
        assert_eq!(decoded[1].state, "connecting");
        assert_eq!(decoded[2].state, "disconnected");

        srv.join().expect("join server");
    }

    #[test]
    fn multi_start_has_no_legacy_vpnd_flag_and_table_empty_message() {
        let cmd = multi_start_command();
        assert!(cmd.get_arguments().all(|a| a.get_id() != "legacy-vpnd"));

        let mut out = Vec::new();
        render_vpn_profile_table(&mut out, true, &[]).expect("empty table");
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            "No VPN profiles configured.\n"
        );
    }

    #[test]
    fn multi_socket_errors_return_coded_refusals() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.sock");
        let err = fetch_multi_vpn_profiles(&missing).expect_err("missing sock");
        assert_eq!(err.code, "SW_VPN_MULTI_UNREACHABLE");
        assert!(err.hint.is_some());
    }
}

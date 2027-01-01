//! `mobile cdp`: start Chrome DevTools on a bound Android emulator and forward it to loopback.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::Value;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::exec_output_of;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::Format;
use sw_client_core::{HostClock as _, SystemClock};
use sw_intent_types::machines::MachineExec;

use crate::helpers::{
    ResolvedMachine, open_daemon, resolve_machine, submit_intent_cmd, submit_typed_cmd, write_line,
    write_structured,
};
use crate::mobile::probe::MOBILE_HELPER;
use crate::mobile::{MobileSession, load_mobile_manifest, resolve_mobile_context};

pub(crate) const CDP_GUEST_PORT: u16 = 9222;
const CDP_VERIFY_TIMEOUT: Duration = Duration::from_secs(5);
const CDP_HELPER_TIMEOUT: Duration = Duration::from_secs(120);
const CDP_MAX_RESPONSE_BYTES: usize = 64 * 1024;

pub(crate) fn cdp_command() -> Command {
    Command::new("cdp")
        .about("Start Chrome DevTools on a bound Android emulator and forward it to loopback")
        .arg(Arg::new("target").long("target"))
        .arg(
            Arg::new("port")
                .long("port")
                .value_parser(clap::value_parser!(u16))
                .default_value("9222")
                .help("Local loopback port to bind for the forwarded DevTools endpoint"),
        )
        .arg(
            Arg::new("stop")
                .long("stop")
                .action(ArgAction::SetTrue)
                .help("Stop the emulator Chrome DevTools forwarding instead of starting it"),
        )
}

fn bound_session(ctx: &CliCtx<'_>, target: Option<&str>) -> CliResult<MobileSession> {
    let (root, state_file) = resolve_mobile_context(ctx)?;
    let manifest = load_mobile_manifest(&state_file, &root)?;
    let matches: Vec<MobileSession> = manifest
        .sessions
        .into_iter()
        .filter(|s| s.platform == "android" && target.is_none_or(|t| s.target == t))
        .collect();
    if matches.len() != 1 {
        return Err(CliError::new(
            "SW_MOBILE_UNBOUND",
            "select a single bound Android sandbox with --target",
        ));
    }
    matches.into_iter().next().ok_or_else(|| {
        CliError::new(
            "SW_MOBILE_UNBOUND",
            "select a single bound Android sandbox with --target",
        )
    })
}

fn resolve_bound_machine(ctx: &CliCtx<'_>, session: &MobileSession) -> CliResult<ResolvedMachine> {
    let client = open_daemon(ctx)?;
    let target = if session.target.contains('/') || session.provider.trim().is_empty() {
        session.target.clone()
    } else {
        format!("{}/{}", session.provider, session.target)
    };
    resolve_machine(&client, &target, None)
}

fn run_emulator_helper(
    ctx: &mut CliCtx<'_>,
    machine: &ResolvedMachine,
    helper_args: &[&str],
) -> CliResult<Value> {
    let mut argv = Vec::with_capacity(helper_args.len() + 1);
    argv.push(MOBILE_HELPER.to_owned());
    argv.extend(helper_args.iter().map(|arg| (*arg).to_owned()));
    let exec = MachineExec {
        machine: machine.machine.clone(),
        instance: machine.instance(),
        argv,
        timeout_seconds: Some(CDP_HELPER_TIMEOUT.as_secs()),
        ..MachineExec::default()
    };
    let op = submit_typed_cmd(ctx, &exec, None, false, Some(CDP_HELPER_TIMEOUT))?;
    let output = exec_output_of(&op)?;
    let status = output.exit_code.unwrap_or(0);
    if status != 0 {
        let detail = output.stderr.trim();
        return Err(CliError::new(
            "SW_MOBILE_CDP",
            if detail.is_empty() {
                format!(
                    "{} failed on {} (exit {status})",
                    helper_args.join(" "),
                    machine.machine
                )
            } else {
                format!(
                    "{} failed on {} (exit {status}): {detail}",
                    helper_args.join(" "),
                    machine.machine
                )
            },
        ));
    }
    serde_json::from_str(&output.stdout).map_err(|e| {
        CliError::new(
            "SW_MOBILE_GUEST",
            format!(
                "invalid {} report on {}: {e}",
                helper_args.join(" "),
                machine.machine
            ),
        )
    })
}

fn cdp_unreachable(port: u16, detail: &str) -> CliError {
    CliError::new(
        "SW_MOBILE_CDP_UNREACHABLE",
        format!("Chrome DevTools endpoint 127.0.0.1:{port}/json/version is unreachable: {detail}"),
    )
    .with_hint("Confirm the emulator is booted, Chrome is running, and the port forward is active.")
}

/// Performs a bounded HTTP GET to `/json/version` on the forwarded loopback port,
/// retrying brief startup refusal and enforcing one overall deadline across connect/write/read.
pub(crate) fn verify_cdp_version(port: u16, timeout: Duration) -> CliResult<Value> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let timeout_ms = i64::try_from(timeout.as_millis()).unwrap_or(i64::MAX);
    let deadline_ms = SystemClock.now_ms().saturating_add(timeout_ms);
    let remaining = || -> Option<Duration> {
        let left = deadline_ms.saturating_sub(SystemClock.now_ms());
        u64::try_from(left)
            .ok()
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
    };
    let mut stream = loop {
        let Some(left) = remaining() else {
            return Err(cdp_unreachable(port, "timed out waiting for /json/version"));
        };
        match TcpStream::connect_timeout(&addr, left) {
            Ok(s) => break s,
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                let sleep_ms = u64::try_from(left.as_millis()).unwrap_or(50).min(50);
                if sleep_ms == 0 {
                    return Err(cdp_unreachable(port, &e.to_string()));
                }
                SystemClock.sleep_ms(sleep_ms);
            }
            Err(e) => return Err(cdp_unreachable(port, &e.to_string())),
        }
    };
    let Some(left) = remaining() else {
        return Err(cdp_unreachable(port, "timed out waiting for /json/version"));
    };
    stream
        .set_write_timeout(Some(left))
        .map_err(|e| cdp_unreachable(port, &e.to_string()))?;
    let request = format!(
        "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| cdp_unreachable(port, &e.to_string()))?;
    stream
        .flush()
        .map_err(|e| cdp_unreachable(port, &e.to_string()))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let Some(left) = remaining() else {
            return Err(cdp_unreachable(port, "timed out waiting for /json/version"));
        };
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| cdp_unreachable(port, &e.to_string()))?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= CDP_MAX_RESPONSE_BYTES {
                    break;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(cdp_unreachable(port, "timed out waiting for /json/version"));
            }
            Err(e) => return Err(cdp_unreachable(port, &e.to_string())),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| {
        CliError::new(
            "SW_MOBILE_CDP_UNREACHABLE",
            format!("127.0.0.1:{port}/json/version returned an incomplete HTTP response"),
        )
    })?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(CliError::new(
            "SW_MOBILE_CDP_UNREACHABLE",
            format!("127.0.0.1:{port}/json/version returned HTTP {status}"),
        ));
    }
    let value: Value = serde_json::from_str(body.trim()).map_err(|e| {
        CliError::new(
            "SW_MOBILE_CDP_PROTOCOL",
            format!("127.0.0.1:{port}/json/version returned invalid JSON: {e}"),
        )
    })?;
    let has_cdp_identity = value.as_object().is_some_and(|obj| {
        obj.get("webSocketDebuggerUrl")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
            || obj
                .get("Browser")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
    });
    if !has_cdp_identity {
        return Err(CliError::new(
            "SW_MOBILE_CDP_PROTOCOL",
            format!(
                "127.0.0.1:{port}/json/version did not identify a Chrome DevTools target (missing Browser/webSocketDebuggerUrl)"
            ),
        ));
    }
    Ok(value)
}

fn emit(ctx: &mut CliCtx<'_>, payload: &Value, human: String) -> CliResult<()> {
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, payload);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    write_line(&mut *ctx.io.stdout, human)
}

pub(crate) fn cmd_cdp(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub.get_one::<String>("target").map(String::as_str);
    let port = sub
        .get_one::<u16>("port")
        .copied()
        .unwrap_or(CDP_GUEST_PORT);
    if port == 0 {
        return Err(CliError::new(
            "SW_USAGE",
            "expected a decimal TCP port between 1 and 65535",
        ));
    }
    let stop = sub.get_flag("stop");
    let session = bound_session(ctx, target)?;
    let machine = resolve_bound_machine(ctx, &session)?;

    if stop {
        let stopped = run_emulator_helper(
            ctx,
            &machine,
            &["chrome-cdp-stop", &CDP_GUEST_PORT.to_string()],
        )?;
        let mut payload = serde_json::Map::new();
        payload.insert("action".to_owned(), Value::String("cdp-stop".to_owned()));
        payload.insert("target".to_owned(), Value::String(session.target.clone()));
        payload.insert("machine".to_owned(), Value::String(machine.machine.clone()));
        payload.insert("result".to_owned(), stopped.clone());
        let payload = Value::Object(payload);
        let status = stopped
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("removed");
        return emit(
            ctx,
            &payload,
            format!(
                "action=cdp-stop target={} machine={} status={status}",
                session.target, machine.machine
            ),
        );
    }

    let started = run_emulator_helper(
        ctx,
        &machine,
        &["chrome-cdp-start", &CDP_GUEST_PORT.to_string()],
    )?;
    let mut forward_args = machine.intent_args();
    forward_args.insert("guest_port".to_owned(), Value::from(CDP_GUEST_PORT));
    forward_args.insert(
        "listen_host".to_owned(),
        Value::String("127.0.0.1".to_owned()),
    );
    forward_args.insert("listen_port".to_owned(), Value::from(port));
    let forward_args = Value::Object(forward_args);
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_FORWARD_V1,
        &forward_args,
        None,
        true,
        None,
    )?;
    let version = match verify_cdp_version(port, CDP_VERIFY_TIMEOUT) {
        Ok(version) => version,
        Err(err) => {
            if let Ok(client) = open_daemon(ctx) {
                let _ = client.cancel_operation(&op.id);
            }
            return Err(err.with_operation(op.id.clone()));
        }
    };

    let mut payload = serde_json::Map::new();
    payload.insert("action".to_owned(), Value::String("cdp".to_owned()));
    payload.insert("target".to_owned(), Value::String(session.target.clone()));
    payload.insert("machine".to_owned(), Value::String(machine.machine.clone()));
    payload.insert(
        "listen_host".to_owned(),
        Value::String("127.0.0.1".to_owned()),
    );
    payload.insert("listen_port".to_owned(), Value::from(port));
    payload.insert("guest_port".to_owned(), Value::from(CDP_GUEST_PORT));
    payload.insert("operation".to_owned(), Value::String(op.id.clone()));
    payload.insert("state".to_owned(), Value::String(op.state.clone()));
    payload.insert("start".to_owned(), started);
    payload.insert("version".to_owned(), version.clone());
    let payload = Value::Object(payload);
    let browser = version
        .get("Browser")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    emit(
        ctx,
        &payload,
        format!(
            "action=cdp target={} listen=127.0.0.1:{port} guest={}:{CDP_GUEST_PORT} operation={} state={} browser={browser}",
            session.target, machine.machine, op.id, op.state
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::{Ipv4Addr, TcpListener};

    #[test]
    fn verify_cdp_version_parses_json_version_response() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");
        let port = listener.local_addr().expect("local addr").port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept probe");
            let mut buf = [0u8; 512];
            let n = stream.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]);
            assert!(request.contains("GET /json/version HTTP/1.1"));
            let body = json!({"Browser": "Chrome/131.0.0.0"}).to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream
                .write_all(response.as_bytes())
                .expect("write response");
        });
        let version = verify_cdp_version(port, Duration::from_secs(2)).expect("version response");
        assert_eq!(version["Browser"], "Chrome/131.0.0.0");
        server.join().expect("probe server");
    }

    #[test]
    fn verify_cdp_version_reports_structured_error_when_unreachable() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        let err = verify_cdp_version(port, Duration::from_millis(250))
            .expect_err("closed port must fail");
        assert_eq!(err.code, "SW_MOBILE_CDP_UNREACHABLE");
        assert!(err.message.contains(&format!("127.0.0.1:{port}")));
    }
}

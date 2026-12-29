//! Interactive MCP stdio relay for `sw mcp serve`.
//!
//! Two relay paths are provided:
//! - [`relay_mcp`] operates on `&mut dyn Read` / `&mut dyn Write` (non-`Send` handles owned by
//!   [`sw_client_cli_core::context::CliCtx`]). It dispatches each JSON-RPC line synchronously and
//!   flushes the response immediately before reading the next line, eliminating the deadlock where
//!   an interactive MCP client blocks waiting for request #1's response before sending request #2.
//! - [`relay_mcp_concurrent`] operates on `R: Read + Send` / `W: Write + Send` inside
//!   [`std::thread::scope`], spawning a dedicated writer thread that flushes outbound messages
//!   immediately and concurrent worker threads for in-flight RPC calls with
//!   `notifications/cancelled` support.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::marshal_compact_json;
use crate::mcp_names::{
    encode_safe_tool_name, prepare_inbound_message, rewrite_tools_list_response,
};

pub(crate) const MCP_PROFILE_HEADER: &str = "X-Sw-MCP-Profile";
pub(crate) const DELEGATION_HEADER: &str = "Sw-Delegation";
pub(crate) const MCP_PROTOCOL_VERSION_HEADER: &str = "MCP-Protocol-Version";
pub(crate) const MCP_METHOD_HEADER: &str = "Mcp-Method";
pub(crate) const MCP_NAME_HEADER: &str = "Mcp-Name";
pub(crate) const MAX_MCP_MESSAGE_BYTES: usize = 8 << 20;

/// Encodes a value for the `Mcp-Name` header: plain printable ASCII without surrounding
/// whitespace or `=?base64?` prefix, otherwise RFC-style `=?base64?<std>?=`.
pub(crate) fn encode_mcp_header(value: &str) -> String {
    use base64::Engine as _;
    let plain = !value.is_empty()
        && value.trim() == value
        && !value.starts_with("=?base64?")
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b));
    if plain {
        value.to_owned()
    } else {
        format!(
            "=?base64?{}?=",
            base64::engine::general_purpose::STANDARD.encode(value.as_bytes())
        )
    }
}

/// Builds the mirrored Streamable HTTP headers (`Mcp-Method`, `MCP-Protocol-Version`,
/// `Mcp-Name`, optional `Sw-Delegation` and `X-Sw-MCP-Profile`) from a JSON-RPC body.
pub(crate) fn mcp_request_headers(
    body: &[u8],
    delegation: &str,
    profile: &str,
) -> Vec<(&'static str, String)> {
    let mut out = vec![("Accept", "application/json, text/event-stream".to_owned())];
    if let Ok(val) = serde_json::from_slice::<Value>(body) {
        let method = val.get("method").and_then(Value::as_str).unwrap_or("");
        if !method.is_empty() {
            out.push((MCP_METHOD_HEADER, method.to_owned()));
        }
        if let Some(proto) = val
            .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            out.push((MCP_PROTOCOL_VERSION_HEADER, proto.to_owned()));
        }
        match method {
            "tools/call" | "prompts/get" => {
                if let Some(name) = val.pointer("/params/name").and_then(Value::as_str) {
                    out.push((MCP_NAME_HEADER, encode_mcp_header(name)));
                }
            }
            "resources/read" => {
                if let Some(uri) = val.pointer("/params/uri").and_then(Value::as_str) {
                    out.push((MCP_NAME_HEADER, encode_mcp_header(uri)));
                }
            }
            _ => {}
        }
    }
    if !delegation.is_empty() {
        out.push((DELEGATION_HEADER, delegation.to_owned()));
    }
    if !profile.is_empty() {
        out.push((MCP_PROFILE_HEADER, profile.to_owned()));
    }
    out
}

/// Relays MCP JSON-RPC lines from `stdin` to `swd` and flushes each response immediately to
/// `stdout` before reading the next line.
pub(crate) fn relay_mcp(
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    client: &DaemonClient,
    delegation: &str,
    profile: &str,
    tool_names: &str,
) -> CliResult<()> {
    let safe_names = AtomicBool::new(tool_names == "safe");
    let mut reader = BufReader::with_capacity(64 << 10, stdin);

    loop {
        let (raw, oversized, eof) = read_bounded_line(&mut reader, MAX_MCP_MESSAGE_BYTES)?;
        if oversized {
            write_oversized_error(stdout)?;
            if eof {
                break;
            }
            continue;
        }
        let trimmed = trim_ascii_bytes(&raw);
        if trimmed.is_empty() {
            if eof {
                break;
            }
            continue;
        }
        let parsed = serde_json::from_slice::<Value>(trimmed).ok();
        let method = parsed
            .as_ref()
            .and_then(|v| v.get("method"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if method == "notifications/cancelled" {
            if eof {
                break;
            }
            continue;
        }
        let req_id_val = parsed.as_ref().and_then(|v| v.get("id")).cloned();
        let (body, is_tools_list) = prepare_inbound_message(trimmed, tool_names, &safe_names);
        let safe_enabled = safe_names.load(Ordering::Acquire);
        if let Some(line) = execute_mcp_post(
            client,
            delegation,
            profile,
            &body,
            req_id_val,
            is_tools_list,
            safe_enabled,
        ) {
            write_json_line(stdout, &line)?;
        }
        if eof {
            break;
        }
    }
    Ok(())
}

/// Concurrent scoped MCP stdio relay for `Send` streams.
///
/// A dedicated writer thread drains `out_rx` and flushes each response to `stdout` as soon as
/// its worker completes, while the reader loop continues reading stdin so parallel tool calls
/// and `notifications/cancelled` notifications can overlap without deadlocking.
#[allow(dead_code)]
pub(crate) fn relay_mcp_concurrent<R, W>(
    stdin: R,
    mut stdout: W,
    client: &DaemonClient,
    delegation: &str,
    profile: &str,
    tool_names: &str,
) -> CliResult<()>
where
    R: Read + Send,
    W: Write + Send,
{
    let safe_names = Arc::new(AtomicBool::new(tool_names == "safe"));
    let (out_tx, out_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let inflight: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut reader = BufReader::with_capacity(64 << 10, stdin);

    std::thread::scope(|scope| -> CliResult<()> {
        let writer_handle = scope.spawn(move || -> CliResult<()> {
            for line in out_rx {
                write_json_line(&mut stdout, &line)?;
            }
            Ok(())
        });

        let read_res: CliResult<()> = (|| {
            loop {
                let (raw, oversized, eof) = read_bounded_line(&mut reader, MAX_MCP_MESSAGE_BYTES)?;
                if oversized {
                    let err_msg = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": "a message is at most 8 MiB" }
                    });
                    let _ = out_tx.send(marshal_compact_json(&err_msg)?);
                    if eof {
                        break;
                    }
                    continue;
                }
                let trimmed = trim_ascii_bytes(&raw);
                if trimmed.is_empty() {
                    if eof {
                        break;
                    }
                    continue;
                }
                let parsed = serde_json::from_slice::<Value>(trimmed).ok();
                let method = parsed
                    .as_ref()
                    .and_then(|v| v.get("method"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if method == "notifications/cancelled" {
                    if let Some(req_id) = parsed
                        .as_ref()
                        .and_then(|v| v.pointer("/params/requestId"))
                        .map(Value::to_string)
                        && let Ok(map) = inflight.lock()
                        && let Some(flag) = map.get(&req_id)
                    {
                        flag.store(true, Ordering::Release);
                    }
                    if eof {
                        break;
                    }
                    continue;
                }
                let req_id_val = parsed.as_ref().and_then(|v| v.get("id")).cloned();
                let req_id_key = req_id_val.as_ref().map(Value::to_string);
                let (body, is_tools_list) =
                    prepare_inbound_message(trimmed, tool_names, &safe_names);

                let cancel_flag = Arc::new(AtomicBool::new(false));
                if let Some(ref k) = req_id_key
                    && let Ok(mut map) = inflight.lock()
                {
                    map.insert(k.clone(), Arc::clone(&cancel_flag));
                }
                let client_c = client.clone();
                let del_c = delegation.to_owned();
                let prof_c = profile.to_owned();
                let safe_c = Arc::clone(&safe_names);
                let tx_c = out_tx.clone();
                let inflight_c = Arc::clone(&inflight);

                scope.spawn(move || {
                    let safe_enabled = safe_c.load(Ordering::Acquire);
                    let maybe_line = execute_mcp_post(
                        &client_c,
                        &del_c,
                        &prof_c,
                        &body,
                        req_id_val,
                        is_tools_list,
                        safe_enabled,
                    );
                    if let Some(ref k) = req_id_key
                        && let Ok(mut map) = inflight_c.lock()
                    {
                        map.remove(k);
                    }
                    if cancel_flag.load(Ordering::Acquire) {
                        return;
                    }
                    if let Some(line) = maybe_line {
                        let _ = tx_c.send(line);
                    }
                });

                if eof {
                    break;
                }
            }
            Ok(())
        })();

        drop(out_tx);
        let write_res = writer_handle
            .join()
            .unwrap_or_else(|_| Err(CliError::new("SW_IO", "MCP writer thread panicked")));
        read_res?;
        write_res
    })
}

fn execute_mcp_post(
    client: &DaemonClient,
    delegation: &str,
    profile: &str,
    body: &[u8],
    req_id_val: Option<Value>,
    is_tools_list: bool,
    safe_enabled: bool,
) -> Option<Vec<u8>> {
    let owned_headers = mcp_request_headers(body, delegation, profile);
    let headers: Vec<(&str, &str)> = owned_headers
        .iter()
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    let res = client.mcp_post(body, &headers);
    let id_val = req_id_val?;
    match res {
        Ok(resp) if resp.status == 202 || resp.body.is_empty() => None,
        Ok(resp) => {
            let out_bytes = if is_tools_list && safe_enabled {
                rewrite_tools_list_response(&resp.body, encode_safe_tool_name)
            } else {
                resp.body
            };
            Some(compact_or_raw(&out_bytes))
        }
        Err(e) => {
            let err_obj = json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": { "code": -32603, "message": e.to_string() }
            });
            marshal_compact_json(&err_obj).ok()
        }
    }
}

fn write_oversized_error(out: &mut dyn Write) -> CliResult<()> {
    let err_msg = json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": { "code": -32600, "message": "a message is at most 8 MiB" }
    });
    write_json_line(out, &marshal_compact_json(&err_msg)?)
}

fn write_json_line(out: &mut dyn Write, line: &[u8]) -> CliResult<()> {
    out.write_all(line)
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

fn compact_or_raw(bytes: &[u8]) -> Vec<u8> {
    let trimmed = trim_ascii_bytes(bytes);
    if let Ok(val) = serde_json::from_slice::<Value>(trimmed)
        && let Ok(compact) = marshal_compact_json(&val)
    {
        return compact;
    }
    trimmed.to_vec()
}

fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn read_bounded_line(
    reader: &mut dyn BufRead,
    max_bytes: usize,
) -> CliResult<(Vec<u8>, bool, bool)> {
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| CliError::new("SW_IO", format!("read stdin: {e}")))?;
        if avail.is_empty() {
            return Ok((buf, oversized, true));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if !oversized {
                let slice = &avail[..pos];
                if buf.len() + slice.len() > max_bytes {
                    oversized = true;
                } else {
                    buf.extend_from_slice(slice);
                }
            }
            reader.consume(pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok((buf, oversized, false));
        }
        let len = avail.len();
        if !oversized {
            if buf.len() + len > max_bytes {
                oversized = true;
            } else {
                buf.extend_from_slice(avail);
            }
        }
        reader.consume(len);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Duration;

    use serde_json::Value;
    use sw_client_cli_core::context::DaemonPaths;
    use sw_client_cli_core::daemon::DaemonClient;

    use super::*;

    fn spawn_fake_mcp_swd(sock_path: std::path::PathBuf) -> std::thread::JoinHandle<()> {
        let listener = UnixListener::bind(&sock_path).expect("bind fake swd");
        std::thread::spawn(move || {
            for conn in listener.incoming().take(2) {
                let Ok(mut stream) = conn else { break };
                let mut buf = vec![0u8; 8192];
                let mut filled = 0usize;
                let header_end = loop {
                    let n = stream.read(&mut buf[filled..]).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    filled += n;
                    if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len: usize = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while filled - header_end < content_len {
                    let n = stream.read(&mut buf[filled..]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                let body = &buf[header_end..header_end + content_len];
                let req: Value = serde_json::from_slice(body).expect("valid jsonrpc");
                let id = req.get("id").cloned().unwrap_or(Value::Null);
                let resp_body = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "ok": true }
                }))
                .expect("encode resp");
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(http.as_bytes());
                let _ = stream.write_all(&resp_body);
                let _ = stream.flush();
            }
        })
    }

    fn run_interactive_case(concurrent: bool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("swd.sock");
        let store = dir.path().join("swd.db");
        let _server = spawn_fake_mcp_swd(sock.clone());

        let paths = DaemonPaths {
            socket: sock,
            store,
            state_dir: dir.path().to_path_buf(),
            ..DaemonPaths::from_env()
        };
        let client = DaemonClient::open(&paths).expect("open daemon client");

        let (mut client_end, server_end) = UnixStream::pair().expect("socketpair");
        client_end
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");

        let relay_handle = std::thread::spawn(move || {
            let mut r = server_end.try_clone().expect("clone read");
            let mut w = server_end;
            if concurrent {
                relay_mcp_concurrent(r, w, &client, "", "all", "auto")
            } else {
                relay_mcp(&mut r, &mut w, &client, "", "all", "auto")
            }
        });

        // Send request #1 WITHOUT closing the write half (interactive client).
        writeln!(
            client_end,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"clientInfo":{{"name":"test"}}}}}}"#
        )
        .expect("write req 1");
        client_end.flush().expect("flush req 1");

        // Must receive flushed response #1 BEFORE sending request #2 or EOF!
        let mut reader = BufReader::new(client_end.try_clone().expect("clone client"));
        let mut line1 = String::new();
        reader.read_line(&mut line1).expect("read resp 1");
        let resp1: Value = serde_json::from_str(&line1).expect("json resp 1");
        assert_eq!(resp1["id"], 1);
        assert_eq!(resp1["result"]["ok"], true);

        // Now send request #2 and close write half.
        writeln!(
            client_end,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .expect("write req 2");
        client_end.flush().expect("flush req 2");
        let mut line2 = String::new();
        reader.read_line(&mut line2).expect("read resp 2");
        let resp2: Value = serde_json::from_str(&line2).expect("json resp 2");
        assert_eq!(resp2["id"], 2);
        assert_eq!(resp2["result"]["ok"], true);

        client_end
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write");
        relay_handle.join().expect("join relay").expect("relay ok");
    }

    #[test]
    fn relay_mcp_flushes_response_before_next_request_or_eof() {
        run_interactive_case(false);
    }

    #[test]
    fn relay_mcp_concurrent_flushes_response_before_next_request_or_eof() {
        run_interactive_case(true);
    }
}

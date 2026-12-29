//! JSON, JSONC, and Codex TOML MCP configuration updates for `sw agent setup`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;

#[derive(Debug, Clone)]
pub(crate) struct McpTarget {
    pub(crate) client: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) format: &'static str,
}

pub(crate) fn apply_mcp_targets(
    home: &Path,
    binary: &str,
    profile: &str,
    clients: Option<&BTreeSet<String>>,
    dry_run: bool,
    uninstall: bool,
) -> CliResult<Vec<Value>> {
    let targets = discover_mcp_targets(home, clients);
    let mut staged: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut mcp_clients = Vec::new();
    for t in targets {
        let (next, changed) = if t.format == "codex_toml" {
            update_codex_toml(&t.path, binary, profile, uninstall)?
        } else {
            update_json_mcp(&t.path, t.format, binary, profile, uninstall)?
        };
        let action = if !changed {
            "unchanged"
        } else if dry_run && uninstall {
            "would-remove"
        } else if dry_run {
            "would-register"
        } else if uninstall {
            "removed"
        } else {
            "registered"
        };
        if changed && !dry_run {
            staged.push((t.path.clone(), next));
        }
        let mut entry = json!({
            "client": t.client,
            "path": t.path.display().to_string(),
            "action": action,
        });
        if !uninstall {
            entry["profile"] = json!(profile);
        }
        mcp_clients.push(entry);
    }
    for (path, data) in staged {
        write_atomic(&path, &data, 0o600, 0o700)?;
    }
    Ok(mcp_clients)
}

fn env_dir_within_home(home: &Path, var: &str) -> Option<PathBuf> {
    let val = std::env::var(var).ok()?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = PathBuf::from(trimmed);
    p.starts_with(home).then_some(p)
}

fn discover_mcp_targets(home: &Path, explicit: Option<&BTreeSet<String>>) -> Vec<McpTarget> {
    let want = |c: &str| explicit.is_none_or(|s| s.contains(c));
    let mut out = Vec::new();
    if want("claude") {
        let primary = home.join(".claude.json");
        if explicit.is_some() || primary.exists() || home.join(".claude").is_dir() {
            out.push(McpTarget {
                client: "claude",
                path: primary,
                format: "claude_json",
            });
        }
        if let Some(dir) = env_dir_within_home(home, "CLAUDE_CONFIG_DIR") {
            let p = dir.join(".claude.json");
            if (explicit.is_some() || p.exists() || dir.is_dir())
                && !out.iter().any(|t| t.path == p)
            {
                out.push(McpTarget {
                    client: "claude",
                    path: p,
                    format: "claude_json",
                });
            }
        }
    }
    if want("codex") {
        let dir = env_dir_within_home(home, "CODEX_HOME").unwrap_or_else(|| home.join(".codex"));
        let p = dir.join("config.toml");
        if explicit.is_some() || p.exists() || dir.is_dir() {
            out.push(McpTarget {
                client: "codex",
                path: p,
                format: "codex_toml",
            });
        }
    }
    if want("opencode") {
        let xdg =
            env_dir_within_home(home, "XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        let dir = xdg.join("opencode");
        let jsonc = dir.join("opencode.jsonc");
        let p = if jsonc.exists() {
            jsonc
        } else {
            dir.join("opencode.json")
        };
        if explicit.is_some() || p.exists() || dir.is_dir() {
            out.push(McpTarget {
                client: "opencode",
                path: p,
                format: "opencode_json",
            });
        }
    }
    if want("cursor") {
        let dir = home.join(".cursor");
        let p = dir.join("mcp.json");
        if explicit.is_some() || p.exists() || dir.is_dir() {
            out.push(McpTarget {
                client: "cursor",
                path: p,
                format: "claude_json",
            });
        }
    }
    if want("pi") {
        let dir = env_dir_within_home(home, "PI_CODING_AGENT_DIR")
            .unwrap_or_else(|| home.join(".pi/agent"));
        let p = dir.join("mcp.json");
        if explicit.is_some() || p.exists() || dir.is_dir() {
            out.push(McpTarget {
                client: "pi",
                path: p,
                format: "pi_json",
            });
        }
    }
    if want("omp") {
        let dir = home.join(".omp/agent");
        let p = dir.join("mcp.json");
        if explicit.is_some() || p.exists() || dir.is_dir() {
            out.push(McpTarget {
                client: "omp",
                path: p,
                format: "claude_json",
            });
        }
    }
    out
}

fn mcp_server_args(profile: &str) -> Vec<String> {
    if profile.is_empty() || profile == "all" {
        vec!["mcp".to_owned(), "serve".to_owned()]
    } else {
        vec![
            "mcp".to_owned(),
            "serve".to_owned(),
            "--profile".to_owned(),
            profile.to_owned(),
        ]
    }
}

fn is_legacy_forge_entry(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if let Some(arr) = obj.get("command").and_then(Value::as_array)
        && arr.len() >= 3
        && arr[1].as_str() == Some("mcp")
        && arr[2].as_str() == Some("serve")
    {
        return true;
    }
    obj.get("args").and_then(Value::as_array).is_some_and(|a| {
        a.len() >= 2 && a[0].as_str() == Some("mcp") && a[1].as_str() == Some("serve")
    })
}

fn update_json_mcp(
    path: &Path,
    format: &str,
    binary: &str,
    profile: &str,
    uninstall: bool,
) -> CliResult<(Vec<u8>, bool)> {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if uninstall {
                return Ok((Vec::new(), false));
            }
            String::new()
        }
        Err(e) => {
            return Err(CliError::new(
                "SW_AGENT_SETUP_MCP_READ",
                format!("cannot read {}: {e}", path.display()),
            ));
        }
    };
    let mut doc: Map<String, Value> = if raw.trim().is_empty() {
        Map::new()
    } else {
        let cleaned = strip_jsonc(&raw);
        let val: Value = serde_json::from_str(&cleaned).map_err(|e| {
            CliError::new(
                "SW_AGENT_SETUP_MCP_INVALID",
                format!("cannot parse {} as JSON: {e}", path.display()),
            )
        })?;
        val.as_object().cloned().ok_or_else(|| {
            CliError::new(
                "SW_AGENT_SETUP_MCP_INVALID",
                format!("{} must contain a JSON object", path.display()),
            )
        })?
    };

    let root_key = if format == "opencode_json" {
        "mcp"
    } else {
        "mcpServers"
    };
    if !doc.contains_key(root_key) && uninstall {
        return Ok((Vec::new(), false));
    }
    let before = serde_json::to_string(&doc).unwrap_or_default();
    let entry = doc
        .entry(root_key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers = entry.as_object_mut().ok_or_else(|| {
        CliError::new(
            "SW_AGENT_SETUP_MCP_INVALID",
            format!("{}: {root_key} must be a JSON object", path.display()),
        )
    })?;
    if uninstall {
        servers.remove("somewhere");
        if servers.get("forge").is_some_and(is_legacy_forge_entry) {
            servers.remove("forge");
        }
    } else {
        let args = mcp_server_args(profile);
        let val = match format {
            "opencode_json" => {
                let mut cmd = vec![binary.to_owned()];
                cmd.extend(args);
                json!({ "type": "local", "command": cmd, "enabled": true })
            }
            "pi_json" => json!({ "command": binary, "args": args }),
            _ => json!({ "command": binary, "args": args, "type": "stdio" }),
        };
        servers.insert("somewhere".to_owned(), val);
        if servers.get("forge").is_some_and(is_legacy_forge_entry) {
            servers.remove("forge");
        }
    }
    let after = serde_json::to_string(&doc).unwrap_or_default();
    if before == after && !raw.is_empty() {
        return Ok((raw.into_bytes(), false));
    }
    let mut encoded = serde_json::to_vec_pretty(&doc)
        .map_err(|e| CliError::new("SW_AGENT_SETUP_MCP_WRITE", e.to_string()))?;
    encoded.push(b'\n');
    Ok((encoded, true))
}

fn strip_jsonc(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            out.push(b as char);
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    let chars: Vec<char> = out.chars().collect();
    let mut res = String::with_capacity(out.len());
    let mut k = 0;
    while k < chars.len() {
        if chars[k] == ',' {
            let mut j = k + 1;
            while j < chars.len() && chars[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                k += 1;
                continue;
            }
        }
        res.push(chars[k]);
        k += 1;
    }
    res
}

fn normalize_toml_header(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    let inner = trimmed.strip_prefix('[')?.split(']').next()?;
    let parts: Vec<String> = inner
        .split('.')
        .map(|p| p.trim().trim_matches('"').trim_matches('\'').to_owned())
        .collect();
    Some(parts.join("."))
}

fn update_codex_toml(
    path: &Path,
    binary: &str,
    profile: &str,
    uninstall: bool,
) -> CliResult<(Vec<u8>, bool)> {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if uninstall {
                return Ok((Vec::new(), false));
            }
            String::new()
        }
        Err(e) => {
            return Err(CliError::new(
                "SW_AGENT_SETUP_MCP_READ",
                format!("cannot read {}: {e}", path.display()),
            ));
        }
    };
    let lines: Vec<&str> = if raw.trim().is_empty() {
        Vec::new()
    } else {
        raw.trim_end_matches('\n').split('\n').collect()
    };
    let next = if uninstall {
        remove_toml_section(&lines, "mcp_servers.somewhere")
    } else {
        let args = mcp_server_args(profile);
        let cmd_line = format!(
            "command = {}",
            serde_json::to_string(binary).unwrap_or_else(|_| format!("\"{binary}\""))
        );
        let args_line = format!(
            "args = {}",
            serde_json::to_string(&args).unwrap_or_else(|_| "[]".to_owned())
        );
        upsert_toml_section(&lines, "mcp_servers.somewhere", &cmd_line, &args_line)
    };
    if next == raw && !raw.is_empty() {
        return Ok((raw.into_bytes(), false));
    }
    Ok((next.into_bytes(), true))
}

fn upsert_toml_section(lines: &[&str], target: &str, cmd_line: &str, args_line: &str) -> String {
    let mut start = None;
    let mut end = lines.len();
    for (i, line) in lines.iter().enumerate() {
        if let Some(h) = normalize_toml_header(line) {
            if start.is_none() && h == target {
                start = Some(i);
            } else if start.is_some() {
                end = i;
                break;
            }
        }
    }
    let Some(s) = start else {
        let mut out: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
        if !out.is_empty() && !out.last().unwrap_or(&String::new()).trim().is_empty() {
            out.push(String::new());
        }
        out.push(format!("[{target}]"));
        out.push(cmd_line.to_owned());
        out.push(args_line.to_owned());
        return format!("{}\n", out.join("\n"));
    };
    let mut kept = Vec::new();
    let mut skipping_array = false;
    for line in &lines[s + 1..end] {
        let t = line.trim_start();
        if skipping_array {
            if t.contains(']') {
                skipping_array = false;
            }
            continue;
        }
        if t.starts_with("command") && t.contains('=') || t.starts_with("args") && t.contains('=') {
            if t.contains('[') && !t.contains(']') {
                skipping_array = true;
            }
            continue;
        }
        kept.push((*line).to_owned());
    }
    let mut out = Vec::new();
    out.extend(lines[..=s].iter().map(|l| (*l).to_owned()));
    out.push(cmd_line.to_owned());
    out.push(args_line.to_owned());
    out.extend(kept);
    out.extend(lines[end..].iter().map(|l| (*l).to_owned()));
    format!("{}\n", out.join("\n"))
}

fn remove_toml_section(lines: &[&str], target: &str) -> String {
    let prefix = format!("{target}.");
    let mut out = Vec::new();
    let mut skipping = false;
    for line in lines {
        if let Some(h) = normalize_toml_header(line) {
            skipping = h == target || h.starts_with(&prefix);
        }
        if !skipping {
            out.push(*line);
        }
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    if out.is_empty() {
        String::new()
    } else {
        format!("{}\n", out.join("\n"))
    }
}

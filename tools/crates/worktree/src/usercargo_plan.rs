//! Byte-exact TOML merge, unset, and LCS diff planning for user Cargo `config.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::WorktreeError;
use crate::sccache::SCCACHE_CACHE_SIZE;

/// Marker ending every line written by `sccache-setup`.
pub(crate) const SCCACHE_MARKER: &str = "# forge sccache-setup";

/// One setting managed by `sccache-setup`: `key` inside `[table]`.
#[derive(Debug, Clone)]
pub(crate) struct SccacheSetting {
    pub(crate) table: &'static str,
    pub(crate) key: &'static str,
    pub(crate) value: String,
}

/// Settings managed by `sccache-setup`, caching in `dir`.
pub(crate) fn sccache_settings(dir: &Path) -> Vec<SccacheSetting> {
    vec![
        SccacheSetting {
            table: "build",
            key: "rustc-wrapper",
            value: "sccache".to_owned(),
        },
        SccacheSetting {
            table: "env",
            key: "SCCACHE_DIR",
            value: dir.to_string_lossy().into_owned(),
        },
        SccacheSetting {
            table: "env",
            key: "SCCACHE_CACHE_SIZE",
            value: SCCACHE_CACHE_SIZE.to_owned(),
        },
        SccacheSetting {
            table: "env",
            key: "SCCACHE_IGNORE_SERVER_IO_ERROR",
            value: "1".to_owned(),
        },
    ]
}

fn toml_string(s: &str) -> Result<String, WorktreeError> {
    for ch in s.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            return Err(WorktreeError::Message(format!(
                "{s:?} holds a control character"
            )));
        }
    }
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\""))
}

pub(crate) fn decode_toml(data: &[u8]) -> Result<toml::Table, WorktreeError> {
    let text = std::str::from_utf8(data)
        .map_err(|e| WorktreeError::Message(format!("invalid UTF-8: {e}")))?;
    toml::from_str::<toml::Table>(text).map_err(|e| WorktreeError::Message(e.to_string()))
}

fn display_toml_value(val: &toml::Value) -> String {
    match val {
        toml::Value::String(s) => s.clone(),
        toml::Value::Table(t) => format!("map{t:?}"),
        other => other.to_string(),
    }
}

fn without(
    m: &toml::Table,
    settings: &[SccacheSetting],
    drop_tables: &BTreeSet<String>,
) -> toml::Table {
    let mut out = m.clone();
    for s in settings {
        if let Some(toml::Value::Table(t)) = out.get_mut(s.table) {
            t.remove(s.key);
        }
    }
    for table in drop_tables {
        if let Some(toml::Value::Table(t)) = out.get(table)
            && t.is_empty()
        {
            out.remove(table);
        }
    }
    out
}

fn physical_lines(data: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while !rest.is_empty() {
        match rest.find('\n') {
            Some(i) => {
                out.push(rest[..=i].to_owned());
                rest = &rest[i + 1..];
            }
            None => {
                out.push(rest.to_owned());
                break;
            }
        }
    }
    out
}

fn line_body(line: &str) -> &str {
    line.trim_end_matches(['\r', '\n'])
}

fn eol_of(data: &[u8]) -> &'static str {
    if let Some(i) = data.iter().position(|&b| b == b'\n')
        && i > 0
        && data[i - 1] == b'\r'
    {
        return "\r\n";
    }
    "\n"
}

fn marked(line: &str) -> bool {
    line.trim_end_matches([' ', '\t', '\r', '\n'])
        .ends_with(SCCACHE_MARKER)
}

/// Matches `^\s*\[\s*([A-Za-z0-9_-]+)\s*\]\s*(#.*)?$`.
fn parse_table_header(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let after_open = trimmed.strip_prefix('[')?.trim_start();
    let name_len = after_open
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        .count();
    if name_len == 0 {
        return None;
    }
    let name = &after_open[..name_len];
    let after_name = after_open[name_len..].trim_start();
    let after_close = after_name.strip_prefix(']')?.trim_start();
    if after_close.is_empty() || after_close.starts_with('#') {
        Some(name)
    } else {
        None
    }
}

fn is_header(line: &str) -> bool {
    parse_table_header(line_body(line).trim()).is_some()
}

fn insert_lines(mut lines: Vec<String>, at: isize, add: &[String], eol: &str) -> Vec<String> {
    let idx = if at < 0 { lines.len() as isize - 1 } else { at };
    let open = idx >= 0 && !lines[idx as usize].ends_with('\n');
    let mut block = Vec::with_capacity(add.len());
    for (i, l) in add.iter().enumerate() {
        if open && i + 1 == add.len() {
            block.push(l.clone());
        } else {
            block.push(format!("{l}{eol}"));
        }
    }
    if idx < 0 {
        block.extend(lines);
        return block;
    }
    let split = idx as usize + 1;
    let tail = lines.split_off(split);
    if open {
        lines[idx as usize].push_str(eol);
    }
    lines.extend(block);
    lines.extend(tail);
    lines
}

/// Computes the byte-exact merged `config.toml` with `settings` added, and whether anything changed.
pub(crate) fn plan_sccache_setup(
    old: &[u8],
    settings: &[SccacheSetting],
) -> Result<(Vec<u8>, bool), WorktreeError> {
    let m = decode_toml(old)
        .map_err(|e| WorktreeError::Message(format!("it is not valid TOML: {e}")))?;
    let mut missing: BTreeMap<&str, Vec<&SccacheSetting>> = BTreeMap::new();
    let mut order: Vec<&str> = Vec::new();
    for s in settings {
        if let Some(table) = m.get(s.table) {
            let Some(t) = table.as_table() else {
                return Err(WorktreeError::Message(format!(
                    "{} is not a table",
                    s.table
                )));
            };
            if let Some(v) = t.get(s.key) {
                if v.as_str() != Some(s.value.as_str()) {
                    return Err(WorktreeError::Message(format!(
                        "[{}] {} is {}, not {:?}: change or remove it by hand, then run the setup again",
                        s.table,
                        s.key,
                        display_toml_value(v),
                        s.value
                    )));
                }
                continue;
            }
        }
        if !missing.contains_key(s.table) {
            order.push(s.table);
        }
        missing.entry(s.table).or_default().push(s);
    }
    if order.is_empty() {
        return Ok((old.to_vec(), false));
    }
    let eol = eol_of(old);
    let mut lines = physical_lines(old);
    let mut headers: BTreeMap<String, usize> = BTreeMap::new();
    for (i, l) in lines.iter().enumerate() {
        if let Some(name) = parse_table_header(line_body(l)) {
            headers.entry(name.to_owned()).or_insert(i);
        }
    }
    let mut inserts: Vec<(usize, Vec<String>)> = Vec::new();
    let mut appended: Vec<String> = Vec::new();
    let mut created: BTreeSet<String> = BTreeSet::new();
    for table in order {
        let mut add = Vec::new();
        for s in &missing[table] {
            let v = toml_string(&s.value)?;
            add.push(format!("{} = {v} {SCCACHE_MARKER}", s.key));
        }
        if let Some(&at) = headers.get(table) {
            inserts.push((at, add));
            continue;
        }
        if m.contains_key(table) {
            return Err(WorktreeError::Message(format!(
                "it defines {table} without a [{table}] header, with dotted keys or an inline table: add the settings by hand"
            )));
        }
        created.insert(table.to_owned());
        appended.push(format!("[{table}] {SCCACHE_MARKER}"));
        appended.extend(add);
    }
    inserts.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (at, add) in inserts {
        lines = insert_lines(lines, at as isize, &add, eol);
    }
    if !appended.is_empty() {
        let head = format!(
            "# sccache for every Cargo build: make sccache-setup of somewhere wrote the lines that end {SCCACHE_MARKER}, and sccache-unset removes them. {SCCACHE_MARKER}"
        );
        let mut full = Vec::with_capacity(appended.len() + 1);
        full.push(head);
        full.extend(appended);
        lines = insert_lines(lines, -1, &full, eol);
    }
    let data = lines.concat().into_bytes();
    check_merge(&m, &data, settings, &created)?;
    Ok((data, true))
}

fn check_merge(
    old: &toml::Table,
    merged: &[u8],
    settings: &[SccacheSetting],
    created: &BTreeSet<String>,
) -> Result<(), WorktreeError> {
    let m = decode_toml(merged).map_err(|e| {
        WorktreeError::Message(format!("the merged configuration does not parse: {e}"))
    })?;
    for s in settings {
        let ok = m
            .get(s.table)
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get(s.key))
            .and_then(toml::Value::as_str)
            == Some(s.value.as_str());
        if !ok {
            return Err(WorktreeError::Message(format!(
                "the merged configuration does not set [{}] {}",
                s.table, s.key
            )));
        }
    }
    if without(&m, settings, created) != without(old, settings, created) {
        return Err(WorktreeError::Message(
            "the merge would change another setting".into(),
        ));
    }
    Ok(())
}

/// Computes `old` without the lines written by `sccache-setup`, and whether anything changed.
pub(crate) fn plan_sccache_unset(
    old: &[u8],
    settings: &[SccacheSetting],
) -> Result<(Vec<u8>, bool), WorktreeError> {
    let m = decode_toml(old)
        .map_err(|e| WorktreeError::Message(format!("it is not valid TOML: {e}")))?;
    let ours: BTreeSet<&str> = settings.iter().map(|s| s.key).collect();
    let mut lines = physical_lines(old);
    let mut drop_flags = vec![false; lines.len()];
    let mut changed = false;
    for (i, l) in lines.iter().enumerate() {
        if !marked(l) || is_header(l) {
            continue;
        }
        changed = true;
        let body = line_body(l).trim();
        if !body.starts_with('#') {
            let key = body.split_once('=').map(|(k, _)| k).unwrap_or(body).trim();
            if !ours.contains(key) {
                return Err(WorktreeError::Message(format!(
                    "line {} ends {SCCACHE_MARKER:?} but sets {key}, which the setup never writes: remove it by hand",
                    i + 1
                )));
            }
        }
        drop_flags[i] = true;
    }
    let mut created = BTreeSet::new();
    for i in 0..lines.len() {
        if !marked(&lines[i]) || !is_header(&lines[i]) {
            continue;
        }
        changed = true;
        let body = line_body(&lines[i]).to_owned();
        let name = parse_table_header(body.trim()).unwrap_or("").to_owned();
        let mut empty = true;
        for j in (i + 1)..lines.len() {
            if is_header(&lines[j]) {
                break;
            }
            let t = line_body(&lines[j]).trim();
            if !drop_flags[j] && !t.is_empty() && !t.starts_with('#') {
                empty = false;
                break;
            }
        }
        if empty {
            drop_flags[i] = true;
            created.insert(name);
            continue;
        }
        let ending = lines[i][body.len()..].to_owned();
        let stripped = body
            .trim_end_matches([' ', '\t'])
            .strip_suffix(SCCACHE_MARKER)
            .unwrap_or(&body)
            .trim_end_matches([' ', '\t']);
        lines[i] = format!("{stripped}{ending}");
    }
    if !changed {
        return Ok((old.to_vec(), false));
    }
    let mut out = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if !drop_flags[i] {
            out.push(l.clone());
        }
    }
    if let Some(last) = lines.len().checked_sub(1)
        && drop_flags[last]
        && !lines[last].ends_with('\n')
        && let Some(prev) = out.last_mut()
    {
        if prev.ends_with("\r\n") {
            prev.truncate(prev.len() - 2);
        } else if prev.ends_with('\n') {
            prev.pop();
        }
    }
    let data = out.concat().into_bytes();
    let n = decode_toml(&data).map_err(|e| {
        WorktreeError::Message(format!(
            "the configuration without the setup's lines does not parse: {e}"
        ))
    })?;
    if without(&n, settings, &created) != without(&m, settings, &created) {
        return Err(WorktreeError::Message(
            "removing the setup's lines would change another setting".into(),
        ));
    }
    Ok((data, true))
}

/// Computes a compact unified-style line diff via LCS.
pub(crate) fn line_diff(before: &[u8], after: &[u8]) -> String {
    let a = split_lines(before);
    let b = split_lines(after);
    let mut lcs = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            if a[i] == b[j] {
                lcs[i][j] = lcs[i + 1][j + 1] + 1;
            } else {
                lcs[i][j] = lcs[i + 1][j].max(lcs[i][j + 1]);
            }
        }
    }
    let mut out = String::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if j < b.len() && (i == a.len() || lcs[i][j + 1] >= lcs[i + 1][j]) {
            out.push('+');
            out.push_str(b[j]);
            out.push('\n');
            j += 1;
        } else {
            out.push('-');
            out.push_str(a[i]);
            out.push('\n');
            i += 1;
        }
    }
    out
}

fn split_lines(data: &[u8]) -> Vec<&str> {
    let text = std::str::from_utf8(data).unwrap_or("");
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() {
        return Vec::new();
    }
    text.split('\n').collect()
}

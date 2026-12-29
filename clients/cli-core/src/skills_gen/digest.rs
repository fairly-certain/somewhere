//! Go-compatible describe digest, `sw://views/...` URI rewriting, YAML scalar quoting, and
//! third-party extension bundle sanitization.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::groups::{Group, REVISION};
use super::{Prerequisite, Registry, Row, Selection};
use crate::error::{CliError, CliResult};

fn view_uri_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"sw://views/([a-z0-9_-]+)(\?[^\s,;)]*)?").unwrap_or_else(|_| unreachable!())
    })
}

fn non_skill_slug_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[^a-z0-9]+").unwrap_or_else(|_| unreachable!()))
}

/// Encodes JSON matching Go's `json.Marshal` (escaping `<`, `>`, `&` as `\u003c`, `\u003e`,
/// `\u0026`).
pub(super) fn go_json_marshal<T: Serialize>(value: &T) -> CliResult<String> {
    let raw =
        serde_json::to_string(value).map_err(|e| CliError::new("SW_SKILLS_JSON", e.to_string()))?;
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            other => out.push(other),
        }
    }
    Ok(out)
}

#[derive(Serialize)]
struct DigestRow<'a> {
    capability: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    bundle: &'a str,
    effect: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    when_busy: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    compensates: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    leases: &'a Vec<String>,
    summary: &'a str,
    selection: DigestSelection<'a>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    prerequisites: &'a Vec<Prerequisite>,
    #[serde(skip_serializing_if = "Option::is_none")]
    example: &'a Option<Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    arguments: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schema: &'a Option<Value>,
}

#[derive(Serialize)]
struct DigestSelection<'a> {
    #[serde(skip_serializing_if = "str::is_empty")]
    use_when: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    avoid_when: &'a str,
}

#[derive(Serialize)]
struct DigestEnvelope<'a> {
    revision: &'a str,
    rows: Vec<DigestRow<'a>>,
}

/// Computes the Go-compatible describe digest (`sha256:<hex>`) over kept rows and [`REVISION`].
pub fn digest(reg: &Registry) -> CliResult<String> {
    let kept = reg.kept();
    let rows = kept
        .iter()
        .map(|r| DigestRow {
            capability: &r.capability,
            bundle: &r.bundle,
            effect: &r.effect,
            when_busy: &r.when_busy,
            compensates: &r.compensates,
            leases: &r.leases,
            summary: &r.summary,
            selection: DigestSelection {
                use_when: &r.selection.use_when,
                avoid_when: &r.selection.avoid_when,
            },
            prerequisites: &r.prerequisites,
            example: &r.example,
            arguments: &r.arguments,
            schema: &r.schema,
        })
        .collect();
    let encoded = go_json_marshal(&DigestEnvelope {
        revision: REVISION,
        rows,
    })?;
    let sum = Sha256::digest(encoded.as_bytes());
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in sum {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub(crate) fn is_dynamic_bundle(bundle: &str) -> bool {
    let trimmed = bundle.trim();
    !trimmed.is_empty() && trimmed != "builtin" && !trimmed.starts_with("builtin@")
}

fn sanitize_skill_slug(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let replaced = non_skill_slug_re().replace_all(&lower, "-");
    let mut slug = replaced.trim_matches('-').to_owned();
    if slug.is_empty() {
        return "bundle".to_owned();
    }
    if slug.len() > 54 {
        slug.truncate(54);
        slug = slug.trim_end_matches('-').to_owned();
    }
    slug
}

/// Collapses multi-line untrusted bundle prose onto one line and neutralizes Markdown markers.
pub(crate) fn sanitize_untrusted_markdown(text: &str) -> String {
    let mut s = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.is_empty() {
        return String::new();
    }
    s = s
        .replace("```", "` ` `")
        .replace("~~~", "~ ~ ~")
        .replace("---", "- - -")
        .replace("===", "= = =")
        .replace('#', "\\#");
    if s.starts_with('>') || s.starts_with("- ") || s.starts_with("* ") || s.starts_with("+ ") {
        s.insert(0, '\\');
    }
    s
}

pub(crate) fn sanitize_bundle_row(row: &Row) -> Row {
    let mut out = row.clone();
    out.summary = sanitize_untrusted_markdown(&row.summary);
    out.selection = Selection {
        use_when: sanitize_untrusted_markdown(&row.selection.use_when),
        avoid_when: sanitize_untrusted_markdown(&row.selection.avoid_when),
    };
    out.when_busy = sanitize_untrusted_markdown(&row.when_busy);
    out.compensates = sanitize_untrusted_markdown(&row.compensates);
    out.prerequisites = row
        .prerequisites
        .iter()
        .map(|p| Prerequisite {
            name: sanitize_untrusted_markdown(&p.name),
            detail: sanitize_untrusted_markdown(&p.detail),
        })
        .collect();
    out.arguments = row
        .arguments
        .iter()
        .map(|(k, v)| (k.clone(), sanitize_untrusted_markdown(v)))
        .collect();
    out
}

pub(crate) fn dynamic_group_for(row: &Row) -> Group {
    let (bundle, base) = if is_dynamic_bundle(&row.bundle) {
        let trimmed = row.bundle.trim();
        let base = trimmed.split('@').next().unwrap_or(trimmed);
        (sanitize_untrusted_markdown(trimmed), base)
    } else {
        let base = row.capability.split('.').next().unwrap_or(&row.capability);
        (String::new(), base)
    };
    let slug = sanitize_skill_slug(base);
    let safe_base = {
        let s = sanitize_untrusted_markdown(base);
        if s.is_empty() { slug.clone() } else { s }
    };
    let name = if slug.ends_with("-pack") {
        slug
    } else {
        format!("{slug}-pack")
    };
    Group {
        name,
        title: format!("{safe_base} bundle capabilities"),
        purpose: format!("Dynamic capabilities provided by the {safe_base} bundle."),
        bundle,
        prefixes: Vec::new(),
        docs: Vec::new(),
        always_split: false,
        order: Vec::new(),
    }
}

pub(crate) fn views_in(text: &str) -> Vec<String> {
    view_uri_re()
        .captures_iter(text)
        .map(|cap| {
            let view = cap.get(1).map_or("", |m| m.as_str());
            let query = cap
                .get(2)
                .map_or("", |m| m.as_str())
                .trim_start_matches('?')
                .trim_end_matches('.');
            read_command(view, query)
        })
        .collect()
}

fn read_command(view: &str, query: &str) -> String {
    let mut text = format!("sw mcp read {view}");
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
        let decoded = query_unescape(raw_val);
        text.push_str(" --arg ");
        text.push_str(name);
        text.push('=');
        text.push_str(&decoded);
    }
    text
}

fn query_unescape(input: &str) -> String {
    let plus_space = input.replace('+', " ");
    percent_encoding::percent_decode_str(&plus_space)
        .decode_utf8()
        .map(|c| c.into_owned())
        .unwrap_or_else(|_| input.to_owned())
}

pub(crate) fn readable(text: &str) -> String {
    view_uri_re()
        .replace_all(text, |caps: &regex::Captures<'_>| {
            let uri = caps.get(0).map_or("", |m| m.as_str());
            let trimmed = uri.trim_end_matches('.');
            let suffix = &uri[trimmed.len()..];
            if let Some(inner) = view_uri_re().captures(trimmed) {
                let view = inner.get(1).map_or("", |m| m.as_str());
                let query = inner
                    .get(2)
                    .map_or("", |m| m.as_str())
                    .trim_start_matches('?');
                format!("`{}`{suffix}", read_command(view, query))
            } else {
                uri.to_owned()
            }
        })
        .into_owned()
}

/// Formats `value` as a double-quoted YAML scalar matching Go's `yamlString` (`json.Marshal`).
pub fn yaml_string(s: &str) -> String {
    go_json_marshal(&s).unwrap_or_else(|_| format!("\"{s}\""))
}

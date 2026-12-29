//! Validation for dynamic daemon-owned sections (`bundle_registries`, `bundles`,
//! `destinations`, `contexts`, and GCP integration identifiers).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::OnceLock;

use regex::Regex;

use super::types::Config;
use super::types_ext::{BundleDesiredConfig, ContextConfig, DestinationOverride};
use crate::error::{CliError, CliResult};

fn valid_context_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9-]{0,62}$").unwrap_or_else(|_| unreachable!()))
}

fn destination_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9-.]{1,32}$").unwrap_or_else(|_| unreachable!()))
}

fn dns_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
            .unwrap_or_else(|_| unreachable!())
    })
}

fn all_digits_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]+$").unwrap_or_else(|_| unreachable!()))
}

fn hex_literal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^0[xX][0-9a-fA-F]+$").unwrap_or_else(|_| unreachable!()))
}

fn fail(msg: impl Into<String>) -> CliError {
    CliError::new("SW_CONFIG_VALIDATION_FAILED", msg)
}

fn check(ok: bool, msg: &str) -> CliResult<()> {
    if ok { Ok(()) } else { Err(fail(msg)) }
}

/// Returns true for valid context names (`^[a-z][a-z0-9-]{0,62}$`).
pub fn valid_context_name(name: &str) -> bool {
    valid_context_name_re().is_match(name)
}

/// Returns true for safe single-`@` Google account emails.
pub fn valid_gcp_account(account: &str) -> bool {
    if account.is_empty() || account.starts_with('-') {
        return false;
    }
    let Some((local, domain)) = account.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    account
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_' | b'+'))
}

/// Returns true for safe absolute or `~/<relative>` GCP config directory paths.
pub fn valid_gcp_config_dir(dir: &str) -> bool {
    if dir.is_empty() || dir.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if let Some(rest) = dir.strip_prefix("~/") {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    dir.starts_with('/')
}

fn valid_bundle_config_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control() || c.is_whitespace())
}

fn valid_registry_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.starts_with("https://") || trimmed.starts_with("file:///")
}

fn valid_bundle_trust(trust: &str) -> bool {
    matches!(trust, "" | "trusted" | "untrusted")
}

fn valid_registry_kind(kind: &str) -> bool {
    matches!(kind, "" | "oci" | "https" | "proget" | "local")
}

pub(super) fn validate_bundles(cfg: &Config) -> CliResult<()> {
    for (name, reg) in &cfg.bundle_registries {
        check(
            valid_bundle_config_id(name),
            &format!("bundle_registries.{name}: invalid registry name"),
        )?;
        check(
            valid_registry_kind(&reg.kind),
            &format!(
                "bundle_registries.{name}.kind {:?} must be oci, https, proget, or local",
                reg.kind
            ),
        )?;
        check(
            valid_registry_url(&reg.url),
            &format!(
                "bundle_registries.{name}.url {:?} must start with https:// or file:///",
                reg.url
            ),
        )?;
    }
    validate_bundle_map("bundles", &cfg.bundles)?;
    for (ctx_name, ctx_cfg) in &cfg.contexts {
        validate_bundle_map(&format!("contexts.{ctx_name}.bundles"), &ctx_cfg.bundles)?;
    }
    Ok(())
}

fn validate_bundle_map(
    prefix: &str,
    bundles: &BTreeMap<String, BundleDesiredConfig>,
) -> CliResult<()> {
    for (id, desired) in bundles {
        check(
            valid_bundle_config_id(id),
            &format!("{prefix}.{id}: invalid bundle ID"),
        )?;
        check(
            desired.registry.is_empty() || !desired.registry.trim().is_empty(),
            &format!("{prefix}.{id}.registry must not be empty"),
        )?;
        check(
            valid_bundle_trust(&desired.trust),
            &format!(
                "{prefix}.{id}.trust {:?} must be trusted or untrusted",
                desired.trust
            ),
        )?;
    }
    Ok(())
}

fn valid_destination_name(name: &str) -> bool {
    destination_name_re().is_match(name)
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
}

fn is_numeric_or_hex_label(label: &str) -> bool {
    all_digits_re().is_match(label) || hex_literal_re().is_match(label)
}

fn is_plain_destination_path(path: &str) -> bool {
    if !path.starts_with('/') || path.contains('\\') {
        return false;
    }
    if path.split('/').any(|seg| seg == "..") {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    !lower.contains("%2e") && !lower.contains("%2f") && !lower.contains("%5c")
}

/// Validates a broker destination HTTPS base URL override.
pub fn valid_destination_base(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("base must not be empty".to_owned());
    }
    if raw
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(
            "base must not contain whitespace, control characters, or backslashes".to_owned(),
        );
    }
    let rest = raw
        .strip_prefix("https://")
        .ok_or_else(|| "base must start with https://".to_owned())?;
    if rest.chars().any(|c| matches!(c, '@' | '?' | '#')) {
        return Err("base must not contain userinfo, query, or fragment".to_owned());
    }
    let (authority, path_suffix, has_path) = match rest.split_once('/') {
        Some((a, p)) => (a, p, true),
        None => (rest, "", false),
    };
    if authority.is_empty() {
        return Err("base has an empty host".to_owned());
    }
    if authority.contains(':') {
        return Err("base must not specify an explicit port".to_owned());
    }
    if authority.ends_with('.') {
        return Err("base must not have a trailing dot on the host".to_owned());
    }
    if !authority.is_ascii() {
        return Err(format!(
            "base host {authority:?} must contain only ASCII characters"
        ));
    }
    let host = authority.to_ascii_lowercase();
    if host.len() > 253 || !host.contains('.') {
        return Err("base must use a valid multi-label DNS hostname".to_owned());
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err("base must use a valid DNS hostname (no IP literals)".to_owned());
    }
    let labels: Vec<&str> = host.split('.').collect();
    let label_re = dns_label_re();
    let mut all_numeric = true;
    for label in &labels {
        if !label_re.is_match(label) {
            return Err(format!(
                "base host {host:?} contains invalid DNS label {label:?}"
            ));
        }
        if !is_numeric_or_hex_label(label) {
            all_numeric = false;
        }
    }
    let last = labels.last().copied().unwrap_or("");
    if is_numeric_or_hex_label(last) || all_numeric {
        return Err("base must use a valid DNS hostname (no IP literals)".to_owned());
    }
    if has_path && !is_plain_destination_path(&format!("/{path_suffix}")) {
        return Err(
            "base path must not contain .. segments or escaped dot/slash sequences".to_owned(),
        );
    }
    Ok(())
}

pub(super) fn validate_destinations(
    destinations: &BTreeMap<String, DestinationOverride>,
) -> CliResult<()> {
    for (name, dest) in destinations {
        check(
            valid_destination_name(name),
            &format!(
                "destinations.{name}: invalid destination name (must match ^[a-z0-9-.]{{1,32}}$ with no leading/trailing dot or '..')"
            ),
        )?;
        if let Err(msg) = valid_destination_base(&dest.base) {
            return Err(fail(format!(
                "destinations.{name}.base {:?}: {msg}",
                dest.base
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_contexts(
    default_context: &str,
    contexts: &BTreeMap<String, ContextConfig>,
) -> CliResult<()> {
    let valid_ini = |s: &str| {
        !s.chars()
            .any(|c| matches!(c, '[' | ']' | '\r' | '\n' | '\0'))
    };
    for (name, ctx) in contexts {
        check(
            valid_context_name(name),
            &format!("contexts.{name}: invalid context name (must match ^[a-z][a-z0-9-]{{0,62}}$)"),
        )?;
        let mode = ctx.vpn.mode.trim();
        check(
            matches!(mode, "" | "none" | "external" | "managed"),
            &format!("contexts.{name}.vpn.mode {mode:?} must be none, external, or managed"),
        )?;
        if ctx.vpn.effective_mode() == "none" && !ctx.vpn.profile.trim().is_empty() {
            return Err(fail(format!(
                "contexts.{name}.vpn.profile cannot be set when vpn.mode is none"
            )));
        }
        if let Some(int) = &ctx.integrations {
            check(
                valid_ini(&int.aws_profile),
                &format!(
                    "contexts.{name}.integrations.aws_profile must be a single INI profile name"
                ),
            )?;
            check(
                valid_ini(&int.aws_source_profile),
                &format!(
                    "contexts.{name}.integrations.aws_source_profile must be a single INI profile name"
                ),
            )?;
            if !int.gcp_account.is_empty() {
                check(
                    valid_gcp_account(int.gcp_account.trim()),
                    &format!(
                        "contexts.{name}.integrations.gcp_account {:?} must be a valid Google account email without flags or whitespace",
                        int.gcp_account
                    ),
                )?;
            }
            if !int.gcp_config_dir.is_empty() {
                check(
                    valid_gcp_config_dir(int.gcp_config_dir.trim()),
                    &format!(
                        "contexts.{name}.integrations.gcp_config_dir {:?} must be an absolute or ~/ path without control characters",
                        int.gcp_config_dir
                    ),
                )?;
            }
        }
        for (bundle_id, desired) in &ctx.bundles {
            check(
                valid_bundle_config_id(bundle_id),
                &format!("contexts.{name}.bundles.{bundle_id}: invalid bundle ID"),
            )?;
            check(
                valid_bundle_trust(&desired.trust),
                &format!(
                    "contexts.{name}.bundles.{bundle_id}.trust {:?} must be trusted or untrusted",
                    desired.trust
                ),
            )?;
        }
    }
    let def = default_context.trim();
    if !def.is_empty() {
        check(
            valid_context_name(def),
            &format!("default_context {def:?} is not a valid context name"),
        )?;
        check(
            contexts.contains_key(def),
            &format!("default_context {def:?} must reference a key in contexts"),
        )?;
    }
    Ok(())
}

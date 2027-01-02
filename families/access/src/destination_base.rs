//! Strict `allowed_hosts` pattern validation and fail-closed runtime `base` override
//! resolution for [`Destination`].

use crate::destination::{Destination, Invalid, plain_path};

/// Validates and lowercases one `allowed_hosts` pattern: either an exact DNS hostname with
/// at least one `.` or a single-prefix wildcard `*.<domain>` where `<domain>` has at least
/// one `.` (rejecting `*`, `*.`, `*.com`, `*.*.modal.run`, IP literals, schemes, ports,
/// paths, userinfo, and whitespace).
pub(crate) fn validate_allowed_host_pattern(pattern: &str) -> Result<String, String> {
    if pattern.is_empty()
        || pattern.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '/' | ':' | '@' | '?' | '#' | '\\')
        })
    {
        return Err(format!(
            "allowed_hosts pattern {pattern:?} must be a bare DNS hostname or *.<domain>"
        ));
    }
    let lower = pattern.to_ascii_lowercase();
    if let Some(suffix) = lower.strip_prefix("*.") {
        if suffix.contains('*') || !sw_ident::is_valid_dns_hostname(suffix) {
            return Err(format!(
                "allowed_hosts wildcard pattern {pattern:?} must be *.<domain> with at least one dot"
            ));
        }
        return Ok(format!("*.{suffix}"));
    }
    if lower.contains('*') || !sw_ident::is_valid_dns_hostname(&lower) {
        return Err(format!(
            "allowed_hosts pattern {pattern:?} must be a valid DNS hostname or *.<domain>"
        ));
    }
    Ok(lower)
}

fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some(prefix) = host.strip_suffix(&format!(".{suffix}")) else {
            return false;
        };
        return !prefix.is_empty() && prefix.split('.').all(sw_ident::is_valid_dns_label);
    }
    host == pattern
}

/// Validates a bare lowercase DNS hostname from a per-request `/@<host>/<rest>` path strictly
/// against `dest.allowed_hosts` (no IP literals, ports, userinfo, uppercase, or whitespace).
pub(crate) fn validate_allowed_host(dest: &Destination, host: &str) -> Result<(), String> {
    if dest.allowed_hosts.is_empty() {
        return Err("declares no allowed_hosts for per-request host routing".into());
    }
    if host.is_empty()
        || host.ends_with('.')
        || host.chars().any(|c| {
            c.is_ascii_uppercase()
                || c.is_whitespace()
                || c.is_control()
                || matches!(c, ':' | '@' | '?' | '#' | '\\' | '/')
        })
    {
        return Err(format!(
            "per-request host {host:?} must be a bare lowercase DNS hostname"
        ));
    }
    if !sw_ident::is_valid_dns_hostname(host) {
        return Err(format!(
            "per-request host {host:?} is not a valid DNS hostname"
        ));
    }
    let patterns: Vec<String> = dest
        .allowed_hosts
        .iter()
        .map(|p| validate_allowed_host_pattern(p))
        .collect::<Result<_, _>>()?;
    if !patterns.iter().any(|p| host_matches_pattern(host, p)) {
        return Err(format!(
            "per-request host {host:?} does not match allowed_hosts [{}]",
            patterns.join(", ")
        ));
    }
    Ok(())
}

pub(crate) fn validate_override_base(
    dest: &Destination,
    override_base: &str,
) -> Result<String, Invalid> {
    let bad = |detail: String| Invalid(format!("the destination {}: {detail}", dest.name));
    if !dest.configurable_base {
        return Err(bad(
            "does not allow runtime base overrides (configurable_base is false)".into(),
        ));
    }
    if dest.allowed_hosts.is_empty() {
        return Err(bad(
            "declares no allowed_hosts for runtime base overrides".into()
        ));
    }
    let patterns: Vec<String> = dest
        .allowed_hosts
        .iter()
        .map(|p| validate_allowed_host_pattern(p).map_err(bad))
        .collect::<Result<_, _>>()?;
    if override_base
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(bad(format!(
            "runtime base {override_base:?} contains whitespace, control characters, or backslashes"
        )));
    }
    let Some(rest) = override_base.strip_prefix("https://") else {
        return Err(bad(format!("runtime base {override_base:?} is not https")));
    };
    if rest.contains(['@', '?', '#']) {
        return Err(bad(format!(
            "runtime base {override_base:?} must not contain userinfo, query, or fragment"
        )));
    }
    let (authority, path_suffix) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(&rest[idx..])),
        None => (rest, None),
    };
    if authority.is_empty() || authority.contains(':') || authority.ends_with('.') {
        return Err(bad(format!(
            "runtime base {override_base:?} must use a plain DNS host without explicit port or trailing dot"
        )));
    }
    let host = authority.to_ascii_lowercase();
    if !sw_ident::is_valid_dns_hostname(&host) {
        return Err(bad(format!(
            "runtime base {override_base:?} does not have a valid DNS hostname"
        )));
    }
    if !patterns.iter().any(|p| host_matches_pattern(&host, p)) {
        return Err(bad(format!(
            "runtime base host {host:?} does not match allowed_hosts [{}]",
            patterns.join(", ")
        )));
    }
    let mut normalized = format!("https://{host}");
    if let Some(path) = path_suffix {
        if !plain_path(path) {
            return Err(bad(format!(
                "runtime base path {path:?} must hold no .. segment or escaped dot or slash"
            )));
        }
        normalized.push_str(path);
    }
    while normalized.ends_with('/') {
        normalized.pop();
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destination::Credential;

    fn modal_dest() -> Destination {
        Destination {
            name: "modal".into(),
            base: "https://default.modal.run".into(),
            account: "MODAL_TOKEN".into(),
            credential: Credential::Bearer,
            methods: vec!["GET".into(), "POST".into()],
            paths: vec!["/".into()],
            allowed_hosts: vec!["*.modal.run".into()],
            configurable_base: true,
        }
    }

    #[test]
    fn valid_subdomain_override_matches_wildcard_and_normalizes() {
        let dest = modal_dest().checked().expect("valid modal destination");
        let updated = dest
            .with_runtime_base("https://micheal-93373--forge-modal-bridge-api.us-east.modal.run/")
            .expect("override allowed");
        assert_eq!(
            updated.base,
            "https://micheal-93373--forge-modal-bridge-api.us-east.modal.run"
        );
        let with_path = dest
            .with_runtime_base("https://App.Modal.Run/v1/")
            .expect("path override allowed");
        assert_eq!(with_path.base, "https://app.modal.run/v1");
    }

    #[test]
    fn exact_pattern_matches_only_exact_host() {
        let dest = Destination {
            allowed_hosts: vec!["api.modal.run".into()],
            ..modal_dest()
        }
        .checked()
        .expect("valid exact destination");
        assert_eq!(
            dest.validate_override_base("https://api.modal.run")
                .expect("exact match"),
            "https://api.modal.run"
        );
        assert!(
            dest.validate_override_base("https://other.api.modal.run")
                .is_err()
        );
    }

    #[test]
    fn disallowed_hosts_and_url_tricks_fail_closed() {
        let dest = modal_dest().checked().expect("valid modal destination");
        for bad in [
            "https://evil.example.com",
            "https://evil-modal.run",
            "https://modal.run",
            "https://good.modal.run@evil.com",
            "https://127.0.0.1",
            "https://[::1]",
            "https://0x7f.0.0.1",
            "https://2130706433",
            "http://app.modal.run",
            "https://app.modal.run:443",
            "https://app.modal.run:8443",
            "https://app.modal.run?token=x",
            "https://app.modal.run#frag",
            "https://app.modal.run\\@evil.com",
            "https://app.modal.run.",
            "https://app.modal.run/../admin",
            " https://app.modal.run",
        ] {
            assert!(
                dest.with_runtime_base(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn non_configurable_or_empty_allowed_hosts_refuses_override() {
        let locked = Destination {
            configurable_base: false,
            ..modal_dest()
        };
        assert!(locked.with_runtime_base("https://app.modal.run").is_err());

        let no_hosts = Destination {
            allowed_hosts: Vec::new(),
            ..modal_dest()
        };
        assert!(no_hosts.with_runtime_base("https://app.modal.run").is_err());
    }

    #[test]
    fn invalid_allowed_hosts_patterns_fail_checked() {
        for bad in [
            "",
            "*",
            "*.",
            "*.com",
            "*.*.modal.run",
            "foo*.modal.run",
            "https://*.modal.run",
            "*.modal.run/path",
            "*.modal.run:443",
            "127.0.0.1",
            "localhost",
            "modal.run ",
        ] {
            let dest = Destination {
                allowed_hosts: vec![bad.into()],
                ..modal_dest()
            };
            assert!(
                dest.checked().is_err(),
                "expected pattern rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn legacy_destination_json_defaults_optional_fields() {
        let raw = serde_json::json!({
            "name": "legacy",
            "base": "https://legacy.example.com",
            "account": "LEGACY_TOKEN",
            "credential": "bearer"
        });
        let parsed: Destination = serde_json::from_value(raw).expect("deserialize legacy");
        assert!(parsed.allowed_hosts.is_empty());
        assert!(!parsed.configurable_base);
        let checked = parsed.checked().expect("checked legacy");
        let serialized = serde_json::to_value(&checked).expect("serialize legacy");
        assert!(serialized.get("allowed_hosts").is_none());
        assert!(serialized.get("configurable_base").is_none());
    }
}

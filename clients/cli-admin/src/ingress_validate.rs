//! Validation helpers and tests for `sw ingress`.

use serde_json::{Value, json};
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::parse_duration_str;

const ALLOWED_GRANT_METHODS: &[&str] =
    &["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

pub(crate) fn build_share_payload(
    machine: &str,
    service: Option<&str>,
    port: Option<u16>,
    ttl_seconds: u64,
    provider: &str,
    scope: &str,
    block_dev_paths: bool,
) -> Value {
    let mut payload = json!({
        "machine": machine,
        "provider": provider,
        "scope": scope,
        "ttl_seconds": ttl_seconds,
        "block_dev_paths": block_dev_paths,
    });
    if let Some(s) = service {
        payload["service"] = json!(s);
    }
    if let Some(p) = port {
        payload["port"] = json!(p);
    }
    payload
}

pub(crate) fn non_empty<'a>(opt: Option<&'a str>, label: &str) -> CliResult<&'a str> {
    let s = opt.map(str::trim).unwrap_or("");
    if s.is_empty() {
        return Err(CliError::new(
            "SW_INTENT_ARGUMENTS",
            format!("{label} must not be empty"),
        ));
    }
    Ok(s)
}

pub(crate) fn parse_optional_port(
    raw: Option<&str>,
    label: &str,
    allow_zero: bool,
) -> CliResult<Option<u16>> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let port: u16 = s.parse().map_err(|_| {
        CliError::new(
            "SW_INGRESS_PORT_INVALID",
            format!("{label} {s:?} must be between 1024 and 65535"),
        )
    })?;
    if allow_zero && port == 0 {
        return Ok(Some(0));
    }
    if !(1024..=65535).contains(&port) {
        return Err(CliError::new(
            "SW_INGRESS_PORT_INVALID",
            format!("{label} {port} must be between 1024 and 65535"),
        ));
    }
    Ok(Some(port))
}

pub(crate) fn parse_ttl_bounds(raw: &str, min_secs: u64, max_secs: u64) -> CliResult<u64> {
    let dur = parse_duration_str(raw).map_err(|e| {
        CliError::new(
            "SW_INGRESS_TTL_INVALID",
            format!("invalid --ttl {raw:?}: {}", e.message),
        )
    })?;
    let secs = dur.as_secs();
    if secs < min_secs || secs > max_secs || dur.subsec_nanos() != 0 && secs == max_secs {
        return Err(CliError::new(
            "SW_INGRESS_TTL_INVALID",
            format!("--ttl {raw} must be between {min_secs}s and {max_secs}s"),
        ));
    }
    Ok(secs)
}

pub(crate) fn validate_share_scope(raw: &str) -> CliResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tailnet" => Ok("tailnet"),
        "public" => Ok("public"),
        other => Err(CliError::new(
            "SW_INTENT_ARGUMENTS",
            format!("unsupported scope {other:?}: expected \"tailnet\" or \"public\""),
        )),
    }
}

pub(crate) fn split_csv_values(raw: &[String]) -> Vec<String> {
    raw.iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(crate) fn normalize_grant_methods(raw: &[String]) -> CliResult<Vec<String>> {
    if raw.is_empty() {
        return Ok(vec!["GET".to_owned(), "HEAD".to_owned()]);
    }
    let mut out = Vec::with_capacity(raw.len());
    for m in raw {
        let upper = m.to_ascii_uppercase();
        if !ALLOWED_GRANT_METHODS.contains(&upper.as_str()) {
            return Err(CliError::new(
                "SW_INTENT_ARGUMENTS",
                format!("unsupported HTTP method {m:?}"),
            ));
        }
        if !out.contains(&upper) {
            out.push(upper);
        }
    }
    Ok(out)
}

pub(crate) fn normalize_grant_paths(raw: &[String]) -> CliResult<Vec<String>> {
    if raw.is_empty() {
        return Ok(vec!["/".to_owned()]);
    }
    let mut out = Vec::with_capacity(raw.len());
    for p in raw {
        if !p.starts_with('/') {
            return Err(CliError::new(
                "SW_INTENT_ARGUMENTS",
                format!("grant path prefix {p:?} must start with /"),
            ));
        }
        if !out.contains(p) {
            out.push(p.clone());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_validation_enforces_port_ttl_and_scope() {
        assert_eq!(
            parse_optional_port(Some("80"), "port", false)
                .unwrap_err()
                .code,
            "SW_INGRESS_PORT_INVALID"
        );
        assert_eq!(
            parse_optional_port(Some("1024"), "port", false).unwrap(),
            Some(1024)
        );
        assert_eq!(
            parse_optional_port(Some("65535"), "port", false).unwrap(),
            Some(65535)
        );
        assert_eq!(
            parse_optional_port(Some("0"), "listen-port", true).unwrap(),
            Some(0)
        );
        assert_eq!(
            parse_ttl_bounds("30s", 60, 86_400).unwrap_err().code,
            "SW_INGRESS_TTL_INVALID"
        );
        assert_eq!(
            parse_ttl_bounds("25h", 60, 86_400).unwrap_err().code,
            "SW_INGRESS_TTL_INVALID"
        );
        assert_eq!(parse_ttl_bounds("1m", 60, 86_400).unwrap(), 60);
        assert_eq!(parse_ttl_bounds("24h", 60, 86_400).unwrap(), 86_400);
        assert_eq!(validate_share_scope("tailnet").unwrap(), "tailnet");
        assert_eq!(validate_share_scope("PUBLIC").unwrap(), "public");
        assert!(validate_share_scope("lan").is_err());
    }

    #[test]
    fn grant_validation_checks_methods_and_paths() {
        assert_eq!(
            normalize_grant_methods(&[]).unwrap(),
            vec!["GET".to_owned(), "HEAD".to_owned()]
        );
        assert_eq!(
            normalize_grant_methods(&["post".to_owned(), "POST".to_owned()]).unwrap(),
            vec!["POST".to_owned()]
        );
        assert!(normalize_grant_methods(&["TRACE".to_owned()]).is_err());
        assert_eq!(normalize_grant_paths(&[]).unwrap(), vec!["/".to_owned()]);
        assert!(normalize_grant_paths(&["api/v1".to_owned()]).is_err());
        assert_eq!(
            normalize_grant_paths(&["/api".to_owned()]).unwrap(),
            vec!["/api".to_owned()]
        );
    }
}

//! Runtime destination base URL overrides (`[destinations.<name>]` in `config.toml` /
//! `forge.yaml`), validated strictly at load time as plain `https://` DNS URLs.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ConfigError;

/// One entry in `[destinations.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationOverride {
    pub base: String,
}

/// Whether `name` is a valid destination name: 1 to 32 bytes of `[a-z0-9-.]`, with no
/// leading or trailing `.` and no `..`.
pub fn valid_destination_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_hex_literal_label(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    lower
        .strip_prefix("0x")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_numeric_or_hex_label(label: &str) -> bool {
    (!label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())) || is_hex_literal_label(label)
}

fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') || !host.contains('.') {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|l| !is_valid_dns_label(l)) {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    if is_numeric_or_hex_label(tld) {
        return false;
    }
    if labels.iter().all(|l| is_numeric_or_hex_label(l)) {
        return false;
    }
    true
}

fn is_plain_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    path.starts_with('/')
        && !path.split('/').any(|seg| seg == "..")
        && !lower.contains("%2e")
        && !lower.contains("%2f")
        && !lower.contains("%5c")
        && !path.contains('\\')
}

/// Validates `[destinations.<name>].base`: strict plain `https://` URL with a valid DNS
/// hostname (no IP literals, no userinfo, no explicit port, no query, no fragment, no
/// whitespace or control characters), returning the normalized URL without trailing slashes.
pub fn validate_destination_base(name: &str, raw: &str) -> Result<String, ConfigError> {
    let bad = |detail: &str| {
        ConfigError::validation(format!("destinations.{name}.base {raw:?} {detail}"))
    };
    if raw
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(bad(
            "must not contain whitespace, control characters, or backslashes",
        ));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(bad("must start with https://"));
    };
    if rest.contains(['@', '?', '#']) {
        return Err(bad("must not contain userinfo, query, or fragment"));
    }
    let (authority, path_suffix) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(&rest[idx..])),
        None => (rest, None),
    };
    if authority.is_empty() {
        return Err(bad("has an empty host"));
    }
    if authority.contains(':') {
        return Err(bad("must not specify an explicit port"));
    }
    if authority.ends_with('.') {
        return Err(bad("must not have a trailing dot on the host"));
    }
    let host = authority.to_ascii_lowercase();
    if !is_valid_dns_hostname(&host) {
        return Err(bad("must use a valid DNS hostname (no IP literals)"));
    }
    let mut normalized = format!("https://{host}");
    if let Some(path) = path_suffix {
        if !is_plain_path(path) {
            return Err(bad(
                "must not contain .. segments or escaped dot/slash sequences in its path",
            ));
        }
        normalized.push_str(path);
    }
    while normalized.ends_with('/') {
        normalized.pop();
    }
    Ok(normalized)
}

/// Parses `destinations:` from `document` if present.
pub(crate) fn parse_destinations(
    path: &Path,
    document: &Value,
) -> Result<BTreeMap<String, DestinationOverride>, ConfigError> {
    let Some(section) = document.get("destinations") else {
        return Ok(BTreeMap::new());
    };
    let Some(members) = section.as_object() else {
        return Err(ConfigError::validation(format!(
            "{}: destinations is not a mapping",
            path.display()
        )));
    };
    let mut out = BTreeMap::new();
    for (name, value) in members {
        if !valid_destination_name(name) {
            return Err(ConfigError::validation(format!(
                "{}: destinations.{name}: name must be 1..=32 bytes of [a-z0-9-.] with no leading/trailing dot or ..",
                path.display()
            )));
        }
        if !value.is_object() {
            return Err(ConfigError::validation(format!(
                "{}: destinations.{name} is not a mapping",
                path.display()
            )));
        }
        let entry: DestinationOverride = serde_json::from_value(value.clone()).map_err(|e| {
            ConfigError::validation(format!("{}: destinations.{name}: {e}", path.display()))
        })?;
        out.insert(name.clone(), entry);
    }
    Ok(out)
}

/// Validates all configured destination overrides.
pub(crate) fn validate(
    destinations: &BTreeMap<String, DestinationOverride>,
) -> Result<(), ConfigError> {
    for (name, entry) in destinations {
        if !valid_destination_name(name) {
            return Err(ConfigError::validation(format!(
                "destinations.{name}: name must be 1..=32 bytes of [a-z0-9-.] with no leading/trailing dot or .."
            )));
        }
        let _ = validate_destination_base(name, &entry.base)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_destinations_from_toml_and_yaml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let toml_path = dir.path().join("config.toml");
        std::fs::write(
            &toml_path,
            "[destinations.modal]\nbase = \"https://acct--forge-modal-bridge-api.us-east.modal.run/\"\n",
        )
        .expect("write toml");
        let toml_cfg = crate::load(&toml_path).expect("load toml");
        toml_cfg.validate().expect("validate toml");
        assert_eq!(
            toml_cfg.destinations["modal"].base,
            "https://acct--forge-modal-bridge-api.us-east.modal.run/"
        );

        let yaml_path = dir.path().join("config.yaml");
        std::fs::write(
            &yaml_path,
            "destinations:\n  modal:\n    base: https://acct--forge-modal-bridge-api.us-east.modal.run\n",
        )
        .expect("write yaml");
        let yaml_cfg = crate::load(&yaml_path).expect("load yaml");
        yaml_cfg.validate().expect("validate yaml");
        assert_eq!(
            yaml_cfg.destinations["modal"].base,
            "https://acct--forge-modal-bridge-api.us-east.modal.run"
        );

        let missing_toml = dir.path().join("missing-base.toml");
        std::fs::write(&missing_toml, "[destinations.modal]\n").expect("write missing toml");
        assert_eq!(
            crate::load(&missing_toml)
                .expect_err("missing base in TOML rejected")
                .reason,
            "SW_CONFIG_VALIDATION_FAILED"
        );

        let missing_yaml = dir.path().join("missing-base.yaml");
        std::fs::write(&missing_yaml, "destinations:\n  modal: {}\n").expect("write missing yaml");
        assert_eq!(
            crate::load(&missing_yaml)
                .expect_err("missing base in YAML rejected")
                .reason,
            "SW_CONFIG_VALIDATION_FAILED"
        );

        let null_yaml = dir.path().join("null-base.yaml");
        std::fs::write(&null_yaml, "destinations:\n  modal:\n    base: null\n")
            .expect("write null yaml");
        assert_eq!(
            crate::load(&null_yaml)
                .expect_err("null base in YAML rejected")
                .reason,
            "SW_CONFIG_VALIDATION_FAILED"
        );

        let empty_toml = dir.path().join("empty-base.toml");
        std::fs::write(&empty_toml, "[destinations.modal]\nbase = \"\"\n")
            .expect("write empty toml");
        assert_eq!(
            crate::load(&empty_toml)
                .expect_err("empty base in TOML rejected")
                .reason,
            "SW_CONFIG_VALIDATION_FAILED"
        );

        let empty_yaml = dir.path().join("empty-base.yaml");
        std::fs::write(&empty_yaml, "destinations:\n  modal:\n    base: \"\"\n")
            .expect("write empty yaml");
        assert_eq!(
            crate::load(&empty_yaml)
                .expect_err("empty base in YAML rejected")
                .reason,
            "SW_CONFIG_VALIDATION_FAILED"
        );

        let unknown_path = dir.path().join("unknown.toml");
        std::fs::write(
            &unknown_path,
            "[destinations.modal]\nbase = \"https://a.modal.run\"\nextra = true\n",
        )
        .expect("write unknown");
        assert_eq!(
            crate::load(&unknown_path)
                .expect_err("unknown field rejected")
                .reason,
            "SW_CONFIG_VALIDATION_FAILED"
        );
    }

    #[test]
    fn destination_names_and_bases_fail_closed() {
        assert_eq!(
            validate_destination_base(
                "modal",
                "https://micheal-93373--forge-modal-bridge-api.us-east.modal.run/"
            )
            .expect("valid url"),
            "https://micheal-93373--forge-modal-bridge-api.us-east.modal.run"
        );
        assert_eq!(
            validate_destination_base("modal", "https://App.Modal.Run/v1/").expect("valid path"),
            "https://app.modal.run/v1"
        );

        for bad_name in [
            "",
            "Modal",
            ".modal",
            "modal.",
            "a..b",
            "a/b",
            &"a".repeat(33),
        ] {
            assert!(!valid_destination_name(bad_name), "{bad_name:?}");
        }
        for bad_base in [
            "",
            "http://app.modal.run",
            "https://",
            "https:///path",
            "https://app.modal.run.",
            "https://app.modal.run:443",
            "https://app.modal.run:8443",
            "https://good.modal.run@evil.com",
            "https://app.modal.run?x=1",
            "https://app.modal.run#frag",
            "https://app.modal.run\\evil",
            " https://app.modal.run",
            "https://app.modal.run\n",
            "https://127.0.0.1",
            "https://127.1",
            "https://[::1]",
            "https://0x7f.0.0.1",
            "https://0x7f000001",
            "https://0177.0.0.1",
            "https://2130706433",
            "https://localhost",
            "https://app.modal.run/../admin",
            "https://app.modal.run/%2e%2e/admin",
            "https://app.modal.run/a%2fb",
            "https://app.modal.run/a%5cb",
        ] {
            let err = validate_destination_base("modal", bad_base)
                .expect_err(&format!("expected rejection for {bad_base:?}"));
            assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED", "{bad_base:?}");
            assert!(
                err.message.contains("destinations.modal.base"),
                "error must name destinations.modal.base for {bad_base:?}: {err}"
            );
        }
    }

    #[test]
    fn destination_override_changes_config_digest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[fleet]\nlocal_name = \"dev\"\n").expect("write base");
        let before = crate::load(&path).expect("load base");
        std::fs::write(
            &path,
            "[fleet]\nlocal_name = \"dev\"\n[destinations.modal]\nbase = \"https://acct.modal.run\"\n",
        )
        .expect("write with destination");
        let after = crate::load(&path).expect("load with destination");
        assert_ne!(before.digest, after.digest);
    }

    #[test]
    fn rejects_null_destinations_and_non_mapping_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let yaml_null = dir.path().join("null.yaml");
        std::fs::write(&yaml_null, "destinations: null\n").expect("write null");
        let err = crate::load(&yaml_null).expect_err("destinations: null must fail");
        assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED");
        assert!(
            err.message.contains("destinations is not a mapping"),
            "{err}"
        );

        let yaml_array = dir.path().join("array.yaml");
        std::fs::write(
            &yaml_array,
            "destinations:\n  modal:\n    - \"https://app.modal.run\"\n",
        )
        .expect("write array");
        let err = crate::load(&yaml_array).expect_err("positional array destination must fail");
        assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED");
        assert!(
            err.message.contains("destinations.modal is not a mapping"),
            "{err}"
        );

        let toml_array = dir.path().join("array.toml");
        std::fs::write(
            &toml_array,
            "[destinations]\nmodal = [\"https://app.modal.run\"]\n",
        )
        .expect("write toml array");
        let err =
            crate::load(&toml_array).expect_err("toml positional array destination must fail");
        assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED");
        assert!(
            err.message.contains("destinations.modal is not a mapping"),
            "{err}"
        );
    }
}

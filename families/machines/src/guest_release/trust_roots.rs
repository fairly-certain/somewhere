//! Trust-root parsing, algorithm allowlist enforcement, rotation revocation, and
//! OpenSSH `allowed_signers` evaluation for `release-manifest.json` verification.

use jiff::Timestamp;
use serde::Deserialize;
use serde_json::Value;

use super::RELEASE_NAMESPACE;

const OFFICIAL_TRUST_ROOTS_JSON: &str =
    include_str!("../../../../clients/cli/pkg/updater/official_trust_roots.json");

#[derive(Debug, Clone, Deserialize)]
struct TrustRootsConfig {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    supported_algorithms: Vec<String>,
    #[serde(default)]
    rotation_policy: RotationPolicy,
    #[serde(default)]
    signers: Vec<TrustRootSigner>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RotationPolicy {
    #[serde(default)]
    revoked_key_ids: Vec<String>,
    #[serde(default)]
    revoked_fingerprints: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct TrustRootSigner {
    #[serde(default)]
    key_id: String,
    #[serde(default)]
    principal: String,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    status: String,
    #[serde(default)]
    valid_from: String,
    #[serde(default)]
    valid_until: String,
    #[serde(default)]
    not_before: String,
    #[serde(default)]
    not_after: String,
    #[serde(default)]
    allowed_signer: String,
}

pub(super) struct EvaluatedSigner {
    pub(super) principal: String,
    pub(super) key: ssh_key::PublicKey,
    pub(super) revoked: bool,
    pub(super) expired: bool,
    pub(super) reason: String,
}

pub(super) fn load_signers(
    trust_roots: Option<&Value>,
    now: Timestamp,
) -> Result<Vec<EvaluatedSigner>, String> {
    match trust_roots {
        None => parse_trust_roots_json(OFFICIAL_TRUST_ROOTS_JSON, now),
        Some(Value::Object(_)) => {
            let text = serde_json::to_string(trust_roots.expect("object"))
                .map_err(|e| format!("invalid trust_roots JSON: {e}"))?;
            parse_trust_roots_json(&text, now)
        }
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.starts_with('{') {
                parse_trust_roots_json(trimmed, now)
            } else if trimmed.starts_with('/') && !trimmed.contains('\n') {
                let contents = std::fs::read_to_string(trimmed)
                    .map_err(|e| format!("cannot read trust_roots path {trimmed}: {e}"))?;
                if contents.trim_start().starts_with('{') {
                    parse_trust_roots_json(&contents, now)
                } else {
                    Ok(parse_allowed_signers(&contents))
                }
            } else {
                Ok(parse_allowed_signers(trimmed))
            }
        }
        Some(_) => Err("trust_roots must be a JSON object or allowed_signers text".into()),
    }
}

fn parse_trust_roots_json(text: &str, now: Timestamp) -> Result<Vec<EvaluatedSigner>, String> {
    let cfg: TrustRootsConfig =
        serde_json::from_str(text).map_err(|e| format!("cannot parse trust_roots config: {e}"))?;
    if cfg.schema_version != 1 {
        return Err(format!(
            "unsupported trust_roots schema_version {} (expected 1)",
            cfg.schema_version
        ));
    }
    if cfg.namespace != RELEASE_NAMESPACE {
        return Err(format!(
            "trust_roots namespace {:?} does not match {:?}",
            cfg.namespace, RELEASE_NAMESPACE
        ));
    }
    for fp in &cfg.rotation_policy.revoked_fingerprints {
        validate_sha256_fingerprint(fp)?;
    }
    let mut out = Vec::new();
    for entry in cfg.signers {
        if let Some(ref declared) = entry.algorithm
            && !declared.is_empty()
            && !cfg.supported_algorithms.is_empty()
            && !cfg.supported_algorithms.iter().any(|a| a == declared)
        {
            return Err(format!(
                "trust root {:?} declares unsupported algorithm {:?}",
                entry.key_id, declared
            ));
        }
        let (from_raw, until_raw) = resolve_signer_window(&entry)?;
        let parsed_entries = parse_allowed_signers(&entry.allowed_signer);
        if parsed_entries.is_empty() {
            if !entry.allowed_signer.trim().is_empty() {
                return Err(format!(
                    "trust root {:?} has unparseable or out-of-namespace allowed_signer",
                    entry.key_id
                ));
            }
            continue;
        }
        if parsed_entries.len() != 1 {
            return Err(format!(
                "trust root {:?} must declare exactly one allowed_signer entry (got {})",
                entry.key_id,
                parsed_entries.len()
            ));
        }
        for parsed in parsed_entries {
            let parsed_alg = parsed.key.algorithm();
            let key_alg = parsed_alg.as_str();
            if let Some(ref declared) = entry.algorithm
                && !declared.is_empty()
                && declared != key_alg
            {
                return Err(format!(
                    "trust root {:?} declares algorithm {:?} but key type is {:?}",
                    entry.key_id, declared, key_alg
                ));
            }
            if !cfg.supported_algorithms.is_empty()
                && !cfg.supported_algorithms.iter().any(|a| a == key_alg)
            {
                return Err(format!(
                    "trust root {:?} key algorithm {:?} is not in supported_algorithms",
                    entry.key_id, key_alg
                ));
            }
            let key_fp = parsed.key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
            let revoked_by_fp = cfg
                .rotation_policy
                .revoked_fingerprints
                .iter()
                .any(|fp| fp == &key_fp);
            let revoked = entry.status == "revoked"
                || cfg.rotation_policy.revoked_key_ids.contains(&entry.key_id)
                || revoked_by_fp;
            let mut expired = false;
            let mut reason = if revoked_by_fp {
                format!("fingerprint {key_fp} is revoked")
            } else if revoked {
                format!("key_id {} status={}", entry.key_id, entry.status)
            } else {
                String::new()
            };
            if !revoked && let Some(why) = outside_window(from_raw, until_raw, now) {
                expired = true;
                reason = why;
            }
            let principal = if entry.principal.is_empty() {
                parsed.principal
            } else {
                entry.principal.clone()
            };
            out.push(EvaluatedSigner {
                principal,
                key: parsed.key,
                revoked,
                expired,
                reason,
            });
        }
    }
    Ok(out)
}

fn validate_sha256_fingerprint(fp: &str) -> Result<(), String> {
    let encoded = fp
        .strip_prefix("SHA256:")
        .ok_or_else(|| format!("revoked_fingerprints entry {fp:?} must start with \"SHA256:\""))?;
    let bytes = encoded.as_bytes();
    if bytes.len() != 43 {
        return Err(format!(
            "revoked_fingerprints entry {fp:?} must contain 43 base64 characters after \"SHA256:\""
        ));
    }
    let mut last_val = 0u8;
    for &b in bytes {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(format!(
                    "revoked_fingerprints entry {fp:?} contains invalid base64 character"
                ));
            }
        };
        last_val = val;
    }
    // 43 base64 characters carry 258 bits for a 256-bit digest; the final 2 bits must be zero
    // to match strict unpadded base64 decoding.
    if last_val & 0x03 != 0 {
        return Err(format!(
            "revoked_fingerprints entry {fp:?} is non-canonical base64"
        ));
    }
    Ok(())
}

fn resolve_signer_window(entry: &TrustRootSigner) -> Result<(&str, &str), String> {
    if !entry.valid_from.is_empty()
        && !entry.not_before.is_empty()
        && entry.valid_from != entry.not_before
    {
        return Err(format!(
            "trust root {:?} has conflicting valid_from {:?} and not_before {:?}",
            entry.key_id, entry.valid_from, entry.not_before
        ));
    }
    if !entry.valid_until.is_empty()
        && !entry.not_after.is_empty()
        && entry.valid_until != entry.not_after
    {
        return Err(format!(
            "trust root {:?} has conflicting valid_until {:?} and not_after {:?}",
            entry.key_id, entry.valid_until, entry.not_after
        ));
    }
    let from = if entry.valid_from.is_empty() {
        entry.not_before.as_str()
    } else {
        entry.valid_from.as_str()
    };
    let until = if entry.valid_until.is_empty() {
        entry.not_after.as_str()
    } else {
        entry.valid_until.as_str()
    };
    Ok((from, until))
}

fn outside_window(valid_from: &str, valid_until: &str, now: Timestamp) -> Option<String> {
    if !valid_from.is_empty() {
        let from: Timestamp = match valid_from.parse() {
            Ok(ts) => ts,
            Err(_) => return Some(format!("invalid valid_from {valid_from:?}")),
        };
        if now < from {
            return Some(format!("not valid until {from}"));
        }
    }
    if !valid_until.is_empty() {
        let until: Timestamp = match valid_until.parse() {
            Ok(ts) => ts,
            Err(_) => return Some(format!("invalid valid_until {valid_until:?}")),
        };
        if now > until {
            return Some(format!("expired at {until}"));
        }
    }
    None
}

fn parse_allowed_signers(text: &str) -> Vec<EvaluatedSigner> {
    text.lines().filter_map(parse_allowed_signer_line).collect()
}

fn parse_allowed_signer_line(line: &str) -> Option<EvaluatedSigner> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (principals, rest) = line.split_once(char::is_whitespace)?;
    let mut rest = rest.trim_start();
    if !rest.starts_with("ssh-")
        && !rest.starts_with("ecdsa-")
        && !rest.starts_with("sk-")
        && !rest.starts_with("ml-dsa-")
    {
        let (options, after) = split_options(rest)?;
        for option in options {
            let (name, value) = option.split_once('=').unwrap_or((option.as_str(), ""));
            match name.to_ascii_lowercase().as_str() {
                "cert-authority" => return None,
                "namespaces" => {
                    let value = value.trim_matches('"');
                    if !value.split(',').any(|n| n.trim() == RELEASE_NAMESPACE) {
                        return None;
                    }
                }
                _ => {}
            }
        }
        rest = after;
    }
    let key = ssh_key::PublicKey::from_openssh(rest).ok()?;
    let principal = principals.split(',').find(|p| !p.is_empty())?.to_owned();
    Some(EvaluatedSigner {
        principal,
        key,
        revoked: false,
        expired: false,
        reason: String::new(),
    })
}

fn split_options(text: &str) -> Option<(Vec<String>, &str)> {
    let mut options = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for (at, c) in text.char_indices() {
        match c {
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            ',' if !quoted => options.push(std::mem::take(&mut current)),
            c if c.is_whitespace() && !quoted => {
                options.push(current);
                return Some((options, text.get(at..)?.trim_start()));
            }
            c => current.push(c),
        }
    }
    None
}

#[cfg(test)]
#[path = "trust_roots_fixture_tests.rs"]
mod trust_roots_fixture_tests;

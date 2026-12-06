//! Signed `release-manifest.json` verification (`sw-release` OpenSSH namespace, RFC 8785
//! canonicalization, SHA-256 component matching) and Stage 0/6 `UpgradeEvidence` NDJSON
//! persistence (`gateway.upgrade.rolled_back`).

use std::collections::BTreeMap;
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Computes lowercase hex SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Formats `sha256:<hex>` over `bytes`.
pub(crate) fn prefixed_sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// OpenSSH signature namespace for Forge release manifests.
pub(crate) const RELEASE_NAMESPACE: &str = "sw-release";
pub(crate) const MANIFEST_SCHEMA_VERSION: u32 = 2;
pub(crate) const EVIDENCE_SCHEMA_VERSION: u32 = 1;
pub(crate) const EVIDENCE_KIND_GATEWAY_ROLLED_BACK: &str = "gateway.upgrade.rolled_back";

const OFFICIAL_TRUST_ROOTS_JSON: &str =
    include_str!("../../../clients/cli/pkg/updater/official_trust_roots.json");

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ReleaseManifest {
    pub(crate) schema_version: u32,
    pub(crate) version: String,
    pub(crate) channel: String,
    pub(crate) platforms: BTreeMap<String, PlatformRelease>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct PlatformRelease {
    pub(crate) components: BTreeMap<String, ComponentRelease>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ComponentRelease {
    #[serde(default)]
    pub(crate) archive_sha256: String,
    pub(crate) binary: String,
    pub(crate) binary_sha256: String,
    pub(crate) size: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct TrustRootsConfig {
    #[serde(default)]
    pub(crate) namespace: String,
    #[serde(default)]
    pub(crate) rotation_policy: RotationPolicy,
    #[serde(default)]
    pub(crate) signers: Vec<TrustRootSigner>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct RotationPolicy {
    #[serde(default)]
    pub(crate) revoked_key_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct TrustRootSigner {
    #[serde(default)]
    pub(crate) key_id: String,
    #[serde(default)]
    pub(crate) principal: String,
    #[serde(default)]
    pub(crate) status: String,
    #[serde(default)]
    pub(crate) valid_from: String,
    #[serde(default)]
    pub(crate) valid_until: String,
    #[serde(default)]
    pub(crate) allowed_signer: String,
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedManifest {
    pub(crate) manifest: ReleaseManifest,
    pub(crate) manifest_digest: String,
    pub(crate) signer_principal: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UpgradeEvidence {
    pub(crate) schema_version: u32,
    pub(crate) kind: String,
    pub(crate) timestamp: String,
    pub(crate) host_os: String,
    pub(crate) host_arch: String,
    pub(crate) from_version: String,
    pub(crate) to_version: String,
    pub(crate) manifest_digest: String,
    pub(crate) reason_code: String,
    pub(crate) summary: String,
    pub(crate) detail: String,
    pub(crate) rollback_target: String,
    pub(crate) rollback_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) boot_id: Option<String>,
}

struct EvaluatedSigner {
    principal: String,
    key: ssh_key::PublicKey,
    revoked: bool,
    expired: bool,
    reason: String,
}

pub(crate) fn host_arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

pub(crate) fn append_evidence(path: &Path, packet: &UpgradeEvidence) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let existing = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let line = serde_json::to_vec(packet).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(existing.len() + line.len() + 2);
    buf.extend_from_slice(&existing);
    if !buf.is_empty() && buf.last() != Some(&b'\n') {
        buf.push(b'\n');
    }
    buf.extend_from_slice(&line);
    buf.push(b'\n');
    sw_store::durable::replace(path, &buf).map_err(|e| format!("{}: {e}", path.display()))
}

pub(crate) fn verify_signed_manifest(
    manifest_json: &str,
    manifest_sig: &str,
    trust_roots: Option<&Value>,
    now: Timestamp,
) -> Result<VerifiedManifest, String> {
    let canonical = sw_digest::canonicalize(manifest_json).map_err(|e| e.to_string())?;
    let manifest_digest = prefixed_sha256(canonical.as_bytes());
    let manifest: ReleaseManifest =
        serde_json::from_str(&canonical).map_err(|e| format!("invalid release manifest: {e}"))?;
    validate_manifest(&manifest)?;

    let sig_trimmed = manifest_sig.trim();
    if sig_trimmed.is_empty() {
        return Err("release manifest signature is missing".into());
    }
    let sig = ssh_key::SshSig::from_pem(sig_trimmed)
        .map_err(|e| format!("invalid OpenSSH release signature: {e}"))?;
    if sig.namespace() != RELEASE_NAMESPACE {
        return Err(format!(
            "release signature namespace {:?} does not match {:?}",
            sig.namespace(),
            RELEASE_NAMESPACE
        ));
    }

    let signers = load_signers(trust_roots, now)?;
    if signers.is_empty() {
        return Err("no release signing trust roots are configured".into());
    }
    let matched = signers
        .iter()
        .find(|s| s.key.key_data() == sig.public_key())
        .ok_or_else(|| "release manifest was signed by an untrusted key".to_owned())?;
    if matched.revoked {
        return Err(format!(
            "release signing key for {} has been revoked: {}",
            matched.principal, matched.reason
        ));
    }
    if matched.expired {
        return Err(format!(
            "release signing key for {} is outside its validity window: {}",
            matched.principal, matched.reason
        ));
    }
    matched
        .key
        .verify(RELEASE_NAMESPACE, canonical.as_bytes(), &sig)
        .map_err(|e| format!("release manifest signature verification failed: {e}"))?;

    Ok(VerifiedManifest {
        manifest,
        manifest_digest,
        signer_principal: matched.principal.clone(),
    })
}

fn validate_manifest(manifest: &ReleaseManifest) -> Result<(), String> {
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "unsupported release manifest schema version {} (expected {MANIFEST_SCHEMA_VERSION})",
            manifest.schema_version
        ));
    }
    if !matches!(
        manifest.channel.as_str(),
        "local" | "canary" | "beta" | "stable"
    ) {
        return Err(format!("invalid release channel {:?}", manifest.channel));
    }
    if manifest.version.trim().is_empty() {
        return Err("release manifest version is empty".into());
    }
    if manifest.platforms.is_empty() {
        return Err("release manifest defines no platforms".into());
    }
    for (platform, plat) in &manifest.platforms {
        if plat.components.is_empty() {
            return Err(format!("platform {platform} has no components"));
        }
        for (comp_name, comp) in &plat.components {
            if comp.binary.is_empty() || !is_sha256_hex(&comp.binary_sha256) || comp.size <= 0 {
                return Err(format!(
                    "component {platform}/{comp_name} has invalid binary metadata"
                ));
            }
            if !comp.archive_sha256.is_empty() && !is_sha256_hex(&comp.archive_sha256) {
                return Err(format!(
                    "component {platform}/{comp_name} has invalid archive_sha256"
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn load_signers(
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
    if !cfg.namespace.is_empty() && cfg.namespace != RELEASE_NAMESPACE {
        return Err(format!(
            "trust_roots namespace {:?} does not match {:?}",
            cfg.namespace, RELEASE_NAMESPACE
        ));
    }
    let mut out = Vec::new();
    for entry in cfg.signers {
        for parsed in parse_allowed_signers(&entry.allowed_signer) {
            let revoked = entry.status == "revoked"
                || cfg.rotation_policy.revoked_key_ids.contains(&entry.key_id);
            let mut expired = false;
            let mut reason = if revoked {
                format!("key_id {} status={}", entry.key_id, entry.status)
            } else {
                String::new()
            };
            if !revoked
                && let Some(why) = outside_window(&entry.valid_from, &entry.valid_until, now)
            {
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
    if !rest.starts_with("ssh-") && !rest.starts_with("ecdsa-") && !rest.starts_with("sk-") {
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
mod tests;

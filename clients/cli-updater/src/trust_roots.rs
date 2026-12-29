//! Embedded release trust roots, `allowed_signers` parsing, and signed-manifest verification.

use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use ssh_key::PublicKey;
use sw_client_cli_core::assets::OFFICIAL_TRUST_ROOTS_JSON;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::layout::UpdaterClock;
use crate::manifest::{
    CHANNEL_LOCAL, DEV_RELEASE_NAMESPACE, RELEASE_NAMESPACE, ReleaseManifest,
    parse_release_manifest,
};
use crate::sshsig::{
    ParsedSshSig, key_fingerprint_sha256, parse_sshsig_any_namespace,
    validate_dev_signer_fingerprint,
};

/// Embedded or test-injected release trust roots configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustRootsConfig {
    /// Trust-roots schema version (must be `1`).
    pub schema_version: i32,
    /// Allowed release signature namespace.
    pub namespace: String,
    /// Optional list of allowed OpenSSH key algorithms (e.g. `["ssh-ed25519"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_algorithms: Vec<String>,
    /// Key rotation and revocation policy.
    pub rotation_policy: RotationPolicy,
    /// Configured trust-root signers.
    pub signers: Vec<TrustRootSigner>,
}

/// Rotation and revocation policy for release signing keys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RotationPolicy {
    /// Minimum key rotation overlap window in days.
    #[serde(default)]
    pub min_overlap_days: i32,
    /// Revoked key IDs.
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    /// Revoked key SHA-256 fingerprints (`SHA256:<43>`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_fingerprints: Vec<String>,
}

/// One trust-root signer entry in `official_trust_roots.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustRootSigner {
    /// Unique key identifier.
    pub key_id: String,
    /// Principal identity label.
    pub principal: String,
    /// Optional expected OpenSSH algorithm name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub algorithm: String,
    /// `"active"`, `"rotating"`, or `"revoked"`.
    pub status: String,
    /// RFC 3339 start of validity.
    #[serde(default)]
    pub valid_from: String,
    /// RFC 3339 end of validity.
    #[serde(default)]
    pub valid_until: String,
    /// Optional alias for `valid_from`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub not_before: String,
    /// Optional alias for `valid_until`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub not_after: String,
    /// OpenSSH `allowed_signers` line for this key.
    pub allowed_signer: String,
}

/// One parsed OpenSSH `allowed_signers` entry.
#[derive(Debug, Clone)]
pub struct AllowedSigner {
    /// Authorized principals for this key.
    pub principals: Vec<String>,
    /// Public key.
    pub key: PublicKey,
}

/// Result of verifying a signed release manifest.
#[derive(Debug, Clone)]
pub struct VerifiedManifest {
    /// Parsed manifest.
    pub manifest: ReleaseManifest,
    /// RFC 8785 canonical JSON bytes that were signed.
    pub canonical_bytes: Vec<u8>,
    /// Full `sha256:<64-hex>` digest of the canonical bytes.
    pub digest: String,
    /// First 12 lowercase hex digits of the digest.
    pub digest12: String,
    /// Verified signer principal (or `"dev:SHA256:..."` for dev-signed manifests).
    pub signer_principal: String,
    /// True if verified under `sw-dev-release`.
    pub dev_signed: bool,
}

/// Options for [`verify_signed_manifest`] and suite catalog verification.
#[derive(Debug, Clone, Default)]
pub struct VerifyManifestOptions<'a> {
    /// Home directory used to locate `~/.config/somewhere/release-signers`.
    pub home_dir: Option<&'a Path>,
    /// Explicit override path for an OpenSSH `allowed_signers` file.
    pub signers_path: Option<&'a Path>,
    /// Optional override for embedded trust roots (tests).
    pub trust_roots: Option<&'a TrustRootsConfig>,
    /// Allowed `SHA256:<43>` dev signer fingerprints (ONLY consulted for `sw-dev-release`).
    pub allow_dev_signers: &'a [String],
    /// Optional clock for validity window checks.
    pub clock: Option<&'a dyn UpdaterClock>,
}

/// Parses the embedded `official_trust_roots.json`.
pub fn embedded_trust_roots() -> CliResult<TrustRootsConfig> {
    serde_json::from_slice(OFFICIAL_TRUST_ROOTS_JSON).map_err(|e| {
        CliError::new(
            "SW_UPDATE_TRUST_ROOTS_UNCONFIGURED",
            "cannot parse embedded trust roots",
        )
        .with_cause(e)
    })
}

/// Returns `~/.config/somewhere/release-signers`.
pub fn default_operator_signers_path(home: &Path) -> PathBuf {
    home.join(".config")
        .join("somewhere")
        .join("release-signers")
}

/// Parses OpenSSH `allowed_signers` text for `namespace`.
pub fn parse_allowed_signers(text: &str, namespace: &str) -> Vec<AllowedSigner> {
    text.lines()
        .filter_map(|line| parse_allowed_signer_line(line, namespace))
        .collect()
}

fn parse_allowed_signer_line(raw: &str, namespace: &str) -> Option<AllowedSigner> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (principals_field, rest) = line.split_once(char::is_whitespace)?;
    let mut rest = rest.trim_start();
    if !rest.starts_with("ssh-")
        && !rest.starts_with("ecdsa-")
        && !rest.starts_with("sk-")
        && !rest.starts_with("ml-dsa-")
    {
        let (options, after) = split_allowed_signer_options(rest)?;
        for opt in options {
            let (name, value) = opt.split_once('=').unwrap_or((opt.as_str(), ""));
            match name.to_ascii_lowercase().as_str() {
                "cert-authority" => return None,
                "namespaces"
                    if !value
                        .trim_matches('"')
                        .split(',')
                        .any(|ns| ns.trim() == namespace) =>
                {
                    return None;
                }
                _ => {}
            }
        }
        rest = after;
    }
    let key = PublicKey::from_openssh(rest).ok()?;
    let principals: Vec<String> = principals_field
        .split(',')
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect();
    (!principals.is_empty()).then_some(AllowedSigner { principals, key })
}

fn split_allowed_signer_options(text: &str) -> Option<(Vec<String>, &str)> {
    let mut options = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for (idx, ch) in text.char_indices() {
        match ch {
            '"' => {
                quoted = !quoted;
                current.push(ch);
            }
            ',' if !quoted => options.push(std::mem::take(&mut current)),
            c if c.is_whitespace() && !quoted => {
                options.push(current);
                return Some((options, text.get(idx..)?.trim_start()));
            }
            c => current.push(c),
        }
    }
    None
}

/// Parses, canonicalizes, and verifies `release-manifest.json` + `release-manifest.sig`.
///
/// - `sw-release`: verified ONLY against official trust roots + operator `release-signers`,
///   NEVER `allow_dev_signers`.
/// - `sw-dev-release`: requires `channel == "local"` and exact `SHA256:<43>` match in
///   `opts.allow_dev_signers`.
pub fn verify_signed_manifest(
    manifest_raw: &[u8],
    sig_raw: &[u8],
    opts: &VerifyManifestOptions<'_>,
) -> CliResult<VerifiedManifest> {
    let (manifest, canonical, digest, digest12) = parse_release_manifest(manifest_raw)?;
    if sig_raw.is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_SIGNATURE_MISSING",
            "release manifest signature is missing",
        ));
    }
    let parsed_sig = parse_sshsig_any_namespace(sig_raw)?;
    let now_ms = opts
        .clock
        .map_or_else(|| crate::layout::RealClock.now_ms(), UpdaterClock::now_ms);
    let now = Timestamp::from_millisecond(now_ms).unwrap_or(Timestamp::UNIX_EPOCH);

    match parsed_sig.namespace.as_str() {
        RELEASE_NAMESPACE => {
            let principal = verify_signer_and_key(
                &canonical,
                &parsed_sig,
                opts,
                &[RELEASE_NAMESPACE],
                RELEASE_NAMESPACE,
                now,
            )?;
            Ok(VerifiedManifest {
                manifest,
                canonical_bytes: canonical,
                digest,
                digest12,
                signer_principal: principal,
                dev_signed: false,
            })
        }
        DEV_RELEASE_NAMESPACE => {
            let principal =
                verify_dev_signer(&manifest, &canonical, &parsed_sig, opts.allow_dev_signers)?;
            Ok(VerifiedManifest {
                manifest,
                canonical_bytes: canonical,
                digest,
                digest12,
                signer_principal: principal,
                dev_signed: true,
            })
        }
        other => Err(CliError::new(
            "SW_UPDATE_SIGNATURE_NAMESPACE",
            format!(
                "release signature namespace {other:?} does not match {RELEASE_NAMESPACE:?} or {DEV_RELEASE_NAMESPACE:?}"
            ),
        )),
    }
}

fn verify_dev_signer(
    manifest: &ReleaseManifest,
    canonical: &[u8],
    parsed_sig: &ParsedSshSig,
    allow_list: &[String],
) -> CliResult<String> {
    if allow_list.is_empty() {
        return Err(CliError::new(
            "SW_UPDATE_DEV_SIGNER_NOT_ALLOWED",
            "dev-signed release manifests are rejected because updates.allow_dev_signers is empty",
        ));
    }
    for allowed in allow_list {
        validate_dev_signer_fingerprint(allowed)?;
    }
    if manifest.channel != CHANNEL_LOCAL {
        return Err(CliError::new(
            "SW_UPDATE_DEV_SIGNER_CHANNEL_INVALID",
            format!(
                "dev-signed manifest cannot claim channel {:?}",
                manifest.channel
            ),
        ));
    }
    let got_fp = key_fingerprint_sha256(&parsed_sig.public_key);
    let mut matched = 0u8;
    for allowed in allow_list {
        let eq = got_fp.len() == allowed.len()
            && got_fp
                .bytes()
                .zip(allowed.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0;
        matched |= u8::from(eq);
    }
    if matched != 1 {
        return Err(CliError::new(
            "SW_UPDATE_SIGNER_UNKNOWN",
            format!("dev signing key {got_fp} is not listed in updates.allow_dev_signers"),
        ));
    }
    parsed_sig.verify(canonical, &parsed_sig.public_key)?;
    Ok(format!("dev:{got_fp}"))
}

struct EvaluatedSigner {
    principal: String,
    key: PublicKey,
    revoked: bool,
    expired: bool,
    reason: String,
}

pub(crate) fn verify_signer_and_key(
    canonical: &[u8],
    parsed_sig: &ParsedSshSig,
    opts: &VerifyManifestOptions<'_>,
    allowed_root_namespaces: &[&str],
    operator_namespace: &str,
    now: Timestamp,
) -> CliResult<String> {
    let (candidates, configured) =
        load_evaluated_signers(opts, allowed_root_namespaces, operator_namespace, now)?;
    let sig_key_data = parsed_sig.public_key.key_data();
    let mut matched: Option<&EvaluatedSigner> = None;
    for cand in &candidates {
        if cand.key.key_data() != sig_key_data {
            continue;
        }
        if cand.revoked {
            return Err(CliError::new(
                "SW_UPDATE_SIGNER_REVOKED",
                format!(
                    "release signing key for {} is revoked: {}",
                    cand.principal, cand.reason
                ),
            ));
        }
        if matched.is_none() || matched.is_some_and(|m| m.expired && !cand.expired) {
            matched = Some(cand);
        }
    }
    let Some(chosen) = matched else {
        let (code, msg) = if configured == 0 {
            (
                "SW_UPDATE_TRUST_ROOTS_UNCONFIGURED",
                "no release signing trust roots are configured",
            )
        } else {
            (
                "SW_UPDATE_SIGNER_UNKNOWN",
                "release manifest was signed by an untrusted key",
            )
        };
        return Err(CliError::new(code, msg));
    };
    if chosen.expired {
        return Err(CliError::new(
            "SW_UPDATE_SIGNER_EXPIRED",
            format!(
                "release signing key for {} is outside its validity window: {}",
                chosen.principal, chosen.reason
            ),
        ));
    }
    parsed_sig.verify(canonical, &chosen.key)?;
    Ok(chosen.principal.clone())
}

fn load_evaluated_signers(
    opts: &VerifyManifestOptions<'_>,
    allowed_root_namespaces: &[&str],
    operator_namespace: &str,
    now: Timestamp,
) -> CliResult<(Vec<EvaluatedSigner>, usize)> {
    let owned_roots;
    let roots = if let Some(r) = opts.trust_roots {
        r
    } else {
        owned_roots = embedded_trust_roots()?;
        &owned_roots
    };
    if roots.schema_version != 1 {
        return Err(CliError::new(
            "SW_UPDATE_TRUST_ROOTS_INVALID",
            format!(
                "unsupported trust_roots schema_version {}",
                roots.schema_version
            ),
        ));
    }
    if !allowed_root_namespaces.contains(&roots.namespace.as_str()) {
        return Err(CliError::new(
            "SW_UPDATE_TRUST_ROOTS_INVALID",
            format!("trust_roots namespace {:?} is not allowed", roots.namespace),
        ));
    }
    for fp in &roots.rotation_policy.revoked_fingerprints {
        validate_dev_signer_fingerprint(fp)?;
    }

    let mut candidates = Vec::new();
    let mut configured = 0usize;
    for entry in &roots.signers {
        if !entry.algorithm.is_empty()
            && !roots.supported_algorithms.is_empty()
            && !roots.supported_algorithms.contains(&entry.algorithm)
        {
            return Err(CliError::new(
                "SW_UPDATE_TRUST_ROOTS_INVALID",
                format!(
                    "trust root {:?} declares unsupported algorithm {:?}",
                    entry.key_id, entry.algorithm
                ),
            ));
        }
        let (from_raw, until_raw) = resolve_window(entry)?;
        let parsed = parse_allowed_signers(&entry.allowed_signer, &roots.namespace);
        if parsed.len() != 1 {
            if entry.allowed_signer.trim().is_empty() && parsed.is_empty() {
                continue;
            }
            return Err(CliError::new(
                "SW_UPDATE_TRUST_ROOTS_INVALID",
                format!(
                    "trust root {:?} must declare exactly one allowed_signer in namespace",
                    entry.key_id
                ),
            ));
        }
        let signer = &parsed[0];
        let key_alg = signer.key.algorithm().to_string();
        if (!entry.algorithm.is_empty() && entry.algorithm != key_alg)
            || (!roots.supported_algorithms.is_empty()
                && !roots.supported_algorithms.contains(&key_alg))
        {
            return Err(CliError::new(
                "SW_UPDATE_TRUST_ROOTS_INVALID",
                format!(
                    "trust root {:?} algorithm mismatch: {key_alg}",
                    entry.key_id
                ),
            ));
        }
        configured += 1;
        let principal = if entry.principal.is_empty() {
            signer.principals[0].clone()
        } else {
            entry.principal.clone()
        };
        let key_fp = key_fingerprint_sha256(&signer.key);
        let revoked_by_fp = roots.rotation_policy.revoked_fingerprints.contains(&key_fp);
        let revoked = entry.status == "revoked"
            || roots
                .rotation_policy
                .revoked_key_ids
                .contains(&entry.key_id)
            || revoked_by_fp;
        let (expired, reason) = if revoked {
            (false, format!("key_id {} revoked", entry.key_id))
        } else {
            outside_window(from_raw, until_raw, now)
        };
        candidates.push(EvaluatedSigner {
            principal,
            key: signer.key.clone(),
            revoked,
            expired,
            reason,
        });
    }

    let explicit = opts.signers_path.is_some();
    let owned_path;
    let signers_path = if let Some(p) = opts.signers_path {
        Some(p)
    } else if let Some(home) = opts.home_dir {
        owned_path = default_operator_signers_path(home);
        Some(owned_path.as_path())
    } else {
        None
    };
    if let Some(path) = signers_path {
        match fs::read_to_string(path) {
            Ok(text) => {
                for parsed in parse_allowed_signers(&text, operator_namespace) {
                    let key_alg = parsed.key.algorithm().to_string();
                    if !roots.supported_algorithms.is_empty()
                        && !roots.supported_algorithms.contains(&key_alg)
                    {
                        return Err(CliError::new(
                            "SW_UPDATE_TRUST_ROOTS_INVALID",
                            format!("operator signer key algorithm {key_alg:?} not supported"),
                        ));
                    }
                    let key_fp = key_fingerprint_sha256(&parsed.key);
                    let revoked = roots.rotation_policy.revoked_fingerprints.contains(&key_fp);
                    configured += 1;
                    candidates.push(EvaluatedSigner {
                        principal: parsed.principals[0].clone(),
                        key: parsed.key,
                        revoked,
                        expired: false,
                        reason: if revoked {
                            format!("fingerprint {key_fp} revoked")
                        } else {
                            String::new()
                        },
                    });
                }
            }
            Err(e) if !explicit && e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CliError::new(
                    "SW_UPDATE_TRUST_ROOTS_UNCONFIGURED",
                    format!("cannot read release signers file {}", path.display()),
                )
                .with_cause(e));
            }
        }
    }
    Ok((candidates, configured))
}

fn resolve_window(entry: &TrustRootSigner) -> CliResult<(&str, &str)> {
    if !entry.valid_from.is_empty()
        && !entry.not_before.is_empty()
        && entry.valid_from != entry.not_before
    {
        return Err(CliError::new(
            "SW_UPDATE_TRUST_ROOTS_INVALID",
            format!(
                "trust root {:?} has conflicting valid_from/not_before",
                entry.key_id
            ),
        ));
    }
    if !entry.valid_until.is_empty()
        && !entry.not_after.is_empty()
        && entry.valid_until != entry.not_after
    {
        return Err(CliError::new(
            "SW_UPDATE_TRUST_ROOTS_INVALID",
            format!(
                "trust root {:?} has conflicting valid_until/not_after",
                entry.key_id
            ),
        ));
    }
    let from = if entry.valid_from.is_empty() {
        &entry.not_before
    } else {
        &entry.valid_from
    };
    let until = if entry.valid_until.is_empty() {
        &entry.not_after
    } else {
        &entry.valid_until
    };
    Ok((from, until))
}

fn outside_window(valid_from: &str, valid_until: &str, now: Timestamp) -> (bool, String) {
    if !valid_from.is_empty() {
        match valid_from.parse::<Timestamp>() {
            Ok(ts) if now < ts => return (true, format!("not valid until {ts}")),
            Err(_) => return (true, format!("invalid valid_from {valid_from:?}")),
            Ok(_) => {}
        }
    }
    if !valid_until.is_empty() {
        match valid_until.parse::<Timestamp>() {
            Ok(ts) if now > ts => return (true, format!("expired at {ts}")),
            Err(_) => return (true, format!("invalid valid_until {valid_until:?}")),
            Ok(_) => {}
        }
    }
    (false, String::new())
}

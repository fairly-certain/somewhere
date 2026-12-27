//! Signed `release-manifest.json` verification (`sw-release` OpenSSH namespace, RFC 8785
//! canonicalization, SHA-256 component matching), ELF64 + `.sw.guestd` validation, and
//! Stage 0/6 `UpgradeEvidence` NDJSON persistence (`guest.upgrade.rolled_back`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Optional guest upgrade and version-tracking options passed beside [`crate::ContextOptions`]
/// so existing composition roots remain compatible.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuestUpgradeOptions {
    /// Whether `guest.upgrade.v1` is registered and offered for instances with an executor.
    pub guest_upgrade: bool,
    /// Target `sw-guestd` version compared against observed guest versions to compute
    /// `MachineRow::guest_update_available` and `MachineRow::guest_update_pending`.
    pub target_guestd_version: Option<String>,
    /// Optional path to append `guest.upgrade.rolled_back` NDJSON evidence packets.
    pub evidence_path: Option<PathBuf>,
    /// Host release directory containing `release-manifest.json` and `linux-<arch>/sw-guestd`
    /// (plus optional `linux-<arch>/sw`), e.g. `~/.local/share/somewhere/current`.
    pub host_release_dir: Option<PathBuf>,
    /// Persistent guest version tracking store path (e.g. `<state_dir>/guest-versions.json`).
    pub guest_versions_path: Option<PathBuf>,
    /// Whether `machine.start.v1` runs inline lazy wake-time guest convergence before settling
    /// ready. Defaults to `false` so unrelated start tests keep existing behaviour.
    pub lazy_wake_convergence: bool,
    /// Optional trust roots override for signed host release manifest verification.
    /// Defaults to `None`, which uses the embedded `official_trust_roots.json`.
    pub trust_roots: Option<Value>,
}

pub(crate) struct PreparedArtifact {
    pub(crate) bytes: Option<Vec<u8>>,
    pub(crate) to_version: String,
    pub(crate) manifest_digest: String,
    pub(crate) manifest: Option<ReleaseManifest>,
    pub(crate) platform: Option<&'static str>,
}

fn clean_abs_path(path: &str) -> Result<&str, String> {
    let clean = path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains("//")
        && !path.split('/').any(|part| part == "." || part == "..");
    if clean {
        Ok(path)
    } else {
        Err(format!(
            "binary path must be an absolute clean path, got {path:?}"
        ))
    }
}

pub(crate) fn prepare_artifact(
    manifest_json: Option<&str>,
    manifest_sig: Option<&str>,
    trust_roots: Option<&Value>,
    binary: Option<&str>,
    target_version: Option<&str>,
    dry_run: bool,
    now: Timestamp,
) -> Result<PreparedArtifact, String> {
    if manifest_json.is_none() && binary.is_none() {
        return Err("guest.upgrade.v1 requires manifest_json + manifest_sig or binary".into());
    }
    let bytes = match binary {
        Some(raw_path) => {
            let clean = clean_abs_path(raw_path)?;
            Some(
                std::fs::read(clean)
                    .map_err(|e| format!("cannot read guest binary {clean}: {e}"))?,
            )
        }
        None => None,
    };
    if let Some(manifest_json) = manifest_json {
        let sig = manifest_sig
            .ok_or_else(|| "release manifest signature (manifest_sig) is required".to_owned())?;
        let verified = verify_signed_manifest(manifest_json, sig, trust_roots, now)?;
        let to_version = target_version
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| verified.manifest.version.clone());
        let mut platform: Option<&'static str> = None;
        if let Some(data) = &bytes {
            let detected = verify_guestd_elf(data)?;
            platform = Some(detected);
            let comp = verified
                .manifest
                .platforms
                .get(detected)
                .and_then(|p| p.components.get("sw-guestd"))
                .ok_or_else(|| format!("release manifest has no {detected}/sw-guestd component"))?;
            let actual_sha = sha256_hex(data);
            if actual_sha != comp.binary_sha256 {
                return Err(format!(
                    "sw-guestd binary SHA-256 mismatch: got {actual_sha}, manifest expected {}",
                    comp.binary_sha256
                ));
            }
            if comp.size > 0 && i64::try_from(data.len()).ok() != Some(comp.size) {
                return Err(format!(
                    "sw-guestd binary size mismatch: got {}, manifest expected {}",
                    data.len(),
                    comp.size
                ));
            }
        } else if !dry_run {
            return Err(
                "binary path is required to stream verified sw-guestd into the guest".into(),
            );
        } else if !verified
            .manifest
            .platforms
            .values()
            .any(|p| p.components.contains_key("sw-guestd"))
        {
            return Err("release manifest contains no sw-guestd component".into());
        }
        let _ = verified.signer_principal;
        return Ok(PreparedArtifact {
            bytes,
            to_version,
            manifest_digest: verified.manifest_digest,
            manifest: Some(verified.manifest),
            platform,
        });
    }
    let data = bytes.expect("binary checked above");
    let platform = verify_guestd_elf(&data)?;
    let digest = format!("sha256:{}", sha256_hex(&data));
    let to_version = target_version
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| "custom".to_owned());
    Ok(PreparedArtifact {
        bytes: Some(data),
        to_version,
        manifest_digest: digest,
        manifest: None,
        platform: Some(platform),
    })
}

pub(crate) const RELEASE_NAMESPACE: &str = "sw-release";
pub(crate) const MANIFEST_SCHEMA_VERSION: u32 = 2;
pub(crate) const EVIDENCE_SCHEMA_VERSION: u32 = 1;
pub(crate) const EVIDENCE_KIND_GUEST_ROLLED_BACK: &str = "guest.upgrade.rolled_back";
const GUEST_AGENT_SECTION: &str = ".sw.guestd";
const GUEST_AGENT_IDENTITY: &[u8] = b"somewhere:sw-guestd:protocol=1";

mod trust_roots;
use trust_roots::{EvaluatedSigner, load_signers};

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ReleaseManifest {
    pub(crate) schema_version: u32,
    pub(crate) version: String,
    #[serde(default)]
    pub(crate) commit: Option<String>,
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

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn host_arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

pub(crate) fn append_evidence(path: &Path, packet: &UpgradeEvidence) -> Result<(), String> {
    use std::io::Write as _;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let pre_meta = match std::fs::symlink_metadata(path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(format!("{}: refuses symlink", path.display()));
            }
            if !m.file_type().is_file() {
                return Err(format!("{}: not a regular file", path.display()));
            }
            Some(m)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut line = serde_json::to_vec(packet).map_err(|e| e.to_string())?;
    line.push(b'\n');

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "atomic O_APPEND | O_CREAT | O_WRONLY | O_NOFOLLOW (0600) single-write NDJSON append"
    )]
    let mut file = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    if let Some(before) = pre_meta {
        use std::os::unix::fs::MetadataExt as _;
        if before.dev() != fmeta.dev() || before.ino() != fmeta.ino() {
            return Err(format!("{}: file changed during open", path.display()));
        }
    }
    file.write_all(&line)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.sync_data()
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Public wrapper verifying a signed release manifest against `trust_roots` (or the embedded
/// official trust roots when `None`), returning its canonical `sha256:...` digest.
pub fn verify_manifest_signature(
    manifest_json: &str,
    manifest_sig: &str,
    trust_roots: Option<&Value>,
    now: Timestamp,
) -> Result<String, String> {
    verify_signed_manifest(manifest_json, manifest_sig, trust_roots, now)
        .map(|verified| verified.manifest_digest)
}

pub(crate) fn verify_signed_manifest(
    manifest_json: &str,
    manifest_sig: &str,
    trust_roots: Option<&Value>,
    now: Timestamp,
) -> Result<VerifiedManifest, String> {
    let canonical = sw_digest::canonicalize(manifest_json).map_err(|e| e.to_string())?;
    let manifest_digest = format!("sha256:{}", sha256_hex(canonical.as_bytes()));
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
    let mut matched: Option<&EvaluatedSigner> = None;
    for candidate in signers
        .iter()
        .filter(|s| s.key.key_data() == sig.public_key())
    {
        // Revocation always dominates: never let an active entry shadow a later revocation.
        if candidate.revoked {
            return Err(format!(
                "release signing key for {} has been revoked: {}",
                candidate.principal, candidate.reason
            ));
        }
        if matched.is_none() || (matched.is_some_and(|m| m.expired) && !candidate.expired) {
            matched = Some(candidate);
        }
    }
    let matched =
        matched.ok_or_else(|| "release manifest was signed by an untrusted key".to_owned())?;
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

/// Validates that `data` is a 64-bit little-endian Linux ELF binary for `linux-amd64` or
/// `linux-arm64` carrying the `.sw.guestd` identity section, returning its platform key.
pub(crate) fn verify_guestd_elf(data: &[u8]) -> Result<&'static str, String> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err("guest binary is not a valid ELF executable".into());
    }
    if data[4] != 2 || data[5] != 1 {
        return Err("guest binary must be a 64-bit little-endian ELF binary".into());
    }
    let e_type = u16::from_le_bytes([data[16], data[17]]);
    if e_type != 2 && e_type != 3 {
        return Err("guest binary must be an ELF executable (ET_EXEC or ET_DYN)".into());
    }
    let e_machine = u16::from_le_bytes([data[18], data[19]]);
    let platform = match e_machine {
        62 => "linux-amd64",
        183 => "linux-arm64",
        other => return Err(format!("unsupported guest binary ELF architecture {other}")),
    };
    let e_shoff = u64::from_le_bytes(data[40..48].try_into().unwrap_or([0; 8])) as usize;
    let e_shentsize = u16::from_le_bytes([data[58], data[59]]) as usize;
    let e_shnum = u16::from_le_bytes([data[60], data[61]]) as usize;
    let e_shstrndx = u16::from_le_bytes([data[62], data[63]]) as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return Err("guest binary ELF is missing section headers".into());
    }
    let table_end = e_shoff
        .checked_add(e_shentsize.saturating_mul(e_shnum))
        .ok_or_else(|| "guest binary ELF section header table overflows".to_owned())?;
    if table_end > data.len() {
        return Err("guest binary ELF section headers extend past EOF".into());
    }
    let shstr = read_section_slice(data, e_shoff + e_shstrndx * e_shentsize)?;
    let mut found_identity = false;
    for idx in 0..e_shnum {
        let hdr = &data[e_shoff + idx * e_shentsize..e_shoff + (idx + 1) * e_shentsize];
        let sh_name = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let name = read_c_str(shstr, sh_name);
        if name == Some(".go.buildinfo") || name == Some(".gopclntab") {
            return Err("unexpected Go binary; expected Rust sw-guestd".into());
        }
        if name == Some(GUEST_AGENT_SECTION) {
            let sh_flags = u64::from_le_bytes(hdr[8..16].try_into().unwrap_or([0; 8]));
            // SHF_ALLOC = 0x2, SHF_WRITE = 0x1, SHF_EXECINSTR = 0x4
            if (sh_flags & 0x2) == 0 || (sh_flags & (0x1 | 0x4)) != 0 {
                return Err(format!(
                    "{GUEST_AGENT_SECTION} identity section must be read-only allocated data"
                ));
            }
            let payload = read_section_slice(data, e_shoff + idx * e_shentsize)?;
            let trimmed = match payload.iter().position(|&b| b == 0) {
                Some(end) => &payload[..end],
                None => payload,
            };
            if trimmed != GUEST_AGENT_IDENTITY {
                return Err(format!("unexpected {GUEST_AGENT_SECTION} identity payload"));
            }
            found_identity = true;
        }
    }
    if !found_identity {
        return Err(format!("missing {GUEST_AGENT_SECTION} identity section"));
    }
    Ok(platform)
}

fn read_section_slice(data: &[u8], hdr_offset: usize) -> Result<&[u8], String> {
    let hdr = data
        .get(hdr_offset..hdr_offset + 64)
        .ok_or_else(|| "truncated ELF section header".to_owned())?;
    let sh_offset = u64::from_le_bytes(hdr[24..32].try_into().unwrap_or([0; 8])) as usize;
    let sh_size = u64::from_le_bytes(hdr[32..40].try_into().unwrap_or([0; 8])) as usize;
    let end = sh_offset
        .checked_add(sh_size)
        .ok_or_else(|| "ELF section bounds overflow".to_owned())?;
    data.get(sh_offset..end)
        .ok_or_else(|| "ELF section extends past EOF".to_owned())
}

fn read_c_str(table: &[u8], offset: usize) -> Option<&str> {
    let rest = table.get(offset..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&rest[..end]).ok()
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

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod append_tests {
    use super::*;

    #[test]
    fn append_evidence_is_atomic_under_concurrency_and_refuses_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("upgrade-evidence.jsonl");
        let threads = 12usize;
        let per_thread = 20usize;
        std::thread::scope(|scope| {
            for t in 0..threads {
                let path = path.clone();
                scope.spawn(move || {
                    for i in 0..per_thread {
                        let pkt = UpgradeEvidence {
                            schema_version: EVIDENCE_SCHEMA_VERSION,
                            kind: EVIDENCE_KIND_GUEST_ROLLED_BACK.to_owned(),
                            timestamp: "2026-12-27T12:00:00Z".to_owned(),
                            host_os: "linux".to_owned(),
                            host_arch: "amd64".to_owned(),
                            from_version: "0.1.0".to_owned(),
                            to_version: "0.2.0".to_owned(),
                            manifest_digest: "sha256:00".to_owned(),
                            reason_code: "SW_MACHINE_GUEST_UNREACHABLE".to_owned(),
                            summary: format!("t={t} i={i}"),
                            detail: "concurrent append".to_owned(),
                            rollback_target: "/usr/local/libexec/sw-guestd.prev.tx".to_owned(),
                            rollback_ok: true,
                            target: Some(format!("firecracker/vm-{t}-{i}")),
                            boot_id: Some("boot-1".to_owned()),
                        };
                        append_evidence(&path, &pkt).expect("append succeeds");
                    }
                });
            }
        });

        let raw = std::fs::read_to_string(&path).expect("read evidence");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), threads * per_thread, "no lost packets");
        let mut seen = std::collections::BTreeSet::new();
        for line in lines {
            let parsed: UpgradeEvidence = serde_json::from_str(line).expect("valid NDJSON line");
            assert!(seen.insert(parsed.target.expect("target")));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::symlink_metadata(&path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let link = dir.path().join("link-evidence.jsonl");
            std::os::unix::fs::symlink(&path, &link).expect("symlink");
            let pkt = UpgradeEvidence {
                schema_version: EVIDENCE_SCHEMA_VERSION,
                kind: EVIDENCE_KIND_GUEST_ROLLED_BACK.to_owned(),
                timestamp: "2026-12-27T12:00:00Z".to_owned(),
                host_os: "linux".to_owned(),
                host_arch: "amd64".to_owned(),
                from_version: "0.1.0".to_owned(),
                to_version: "0.2.0".to_owned(),
                manifest_digest: "sha256:00".to_owned(),
                reason_code: "SW_MACHINE_GUEST_UNREACHABLE".to_owned(),
                summary: "symlink".to_owned(),
                detail: "should refuse".to_owned(),
                rollback_target: "/usr/local/libexec/sw-guestd.prev.tx".to_owned(),
                rollback_ok: false,
                target: Some("firecracker/link".to_owned()),
                boot_id: None,
            };
            assert!(append_evidence(&link, &pkt).is_err());
        }
    }
}

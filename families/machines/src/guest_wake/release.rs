//! Host release manifest/binary verification for `linux-<arch>/sw-guestd` and optional
//! `linux-<arch>/sw`, atomic guest `sw` swap/rollback helpers, and wake probe parsing.

use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde_json::Value;
use sw_compute::{Executor, OperationContext};

use crate::guest_release::{ComponentRelease, ReleaseManifest, sha256_hex, verify_guestd_elf};
use crate::guest_versions::{GuestVersionRecord, commits_match, read_regular_bounded};
use crate::stages::guest_io;

const MAX_MANIFEST_BYTES: usize = 1 << 20;
const MAX_SIG_BYTES: usize = 64 * 1024;
const MAX_GUEST_BINARY_BYTES: usize = 128 << 20;

pub(crate) const SW_SWAP_SCRIPT: &str = r#"set -eu
tx_id="${1:?missing tx_id}"
case "$tx_id" in *[!A-Za-z0-9_-]*) echo "invalid tx_id" >&2; exit 1;; esac
dest="/usr/local/bin/sw"
dest_dir="$(dirname "$dest")"
staged="${dest}.staged.${tx_id}"
prev="${dest}.prev.${tx_id}"
first="${dest}.first_install.${tx_id}"
priv=""
if [ ! -w "$dest_dir" ] 2>/dev/null || { [ -e "$dest" ] && [ ! -w "$dest" ]; }; then
  if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
    priv="sudo -n"
  fi
fi
umask 077
tmp="/tmp/sw.staged.$$"
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
chmod 0755 "$tmp"
"$tmp" version >/dev/null
if [ -n "$priv" ]; then $priv chown 0:0 "$tmp" 2>/dev/null || true; fi
$priv mkdir -p "$dest_dir"
$priv mv -f "$tmp" "$staged"
$priv rm -f "$prev" "$first"
if [ -e "$dest" ]; then
  $priv cp -p "$dest" "$prev"
else
  $priv touch "$first"
fi
$priv mv -f "$staged" "$dest""#;

pub(crate) const SW_ROLLBACK_SCRIPT: &str = r#"set -eu
tx_id="${1:?missing tx_id}"
case "$tx_id" in *[!A-Za-z0-9_-]*) echo "invalid tx_id" >&2; exit 1;; esac
dest="/usr/local/bin/sw"
dest_dir="$(dirname "$dest")"
staged="${dest}.staged.${tx_id}"
prev="${dest}.prev.${tx_id}"
first="${dest}.first_install.${tx_id}"
priv=""
if [ ! -w "$dest_dir" ] 2>/dev/null || { [ -e "$dest" ] && [ ! -w "$dest" ]; }; then
  if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
    priv="sudo -n"
  fi
fi
$priv rm -f "$staged"
if [ -x "$prev" ]; then
  tmp="${dest}.rb.$$"
  $priv cp -p "$prev" "$tmp"
  $priv chmod 0755 "$tmp"
  $priv mv -f "$tmp" "$dest"
  $priv rm -f "$prev" "$first"
  "$dest" version
elif [ -f "$first" ]; then
  $priv rm -f "$dest" "$first"
else
  if [ -x "$dest" ]; then "$dest" version >/dev/null 2>&1 || true; fi
fi"#;

pub(crate) const SW_CLEANUP_SCRIPT: &str = r#"set -eu
tx_id="${1:?missing tx_id}"
case "$tx_id" in *[!A-Za-z0-9_-]*) echo "invalid tx_id" >&2; exit 1;; esac
dest="/usr/local/bin/sw"
dest_dir="$(dirname "$dest")"
priv=""
if [ ! -w "$dest_dir" ] 2>/dev/null || { [ -e "$dest" ] && [ ! -w "$dest" ]; }; then
  if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
    priv="sudo -n"
  fi
fi
$priv rm -f "${dest}.prev.${tx_id}" "${dest}.first_install.${tx_id}" "${dest}.staged.${tx_id}""#;

pub(super) const WAKE_PROBE_SCRIPT: &str = concat!(
    "cat /proc/sys/kernel/random/boot_id 2>/dev/null || true; echo '---'; ",
    "uname -m 2>/dev/null || true; echo '---'; ",
    "(/usr/local/libexec/sw-guestd --version 2>/dev/null || sw-guestd --version 2>/dev/null || true); echo '---'; ",
    "(/usr/local/bin/sw version -o json 2>/dev/null || sw version -o json 2>/dev/null || /usr/local/bin/sw version 2>/dev/null || sw version 2>/dev/null || true)"
);

/// Verified host release manifest read from `<host_release_dir>/release-manifest.json`.
#[derive(Debug, Clone)]
pub(crate) struct HostRelease {
    pub(crate) manifest: ReleaseManifest,
    pub(crate) commit: String,
    pub(crate) manifest_digest: String,
}

/// Parsed live probe output from a waking guest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WakeProbe {
    pub(crate) boot_id: Option<String>,
    pub(crate) arch: Option<String>,
    pub(crate) guestd_version: Option<String>,
    pub(crate) guestd_commit: Option<String>,
    pub(crate) guest_control_protocol: Option<u64>,
    pub(crate) guest_sw_commit: Option<String>,
}

impl WakeProbe {
    pub(crate) fn to_record(&self, observed_at: Timestamp) -> GuestVersionRecord {
        GuestVersionRecord {
            guestd_version: self.guestd_version.clone(),
            guestd_commit: self.guestd_commit.clone(),
            guest_control_protocol: self.guest_control_protocol,
            guest_sw_commit: self.guest_sw_commit.clone(),
            guest_arch: self.arch.clone(),
            observed_at: Some(observed_at.to_string()),
        }
    }
}

pub(crate) fn normalize_guest_arch(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => Some("amd64"),
        "aarch64" | "arm64" => Some("arm64"),
        _ => None,
    }
}

fn clean_rel_binary(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(format!("invalid component binary path {name:?}"));
    }
    Ok(trimmed)
}

pub(crate) fn load_host_release(
    release_dir: &Path,
    trust_roots: Option<&Value>,
    now: Timestamp,
) -> Result<HostRelease, String> {
    let manifest_path = release_dir.join("release-manifest.json");
    let raw = read_regular_bounded(&manifest_path, MAX_MANIFEST_BYTES)?
        .ok_or_else(|| format!("missing {}", manifest_path.display()))?;
    let sig_path = release_dir.join("release-manifest.sig");
    let sig_raw = read_regular_bounded(&sig_path, MAX_SIG_BYTES)?
        .ok_or_else(|| format!("missing {}", sig_path.display()))?;
    let manifest_str = std::str::from_utf8(&raw)
        .map_err(|e| format!("{}: invalid UTF-8: {e}", manifest_path.display()))?;
    let sig_str = std::str::from_utf8(&sig_raw)
        .map_err(|e| format!("{}: invalid UTF-8: {e}", sig_path.display()))?;
    let verified =
        crate::guest_release::verify_signed_manifest(manifest_str, sig_str, trust_roots, now)?;
    let commit = verified
        .manifest
        .commit
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| format!("{}: commit is empty", manifest_path.display()))?
        .to_owned();
    Ok(HostRelease {
        manifest: verified.manifest,
        commit,
        manifest_digest: verified.manifest_digest,
    })
}

fn verify_component_bytes(
    comp_name: &str,
    platform: &str,
    comp: &ComponentRelease,
    bytes: &[u8],
    check_guestd_elf: bool,
) -> Result<(), String> {
    let actual_sha = sha256_hex(bytes);
    if actual_sha != comp.binary_sha256 {
        return Err(format!(
            "{platform}/{comp_name} SHA-256 mismatch: got {actual_sha}, manifest expected {}",
            comp.binary_sha256
        ));
    }
    if comp.size > 0 && i64::try_from(bytes.len()).ok() != Some(comp.size) {
        return Err(format!(
            "{platform}/{comp_name} size mismatch: got {}, manifest expected {}",
            bytes.len(),
            comp.size
        ));
    }
    if check_guestd_elf {
        let elf_platform = verify_guestd_elf(bytes)?;
        if elf_platform != platform {
            return Err(format!(
                "{platform}/{comp_name} ELF arch {elf_platform} does not match {platform}"
            ));
        }
    }
    Ok(())
}

pub(crate) fn load_verified_component(
    release_dir: &Path,
    platform: &str,
    comp_name: &str,
    comp: &ComponentRelease,
    check_guestd_elf: bool,
    optional: bool,
) -> Result<Option<Vec<u8>>, String> {
    let rel = clean_rel_binary(&comp.binary)?;
    let candidate = release_dir.join(platform).join(rel);
    let bytes = read_regular_bounded(&candidate, MAX_GUEST_BINARY_BYTES)?;
    let Some(bytes) = bytes else {
        if optional {
            return Ok(None);
        }
        return Err(format!("missing host guest binary {}", candidate.display()));
    };
    verify_component_bytes(comp_name, platform, comp, &bytes, check_guestd_elf)?;
    Ok(Some(bytes))
}

/// Verifies an optional `sw` binary against `manifest`'s `platforms[platform].components["sw"]`
/// when both are provided.
pub(crate) fn verify_optional_sw_bytes(
    manifest: Option<&ReleaseManifest>,
    platform: &str,
    sw_bytes: &[u8],
) -> Result<(), String> {
    let Some(comp) = manifest
        .and_then(|m| m.platforms.get(platform))
        .and_then(|p| p.components.get("sw"))
    else {
        return Ok(());
    };
    verify_component_bytes("sw", platform, comp, sw_bytes, false)
}

/// Resolves an optional `sw` binary path (explicit `sw_binary` or sibling `sw` beside `binary`).
pub(crate) fn resolve_sw_binary_bytes(
    sw_binary: Option<&str>,
    guestd_binary: Option<&str>,
    manifest: Option<&ReleaseManifest>,
    platform: Option<&str>,
) -> Result<Option<Vec<u8>>, String> {
    let declared_sw_platform = platform.filter(|pl| {
        manifest
            .and_then(|m| m.platforms.get(*pl))
            .is_some_and(|p| p.components.contains_key("sw"))
    });
    let path: Option<PathBuf> = if let Some(explicit) = sw_binary {
        let p = PathBuf::from(explicit);
        if !p.is_absolute()
            || explicit.ends_with('/')
            || explicit.contains("//")
            || explicit.split('/').any(|s| s == "." || s == "..")
        {
            return Err(format!(
                "sw_binary path must be an absolute clean path, got {explicit:?}"
            ));
        }
        Some(p)
    } else if let Some(bin) = guestd_binary
        && let Some(pl) = declared_sw_platform
    {
        let sibling = Path::new(bin)
            .parent()
            .map(|dir| dir.join("sw"))
            .ok_or_else(|| {
                format!(
                    "manifest declares sw for {pl} but cannot resolve sibling sw beside {bin:?}"
                )
            })?;
        if !sibling.exists() {
            return Err(format!(
                "manifest declares sw for {pl} but sibling guest sw binary is missing at {}",
                sibling.display()
            ));
        }
        Some(sibling)
    } else {
        None
    };
    let Some(path) = path else {
        return Ok(None);
    };
    let bytes = read_regular_bounded(&path, MAX_GUEST_BINARY_BYTES)?
        .ok_or_else(|| format!("cannot read guest sw binary {}", path.display()))?;
    if let Some(pl) = platform {
        verify_optional_sw_bytes(manifest, pl, &bytes)?;
    }
    Ok(Some(bytes))
}

fn extract_json_version_commit(val: &Value) -> (Option<String>, Option<String>) {
    let ver = val
        .get("version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "unknown")
        .map(str::to_owned);
    let commit = val
        .get("commit")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "unknown")
        .map(str::to_owned);
    (ver, commit)
}

fn parse_version_and_commit(text: &str) -> (Option<String>, Option<String>) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return extract_json_version_commit(&val);
    }
    let Some(line) = trimmed.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return (None, None);
    };
    if let Ok(val) = serde_json::from_str::<Value>(line) {
        return extract_json_version_commit(&val);
    }
    let commit = extract_paren_commit(line);
    let head = line.split('(').next().unwrap_or(line).trim();
    let ver = head
        .split_whitespace()
        .find(|tok| tok.chars().any(|c| c.is_ascii_digit()))
        .map(str::to_owned)
        .or_else(|| (!head.is_empty()).then(|| head.to_owned()));
    (ver, commit)
}

fn is_commit_sha(tok: &str) -> bool {
    tok.len() >= 7 && tok.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_paren_commit(line: &str) -> Option<String> {
    let (_, after) = line.split_once('(')?;
    let inside = after.split_once(')').map_or(after, |(inner, _)| inner);
    if let Some(rest) = inside.split([',', ';']).map(str::trim).find_map(|part| {
        part.strip_prefix("commit:")
            .or_else(|| part.strip_prefix("commit="))
    }) {
        let tok = rest
            .split_whitespace()
            .next()?
            .trim_matches(|c: char| !c.is_ascii_hexdigit());
        return is_commit_sha(tok).then(|| tok.to_owned());
    }
    let trimmed = inside.trim();
    (!trimmed.contains(char::is_whitespace) && is_commit_sha(trimmed)).then(|| trimmed.to_owned())
}

fn parse_guestd_protocol(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    let val = serde_json::from_str::<Value>(trimmed).ok().or_else(|| {
        trimmed
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .and_then(|line| serde_json::from_str::<Value>(line).ok())
    })?;
    val.get("protocol").and_then(Value::as_u64)
}

pub(crate) fn parse_wake_probe(stdout: &[u8]) -> WakeProbe {
    let text = String::from_utf8_lossy(stdout);
    let mut parts = text.split("---");
    let boot_id = parts
        .next()
        .and_then(|s| s.lines().map(str::trim).find(|l| !l.is_empty()))
        .map(str::to_owned);
    let arch = parts
        .next()
        .and_then(normalize_guest_arch)
        .map(str::to_owned);
    let guestd_part = parts.next().unwrap_or("");
    let (guestd_version, guestd_commit) = parse_version_and_commit(guestd_part);
    let guest_control_protocol = parse_guestd_protocol(guestd_part);
    let (_sw_ver, guest_sw_commit) = parts
        .next()
        .map(parse_version_and_commit)
        .unwrap_or((None, None));
    WakeProbe {
        boot_id,
        arch,
        guestd_version,
        guestd_commit,
        guest_control_protocol,
        guest_sw_commit,
    }
}

pub(super) fn guestd_matches(probe: &WakeProbe, target_version: &str, target_commit: &str) -> bool {
    let ver_ok = probe
        .guestd_version
        .as_deref()
        .is_some_and(|v| v == target_version);
    let commit_ok = match probe.guestd_commit.as_deref() {
        Some(c) => commits_match(c, target_commit),
        None => ver_ok,
    };
    ver_ok && commit_ok
}

pub(super) fn sw_matches(probe: &WakeProbe, target_commit: &str) -> bool {
    probe
        .guest_sw_commit
        .as_deref()
        .is_some_and(|c| commits_match(c, target_commit))
}

pub(crate) async fn swap_sw_guest(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    sw_bytes: Vec<u8>,
    tx_id: &str,
) -> Result<(), String> {
    guest_io::run_checked(
        executor,
        op,
        machine,
        vec![
            "sh".into(),
            "-c".into(),
            SW_SWAP_SCRIPT.into(),
            "_".into(),
            tx_id.into(),
        ],
        Default::default(),
        Some(sw_bytes),
        false,
        jiff::SignedDuration::from_secs(60),
        "swap guest sw",
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

pub(crate) async fn rollback_sw_guest(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    tx_id: &str,
) -> Result<(), String> {
    guest_io::run_checked(
        executor,
        op,
        machine,
        vec![
            "sh".into(),
            "-c".into(),
            SW_ROLLBACK_SCRIPT.into(),
            "_".into(),
            tx_id.into(),
        ],
        Default::default(),
        None,
        false,
        jiff::SignedDuration::from_secs(30),
        "rollback guest sw",
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

pub(crate) async fn cleanup_sw_guest(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    tx_id: &str,
) {
    if let Err(err) = guest_io::run_checked(
        executor,
        op,
        machine,
        vec![
            "sh".into(),
            "-c".into(),
            SW_CLEANUP_SCRIPT.into(),
            "_".into(),
            tx_id.into(),
        ],
        Default::default(),
        None,
        false,
        jiff::SignedDuration::from_secs(10),
        "cleanup guest sw tx artifacts",
    )
    .await
    {
        tracing::warn!(machine, tx_id, error = %err, "failed to clean up guest sw tx backup");
    }
}

#[cfg(test)]
mod parser_tests {
    use super::*;

    #[test]
    fn parses_real_sw_version_json_and_human_outputs() {
        let json_out = concat!(
            "boot-1\n---\nx86_64\n---\n",
            "{\"product\":\"somewhere\",\"command\":\"sw-guestd\",\"version\":\"v0.48.0\",\"commit\":\"bbbbbbb2222222\",\"protocol\":1}\n",
            "---\n",
            "{\n",
            "  \"version\": \"v0.48.0\",\n",
            "  \"commit\": \"bbbbbbb2222222\",\n",
            "  \"build_date\": \"2026-12-27T00:00:00Z\",\n",
            "  \"os\": \"linux\",\n",
            "  \"arch\": \"amd64\",\n",
            "  \"go_version\": \"go1.27.5\"\n",
            "}\n"
        );
        let parsed = parse_wake_probe(json_out.as_bytes());
        assert_eq!(parsed.boot_id.as_deref(), Some("boot-1"));
        assert_eq!(parsed.arch.as_deref(), Some("amd64"));
        assert_eq!(parsed.guestd_version.as_deref(), Some("v0.48.0"));
        assert_eq!(parsed.guestd_commit.as_deref(), Some("bbbbbbb2222222"));
        assert_eq!(parsed.guest_control_protocol, Some(1));
        assert_eq!(parsed.guest_sw_commit.as_deref(), Some("bbbbbbb2222222"));

        let human_out = concat!(
            "boot-2\n---\naarch64\n---\n",
            "{\"version\":\"v0.48.0\",\"commit\":\"bbbbbbb2222222\"}\n",
            "---\n",
            "sw v0.48.0 (commit: bbbbbbb2222222, built: 2026-12-27T00:00:00Z, linux/amd64, go1.27.5)\n"
        );
        let parsed_human = parse_wake_probe(human_out.as_bytes());
        assert_eq!(parsed_human.arch.as_deref(), Some("arm64"));
        assert_eq!(
            parsed_human.guest_sw_commit.as_deref(),
            Some("bbbbbbb2222222")
        );

        let unknown_commit_human = concat!(
            "boot-3\n---\nx86_64\n---\n",
            "{\"version\":\"v0.48.0\"}\n",
            "---\n",
            "sw v0.48.0 (commit: unknown, built: 2026-12-27T00:00:00Z, linux/amd64, go1.27.5)\n"
        );
        let parsed_unknown = parse_wake_probe(unknown_commit_human.as_bytes());
        assert_eq!(parsed_unknown.guest_sw_commit, None);
        assert_eq!(parsed_unknown.guest_control_protocol, None);
    }
}

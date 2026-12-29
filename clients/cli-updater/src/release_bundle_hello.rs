//! Clean-env JSON-RPC 2.0 `hello` handshake and directory snapshot guards for Docker bundles.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::{CommandRunner, CommandSpec};

use crate::layout::read_regular_nofollow_opt;
use crate::manifest::{MAX_BUNDLE_ARCHIVE_BYTES, is_valid_sha256_hex};
use crate::manifest_binary::sha256_bytes_hex;

const BUNDLE_HOST_PROTOCOL_MIN: i64 = 1;
const BUNDLE_HOST_PROTOCOL_MAX: i64 = 2;
const BUNDLE_PROVIDER_PROTO: i64 = 2;
const BUNDLE_HELLO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Deserialize)]
struct BundleHelloManifest {
    #[serde(default)]
    bundle: String,
    #[serde(default)]
    host_protocol: Option<BundleProtoRange>,
    #[serde(default)]
    provider: Option<BundleProviderDecl>,
    #[serde(default)]
    provides: Vec<BundleProvideDecl>,
}

#[derive(Debug, Deserialize)]
struct BundleProtoRange {
    min: i64,
    max: i64,
}

#[derive(Debug, Deserialize)]
struct BundleProviderDecl {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    verbs: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BundleProvideDecl {
    #[serde(default)]
    capability: String,
}

#[derive(Debug, Deserialize)]
struct BundleHelloResponse {
    #[serde(default)]
    jsonrpc: String,
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    result: Option<BundleHelloResult>,
    #[serde(default)]
    error: Option<BundleHelloError>,
}

#[derive(Debug, Deserialize)]
struct BundleHelloResult {
    #[serde(default)]
    protocol: Option<i64>,
    #[serde(default)]
    bundle: String,
    #[serde(default)]
    manifest_digest: Option<serde_json::Value>,
    #[serde(default)]
    provider: Option<BundleProviderDecl>,
    #[serde(default)]
    capabilities: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct BundleHelloError {
    code: i64,
    #[serde(default)]
    message: String,
}

pub(crate) fn snapshot_bundle_dir(dir: &Path) -> CliResult<BTreeMap<String, String>> {
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        CliError::new("SW_EXTENSION_HELLO", format!("stat {}", dir.display())).with_cause(e)
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "staged bundle directory {} must not be a symlink",
                dir.display()
            ),
        ));
    }
    let mut hashes = BTreeMap::new();
    for entry in fs::read_dir(dir).map_err(|e| {
        CliError::new("SW_EXTENSION_HELLO", format!("read {}", dir.display())).with_cause(e)
    })? {
        let entry = entry.map_err(|e| {
            CliError::new("SW_EXTENSION_HELLO", format!("read {}", dir.display())).with_cause(e)
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_safe_bundle_filename(&name) {
            return Err(CliError::new(
                "SW_EXTENSION_HELLO",
                format!("unsafe entry {name:?} in staged bundle directory"),
            ));
        }
        let p = dir.join(&name);
        let fi = fs::symlink_metadata(&p).map_err(|e| {
            CliError::new("SW_EXTENSION_HELLO", format!("stat {}", p.display())).with_cause(e)
        })?;
        if fi.file_type().is_symlink() || !fi.file_type().is_file() {
            return Err(CliError::new(
                "SW_EXTENSION_HELLO",
                format!("staged file {name} must be a regular non-symlink file"),
            ));
        }
        let data = read_regular_nofollow_opt(&p, MAX_BUNDLE_ARCHIVE_BYTES)?.ok_or_else(|| {
            CliError::new("SW_EXTENSION_HELLO", format!("staged file {name} vanished"))
        })?;
        hashes.insert(name, sha256_bytes_hex(&data));
    }
    Ok(hashes)
}

pub(crate) fn verify_bundle_dir_snapshot(
    dir: &Path,
    expected: &BTreeMap<String, String>,
) -> CliResult<()> {
    let actual = snapshot_bundle_dir(dir)?;
    if actual != *expected {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "staged bundle {} was modified during hello probe",
                dir.display()
            ),
        ));
    }
    Ok(())
}

pub(crate) fn verify_bundle_hello(
    runner: &dyn CommandRunner,
    executable: &Path,
    manifest_bytes: &[u8],
    expected_digest: &str,
    require_confinement: bool,
) -> CliResult<()> {
    if !is_prefixed_sha256(expected_digest) {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!("invalid expected manifest digest {expected_digest:?}"),
        ));
    }
    let manifest: BundleHelloManifest = serde_json::from_slice(manifest_bytes).map_err(|e| {
        CliError::new(
            "SW_EXTENSION_HELLO",
            format!("cannot parse bundle manifest.json: {e}"),
        )
    })?;
    let mut req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "hello",
        "params": {
            "protocol": {
                "min": BUNDLE_HOST_PROTOCOL_MIN,
                "max": BUNDLE_HOST_PROTOCOL_MAX,
            }
        }
    })
    .to_string();
    req.push('\n');

    let stage_dir = executable.parent().unwrap_or_else(|| Path::new("."));
    let mut spec = confined_hello_spec(stage_dir, executable, require_confinement)?;
    spec.stdin_bytes = Some(req.into_bytes());
    spec.timeout = Some(BUNDLE_HELLO_TIMEOUT);
    let res = runner.run(&spec)?;
    if !res.success {
        let stderr = String::from_utf8_lossy(&res.stderr).trim().to_owned();
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!("bundle hello failed for {}: {stderr}", manifest.bundle),
        ));
    }
    let line = res
        .stdout
        .split(|b| *b == b'\n')
        .map(|l| String::from_utf8_lossy(l).trim().to_owned())
        .find(|l| !l.is_empty())
        .ok_or_else(|| {
            CliError::new(
                "SW_EXTENSION_HELLO",
                format!("bundle hello for {} produced no response", manifest.bundle),
            )
        })?;
    let resp: BundleHelloResponse = serde_json::from_str(&line).map_err(|e| {
        CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "bundle hello for {} returned invalid JSON-RPC: {e}",
                manifest.bundle
            ),
        )
    })?;
    if resp.jsonrpc != "2.0" || resp.id != Some(1) {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "bundle hello for {} returned mismatched JSON-RPC envelope",
                manifest.bundle
            ),
        ));
    }
    if let Some(err) = resp.error {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "bundle hello for {} returned error ({}): {}",
                manifest.bundle, err.code, err.message
            ),
        ));
    }
    let result = resp.result.ok_or_else(|| {
        CliError::new(
            "SW_EXTENSION_HELLO",
            format!("bundle hello for {} omitted result", manifest.bundle),
        )
    })?;
    let spoken = result.protocol.ok_or_else(|| {
        CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "bundle hello for {} omitted result.protocol",
                manifest.bundle
            ),
        )
    })?;
    if !(BUNDLE_HOST_PROTOCOL_MIN..=BUNDLE_HOST_PROTOCOL_MAX).contains(&spoken) {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "bundle {} speaks incompatible host protocol {spoken}",
                manifest.bundle
            ),
        ));
    }
    if let Some(range) = &manifest.host_protocol
        && !(range.min..=range.max).contains(&spoken)
    {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "bundle {} speaks protocol {spoken} outside manifest range {}..{}",
                manifest.bundle, range.min, range.max
            ),
        ));
    }
    if manifest.provider.is_some() && spoken != BUNDLE_PROVIDER_PROTO {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "provider bundle {} must speak host protocol {BUNDLE_PROVIDER_PROTO}, got {spoken}",
                manifest.bundle
            ),
        ));
    }
    if result.bundle != expected_digest {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "bundle {} hello returned digest {:?}, expected {expected_digest:?}",
                manifest.bundle, result.bundle
            ),
        ));
    }
    if let Some(md) = &result.manifest_digest
        && md.as_str() != Some(expected_digest)
    {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "bundle {} hello returned mismatched manifest_digest",
                manifest.bundle
            ),
        ));
    }
    if let Some(want_prov) = &manifest.provider {
        let got_prov = result.provider.as_ref().ok_or_else(|| {
            CliError::new(
                "SW_EXTENSION_HELLO",
                format!("bundle {} hello omitted provider info", manifest.bundle),
            )
        })?;
        if got_prov.kind != want_prov.kind {
            return Err(CliError::new(
                "SW_EXTENSION_HELLO",
                format!("bundle {} hello provider kind mismatch", manifest.bundle),
            ));
        }
        if !want_prov.verbs.is_empty() && got_prov.verbs != want_prov.verbs {
            return Err(CliError::new(
                "SW_EXTENSION_HELLO",
                format!("bundle {} hello provider verbs mismatch", manifest.bundle),
            ));
        }
    }
    let mut want_caps: Vec<String> = manifest
        .provides
        .iter()
        .map(|p| p.capability.clone())
        .collect();
    want_caps.sort();
    let mut got_caps = result.capabilities.unwrap_or_default();
    got_caps.sort();
    if got_caps != want_caps {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            format!(
                "bundle {} hello capabilities {got_caps:?} do not match manifest {want_caps:?}",
                manifest.bundle
            ),
        ));
    }
    Ok(())
}

fn confined_hello_spec(
    stage_dir: &Path,
    executable: &Path,
    require_confinement: bool,
) -> CliResult<CommandSpec> {
    let mut spec = CommandSpec::new(executable.display().to_string()).env("PATH", "/usr/bin:/bin");
    spec.env_clear = true;
    if let Some(bwrap) = find_bwrap() {
        let mut args = vec![
            "--ro-bind".to_owned(),
            "/".to_owned(),
            "/".to_owned(),
            "--dev".to_owned(),
            "/dev".to_owned(),
            "--proc".to_owned(),
            "/proc".to_owned(),
            "--tmpfs".to_owned(),
            "/tmp".to_owned(),
        ];
        let sd = stage_dir.display().to_string();
        if !sd.is_empty() && sd != "/" {
            args.extend(["--ro-bind".to_owned(), sd.clone(), sd]);
        }
        args.extend([
            "--unshare-pid".to_owned(),
            "--unshare-net".to_owned(),
            "--die-with-parent".to_owned(),
            "--new-session".to_owned(),
            "--".to_owned(),
            executable.display().to_string(),
        ]);
        let mut bwrap_spec = CommandSpec::new(bwrap.display().to_string())
            .args(args)
            .env("PATH", "/usr/bin:/bin");
        bwrap_spec.env_clear = true;
        return Ok(bwrap_spec);
    }
    if require_confinement {
        return Err(CliError::new(
            "SW_EXTENSION_HELLO",
            "bubblewrap (bwrap) is required to confine bundle hello probes on Linux, but bwrap was not found",
        ));
    }
    Ok(spec)
}

fn find_bwrap() -> Option<PathBuf> {
    for candidate in ["/usr/bin/bwrap", "/bin/bwrap"] {
        let p = Path::new(candidate);
        if fs::metadata(p).is_ok_and(|m| m.is_file() && is_exec(&m)) {
            return Some(p.to_path_buf());
        }
    }
    None
}

pub(crate) fn is_prefixed_sha256(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(is_valid_sha256_hex)
}

fn is_safe_bundle_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

#[cfg(unix)]
pub(crate) fn is_exec(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    meta.permissions().mode() & 0o111 != 0
}

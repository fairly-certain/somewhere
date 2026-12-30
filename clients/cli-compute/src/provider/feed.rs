//! Signed first-party Blood provider release feed resolution, download,
//! SHA-256 + SSHSIG verification, and archive extraction.

use std::path::{Path, PathBuf};

use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_cli_core::process::CommandSpec;

use crate::helpers::random_hex_nonce;
use crate::provider::install::{StagedBundle, stage_bundle_with_options};
use crate::provider::install_fs::verify_bytes_signature;
use crate::provider::sign::{is_lower_hex_64, sha256_hex, validate_bundle_id};

/// Canonical default release feed for signed first-party Blood provider bundles.
pub(crate) const DEFAULT_BLOOD_PROVIDER_FEED: &str =
    "https://github.com/fairly-certain/somewhere-providers/releases/latest/download";

/// Environment variable overriding [`DEFAULT_BLOOD_PROVIDER_FEED`].
pub(crate) const BLOOD_PROVIDER_FEED_ENV: &str = "SOMEWHERE_PROVIDERS_FEED";

const MAX_FEED_ARCHIVE_BYTES: &str = "268435456";

/// First-party provider kinds shipped as signed Blood bundles from `somewhere-providers`.
pub(crate) const FIRST_PARTY_BLOOD_PROVIDERS: &[&str] = &[
    "blaxel",
    "boat",
    "boxlite",
    "browser-unkernel",
    "cloudflare-tunnel",
    "daytona",
    "dns01-wildcard",
    "e2b",
    "exe",
    "fly-machines",
    "fly-sprites",
    "freestyle",
    "gcp",
    "instabox",
    "lima",
    "modal",
    "podman",
    "tailscale-serve",
    "unikraft-cloud",
    "vercel",
    "vpn-boat",
    "vpn-gcp",
];

/// Resolved asset URLs for one signed Blood provider bundle release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BloodBundleUrls {
    pub(crate) archive_name: String,
    pub(crate) archive_url: String,
    pub(crate) sig_url: String,
    pub(crate) checksums_url: String,
}

/// Returns true when `name` (bare kind or `sw-kind-<kind>`) is a first-party Blood provider.
pub(crate) fn is_first_party_blood_provider(name: &str) -> bool {
    let trimmed = name.trim();
    let kind = trimmed.strip_prefix("sw-kind-").unwrap_or(trimmed);
    FIRST_PARTY_BLOOD_PROVIDERS.contains(&kind)
}

/// Normalizes a provider kind or bundle ID to `sw-kind-<kind>`.
pub(crate) fn first_party_bundle_id(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.starts_with("sw-kind-") {
        trimmed.to_owned()
    } else {
        format!("sw-kind-{trimmed}")
    }
}

/// Resolves the Blood provider feed URL using `get_env` for `SOMEWHERE_PROVIDERS_FEED`.
pub(crate) fn blood_provider_feed_with_env(get_env: impl FnOnce(&str) -> Option<String>) -> String {
    get_env(BLOOD_PROVIDER_FEED_ENV)
        .map(|v| v.trim().trim_end_matches('/').to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_BLOOD_PROVIDER_FEED.to_owned())
}

/// Resolves the effective Blood provider feed URL (env override or canonical default).
pub(crate) fn blood_provider_feed() -> String {
    blood_provider_feed_with_env(|key| std::env::var(key).ok())
}

/// Constructs release archive, SSHSIG, and `SHA256SUMS` URLs for a Blood provider bundle.
pub(crate) fn blood_bundle_release_urls(
    feed: &str,
    bundle_id: &str,
    goos: &str,
    goarch: &str,
) -> BloodBundleUrls {
    let base = feed.trim_end_matches('/');
    let archive_name = format!("{bundle_id}_{goos}_{goarch}.tar.gz");
    BloodBundleUrls {
        archive_url: format!("{base}/{archive_name}"),
        sig_url: format!("{base}/{archive_name}.sig"),
        checksums_url: format!("{base}/SHA256SUMS"),
        archive_name,
    }
}

/// Strictly parses a `SHA256SUMS` file and returns the 64-hex digest matching `filename`.
pub(crate) fn parse_sha256sums_for(text: &str, filename: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((sum, rest)) = trimmed.split_once(|c: char| c.is_ascii_whitespace()) else {
            continue;
        };
        let entry = rest
            .trim_start()
            .strip_prefix('*')
            .unwrap_or(rest.trim_start());
        let entry = entry.strip_prefix("./").unwrap_or(entry);
        let sum_lc = sum.to_ascii_lowercase();
        if entry == filename && is_lower_hex_64(&sum_lc) {
            return Some(sum_lc);
        }
    }
    None
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn is_local_feed(feed: &str) -> bool {
    feed.starts_with("file://") || Path::new(feed).is_dir()
}

fn fetch_feed_bytes(ctx: &CliCtx<'_>, feed: &str, filename: &str) -> CliResult<Vec<u8>> {
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename == "."
        || filename == ".."
    {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("invalid feed asset name {filename:?}"),
        ));
    }
    if let Some(dir_str) = feed.strip_prefix("file://") {
        let path = Path::new(dir_str).join(filename);
        return std::fs::read(&path).map_err(|e| {
            CliError::new(
                "SW_BUNDLE_FETCH_FAILED",
                format!("read {}: {e}", path.display()),
            )
        });
    }
    let as_path = Path::new(feed);
    if as_path.is_dir() {
        let path = as_path.join(filename);
        return std::fs::read(&path).map_err(|e| {
            CliError::new(
                "SW_BUNDLE_FETCH_FAILED",
                format!("read {}: {e}", path.display()),
            )
        });
    }
    if !feed.starts_with("https://") {
        return Err(CliError::new(
            "SW_BUNDLE_FETCH_FAILED",
            format!(
                "refusing non-HTTPS provider feed URL {feed:?} (use https://, file://, or a local directory)"
            ),
        ));
    }
    let url = format!("{}/{filename}", feed.trim_end_matches('/'));
    let spec = CommandSpec::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--max-time",
            "60",
            "--max-filesize",
            MAX_FEED_ARCHIVE_BYTES,
            &url,
        ])
        .timeout(std::time::Duration::from_secs(65));
    let out = ctx.runner.run(&spec)?;
    if !out.success {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(CliError::new(
            "SW_BUNDLE_FETCH_FAILED",
            format!(
                "download {url} failed (exit {}): {}",
                out.code,
                stderr.trim()
            ),
        ));
    }
    Ok(out.stdout)
}

fn verify_safe_tar_listing(listing: &str, archive_name: &str) -> CliResult<()> {
    let mut non_empty = 0usize;
    for raw in listing.lines() {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        non_empty += 1;
        if entry.starts_with('/')
            || entry.contains('\\')
            || entry == ".."
            || entry.starts_with("../")
            || entry.contains("/../")
            || entry.ends_with("/..")
        {
            return Err(CliError::new(
                "SW_BUNDLE_INVALID",
                format!("unsafe path in bundle archive {archive_name}: {entry}"),
            ));
        }
    }
    if non_empty == 0 {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("bundle archive {archive_name} is empty"),
        ));
    }
    Ok(())
}

fn reject_symlinks_in(dir: &Path) -> CliResult<()> {
    let entries = std::fs::read_dir(dir).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_INVALID",
            format!("read extracted dir {}: {e}", dir.display()),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            CliError::new(
                "SW_BUNDLE_INVALID",
                format!("read entry in {}: {e}", dir.display()),
            )
        })?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|e| {
            CliError::new("SW_BUNDLE_INVALID", format!("stat {}: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(CliError::new(
                "SW_BUNDLE_INVALID",
                format!("refusing symlink in extracted bundle: {}", path.display()),
            ));
        }
        if meta.file_type().is_dir() {
            reject_symlinks_in(&path)?;
        }
    }
    Ok(())
}

/// Fetches a signed Blood provider bundle (`<archive>`, `<archive>.sig`, `SHA256SUMS`),
/// verifies SHA-256 and SSHSIG before extraction, and stages it into `<state>/bundles/`.
pub(crate) fn stage_from_blood_feed(
    ctx: &CliCtx<'_>,
    feed: &str,
    bundle_id: &str,
    untrusted: bool,
    expected_digest: Option<&str>,
) -> CliResult<StagedBundle> {
    validate_bundle_id(bundle_id)?;
    let goos = sw_client_cli_core::version::go_os();
    let goarch = sw_client_cli_core::version::go_arch();
    let urls = blood_bundle_release_urls(feed, bundle_id, goos, goarch);

    let checksums_bytes = fetch_feed_bytes(ctx, feed, "SHA256SUMS")?;
    let checksums_text = String::from_utf8(checksums_bytes).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_FETCH_FAILED",
            format!("SHA256SUMS is not valid UTF-8: {e}"),
        )
    })?;
    let expected_sha =
        parse_sha256sums_for(&checksums_text, &urls.archive_name).ok_or_else(|| {
            CliError::new(
                "SW_MODULE_UPGRADE_DIGEST_MISMATCH",
                format!(
                    "SHA256SUMS ({}) has no entry for {}",
                    urls.checksums_url, urls.archive_name
                ),
            )
        })?;

    let archive_bytes = fetch_feed_bytes(ctx, feed, &urls.archive_name)?;
    let actual_sha = sha256_hex(&archive_bytes);
    if actual_sha != expected_sha {
        return Err(CliError::new(
            "SW_MODULE_UPGRADE_DIGEST_MISMATCH",
            format!(
                "{} sha256 mismatch: got {actual_sha}, expected {expected_sha}",
                urls.archive_name
            ),
        ));
    }

    let sig_name = format!("{}.sig", urls.archive_name);
    let sig_bytes = fetch_feed_bytes(ctx, feed, &sig_name)?;
    let feed_signer = verify_bytes_signature(ctx, &archive_bytes, &sig_bytes, &urls.sig_url)?;

    let work = TempDirGuard(std::env::temp_dir().join(format!("sw-feed-{}", random_hex_nonce(16))));
    let archive_path = work.0.join(&urls.archive_name);
    let extract_dir = work.0.join("extract");
    write_atomic(&archive_path, &archive_bytes, 0o600, 0o700)?;
    std::fs::create_dir_all(&extract_dir).map_err(|e| {
        CliError::new(
            "SW_BUNDLE_INSTALL_FAILED",
            format!("create {}: {e}", extract_dir.display()),
        )
    })?;

    let list_spec = CommandSpec::new("tar")
        .args(["-tzf"])
        .arg(archive_path.as_os_str());
    let list_out = ctx.runner.run(&list_spec)?;
    if !list_out.success {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!(
                "tar -tzf {} failed: {}",
                urls.archive_name,
                String::from_utf8_lossy(&list_out.stderr).trim()
            ),
        ));
    }
    let listing = String::from_utf8_lossy(&list_out.stdout);
    verify_safe_tar_listing(&listing, &urls.archive_name)?;

    let extract_spec = CommandSpec::new("tar")
        .args(["-xzf"])
        .arg(archive_path.as_os_str())
        .args(["-C"])
        .arg(extract_dir.as_os_str());
    let extract_out = ctx.runner.run(&extract_spec)?;
    if !extract_out.success {
        return Err(CliError::new(
            "SW_BUNDLE_INSTALL_FAILED",
            format!(
                "tar -xzf {} failed: {}",
                urls.archive_name,
                String::from_utf8_lossy(&extract_out.stderr).trim()
            ),
        ));
    }
    reject_symlinks_in(&extract_dir)?;

    let source_dir = if extract_dir.join("manifest.json").is_file() {
        extract_dir.clone()
    } else {
        let nested = extract_dir.join(bundle_id);
        if nested.join("manifest.json").is_file() {
            nested
        } else {
            extract_dir.clone()
        }
    };

    stage_bundle_with_options(
        ctx,
        &source_dir,
        Some(bundle_id),
        untrusted,
        expected_digest,
        Some(feed_signer),
        true,
    )
}

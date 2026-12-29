//! Low-level HTTPS fetching helpers for [`crate::https::HttpsReleaseSource`].

use std::collections::BTreeSet;
use std::fs;
use std::io::Read as _;
use std::path::Path;

use reqwest::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use url::Url;

use crate::https::HttpsReleaseSource;
use crate::manifest::{PLATFORMS, ReleaseManifest, plain_file_name};

pub(crate) const MAX_METADATA_BYTES: usize = 8 << 20;

pub(crate) fn send_get(
    src: &HttpsReleaseSource,
    raw_url: &str,
    github: bool,
    accept: &str,
) -> CliResult<reqwest::blocking::Response> {
    let parsed = Url::parse(raw_url).map_err(|_| {
        CliError::new(
            "SW_UPDATE_DOWNLOAD_FAILED",
            "release downloads must use https:// URLs",
        )
    })?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(CliError::new(
            "SW_UPDATE_DOWNLOAD_FAILED",
            "release downloads must use https:// URLs",
        ));
    }
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| {
            CliError::new("SW_UPDATE_RELEASE_UNAVAILABLE", "cannot build HTTPS client")
                .with_cause(e)
        })?;
    let mut req = client
        .get(raw_url)
        .header(ACCEPT, accept)
        .header(USER_AGENT, "somewhere-updater");
    if github {
        req = req.header("X-GitHub-Api-Version", "2022-11-28");
        if !src.token.is_empty() {
            req = req.header(AUTHORIZATION, format!("Bearer {}", src.token));
        }
    }
    req.send().map_err(|e| {
        CliError::new(
            "SW_UPDATE_RELEASE_UNAVAILABLE",
            format!(
                "cannot reach release server: {}",
                scrub_token(&e.to_string(), &src.token)
            ),
        )
    })
}

pub(crate) fn get_json<T: serde::de::DeserializeOwned>(
    src: &HttpsReleaseSource,
    url: &str,
    github: bool,
) -> CliResult<T> {
    let resp = send_get(src, url, github, "application/json")?;
    let status = resp.status();
    if !status.is_success() {
        return Err(http_failure(status.as_u16(), "release metadata"));
    }
    let mut buf = Vec::new();
    resp.take((MAX_METADATA_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_RELEASE_INVALID",
                format!(
                    "cannot read metadata: {}",
                    scrub_token(&e.to_string(), &src.token)
                ),
            )
        })?;
    if buf.len() > MAX_METADATA_BYTES {
        return Err(CliError::new(
            "SW_UPDATE_RELEASE_INVALID",
            "release metadata is too large",
        ));
    }
    serde_json::from_slice(&buf).map_err(|e| {
        CliError::new("SW_UPDATE_RELEASE_INVALID", "invalid release metadata").with_cause(e)
    })
}

pub(crate) fn fetch_to_file(
    src: &HttpsReleaseSource,
    url: &str,
    github: bool,
    dest: &Path,
    limit: u64,
) -> CliResult<()> {
    let base_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if !plain_file_name(base_name) {
        return Err(CliError::new(
            "SW_UPDATE_DOWNLOAD_FAILED",
            "refusing an unsafe release file name",
        ));
    }
    let resp = send_get(src, url, github, "application/octet-stream")?;
    if !resp.status().is_success() {
        return Err(http_failure(
            resp.status().as_u16(),
            &format!("download {base_name}"),
        ));
    }
    if limit <= MAX_METADATA_BYTES as u64 {
        let mut buf = Vec::new();
        resp.take(limit + 1).read_to_end(&mut buf).map_err(|e| {
            CliError::new(
                "SW_UPDATE_DOWNLOAD_FAILED",
                format!(
                    "cannot download {base_name}: {}",
                    scrub_token(&e.to_string(), &src.token)
                ),
            )
        })?;
        if buf.len() as u64 > limit {
            return Err(CliError::new(
                "SW_UPDATE_DOWNLOAD_FAILED",
                format!("{base_name} too large"),
            ));
        }
        return write_atomic(dest, &buf, 0o600, 0o700);
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| {
        CliError::new("SW_UPDATE_DOWNLOAD_FAILED", "cannot create download dir").with_cause(e)
    })?;
    let mut out = tempfile::NamedTempFile::new_in(parent).map_err(|e| {
        CliError::new(
            "SW_UPDATE_DOWNLOAD_FAILED",
            format!("cannot create {base_name}"),
        )
        .with_cause(e)
    })?;
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    let mut reader = resp.take(limit + 1);
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            CliError::new(
                "SW_UPDATE_DOWNLOAD_FAILED",
                format!(
                    "cannot download {base_name}: {}",
                    scrub_token(&e.to_string(), &src.token)
                ),
            )
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err(CliError::new(
                "SW_UPDATE_DOWNLOAD_FAILED",
                format!("{base_name} too large"),
            ));
        }
        std::io::Write::write_all(&mut out, &buf[..n]).map_err(|e| {
            CliError::new(
                "SW_UPDATE_DOWNLOAD_FAILED",
                format!("cannot write {base_name}"),
            )
            .with_cause(e)
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(out.path(), fs::Permissions::from_mode(0o600));
    }
    out.persist(dest).map_err(|e| {
        CliError::new(
            "SW_UPDATE_DOWNLOAD_FAILED",
            format!("cannot save {base_name}"),
        )
        .with_cause(e.error)
    })?;
    Ok(())
}

pub(crate) fn archive_names(manifest: &ReleaseManifest) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for platform in PLATFORMS {
        let Some(plat) = manifest.platforms.get(*platform) else {
            continue;
        };
        for comp in plat.components.values() {
            if !comp.archive.is_empty() && seen.insert(comp.archive.clone()) {
                out.push(comp.archive.clone());
            }
        }
        for bundle in plat.bundles.values() {
            if !bundle.archive.is_empty() && seen.insert(bundle.archive.clone()) {
                out.push(bundle.archive.clone());
            }
        }
    }
    out
}

fn scrub_token(msg: &str, token: &str) -> String {
    if token.is_empty() || !msg.contains(token) {
        msg.to_owned()
    } else {
        msg.replace(token, "***")
    }
}

fn http_failure(code: u16, what: &str) -> CliError {
    match code {
        404 => CliError::new(
            "SW_UPDATE_RELEASE_UNAVAILABLE",
            format!("{what} not found (HTTP 404)"),
        )
        .with_hint("Set SOMEWHERE_GITHUB_TOKEN, GITHUB_TOKEN or GH_TOKEN for private repos."),
        401 | 403 => CliError::new(
            "SW_GITHUB_AUTH_REQUIRED",
            format!("{what} refused (HTTP {code})"),
        )
        .with_hint("Set SOMEWHERE_GITHUB_TOKEN, GITHUB_TOKEN or GH_TOKEN."),
        _ => CliError::new(
            "SW_UPDATE_RELEASE_UNAVAILABLE",
            format!("{what} failed (HTTP {code})"),
        ),
    }
}

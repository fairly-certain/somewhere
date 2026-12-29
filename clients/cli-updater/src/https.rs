//! HTTPS release resolution and downloading over `reqwest::blocking` (rustls).

use std::cmp::Ordering;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::version;
use url::Url;

use crate::https_fetch::{MAX_METADATA_BYTES, archive_names, fetch_to_file, get_json};
use crate::manifest::{
    CHANNEL_BETA, CHANNEL_CANARY, CHANNEL_STABLE, MANIFEST_FILENAME, MANIFEST_SIGNATURE_FILENAME,
    ReleaseManifest, plain_file_name,
};

/// Default GitHub repository for Somewhere releases.
pub const DEFAULT_REPOSITORY: &str = "fairly-certain/somewhere";
/// Default GitHub REST API base URL.
pub const DEFAULT_GITHUB_API: &str = "https://api.github.com";

const MAX_ARCHIVE_BYTES: u64 = 512 << 20;
const RELEASE_PAGE_SIZE: usize = 100;
const MAX_RELEASE_PAGES: usize = 5;

/// Resolved release reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    /// Release version tag.
    pub version: String,
    /// Optional mirror manifest URL.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub manifest_url: String,
    /// Optional mirror signature URL.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature_url: String,
    /// Optional mirror assets base URL.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assets_base_url: String,
}

/// Result of `sw update --check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    /// Currently installed version.
    pub current: String,
    /// Available release version.
    pub available: String,
    /// True if `available != current`.
    pub update_available: bool,
    /// Channel queried.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub channel: String,
}

/// HTTPS release source talking to GitHub Releases API or a generic HTTPS mirror.
#[derive(Debug, Clone)]
pub struct HttpsReleaseSource {
    /// `owner/repo` on GitHub (defaults to `fairly-certain/somewhere`).
    pub repository: String,
    /// Release channel (`stable`, `beta`, or `canary`).
    pub channel: String,
    /// Optional `https://` mirror root serving `channels/<channel>.json`.
    pub mirror_url: String,
    /// Optional GitHub Bearer token.
    pub token: String,
    /// GitHub API root URL (overridable in tests).
    pub api_base: String,
}

impl Default for HttpsReleaseSource {
    fn default() -> Self {
        Self {
            repository: DEFAULT_REPOSITORY.to_owned(),
            channel: CHANNEL_STABLE.to_owned(),
            mirror_url: String::new(),
            token: token_from_env(|k| std::env::var(k).ok()),
            api_base: DEFAULT_GITHUB_API.to_owned(),
        }
    }
}

/// Returns the first non-empty token from `SOMEWHERE_GITHUB_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`.
pub fn token_from_env(getenv: impl Fn(&str) -> Option<String>) -> String {
    for name in ["SOMEWHERE_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"] {
        if let Some(val) = getenv(name)
            && !val.trim().is_empty()
        {
            return val.trim().to_owned();
        }
    }
    String::new()
}

#[derive(Debug, Deserialize)]
struct MirrorChannel {
    #[serde(default)]
    channel: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    manifest_url: String,
    #[serde(default)]
    signature_url: String,
    #[serde(default)]
    assets_base_url: String,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

impl GithubRelease {
    fn asset(&self, name: &str) -> Option<&GithubAsset> {
        self.assets
            .iter()
            .find(|a| a.name == name && !a.url.is_empty())
    }
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    #[serde(default)]
    name: String,
    #[serde(default)]
    url: String,
}

impl HttpsReleaseSource {
    fn eff_channel(&self) -> &str {
        if self.channel.is_empty() {
            CHANNEL_STABLE
        } else {
            &self.channel
        }
    }

    fn eff_repo(&self) -> &str {
        if self.repository.is_empty() {
            DEFAULT_REPOSITORY
        } else {
            &self.repository
        }
    }

    fn eff_api_base(&self) -> &str {
        let base = if self.api_base.is_empty() {
            DEFAULT_GITHUB_API
        } else {
            &self.api_base
        };
        base.trim_end_matches('/')
    }

    fn follows(&self, tag: &str) -> bool {
        match self.eff_channel() {
            CHANNEL_STABLE => version::is_stable_release(tag),
            CHANNEL_BETA => version::is_stable_release(tag) || version::is_beta_release(tag),
            _ => {
                version::is_stable_release(tag)
                    || version::is_beta_release(tag)
                    || version::is_canary_release(tag)
            }
        }
    }

    /// Resolves `requested` (or the highest version followed by the channel).
    pub fn resolve(&self, requested: &str) -> CliResult<Release> {
        if !matches!(
            self.eff_channel(),
            CHANNEL_STABLE | CHANNEL_BETA | CHANNEL_CANARY
        ) {
            return Err(CliError::new(
                "SW_UPDATE_CHANNEL_INVALID",
                format!(
                    "update channel {:?} is not stable, beta or canary",
                    self.eff_channel()
                ),
            ));
        }
        if !requested.is_empty() && version::channel_of(requested).is_empty() {
            return Err(CliError::new(
                "SW_UPDATE_RELEASE_INVALID",
                format!("version {requested:?} is not a stable, beta or canary release"),
            ));
        }
        if !self.mirror_url.is_empty() {
            self.resolve_mirror(requested)
        } else {
            self.resolve_github(requested)
        }
    }

    fn resolve_github(&self, requested: &str) -> CliResult<Release> {
        if !requested.is_empty() {
            let rel = self.github_tag(requested)?;
            return Ok(Release {
                version: rel.tag_name,
                manifest_url: String::new(),
                signature_url: String::new(),
                assets_base_url: String::new(),
            });
        }
        let mut best = String::new();
        for page in 1..=MAX_RELEASE_PAGES {
            let url = format!(
                "{}/repos/{}/releases?per_page={RELEASE_PAGE_SIZE}&page={page}",
                self.eff_api_base(),
                self.eff_repo()
            );
            let releases: Vec<GithubRelease> = get_json(self, &url, true)?;
            let count = releases.len();
            for cand in releases {
                if cand.draft || !self.follows(&cand.tag_name) {
                    continue;
                }
                if best.is_empty()
                    || version::compare_versions(&cand.tag_name, &best) == Some(Ordering::Greater)
                {
                    best = cand.tag_name;
                }
            }
            if count < RELEASE_PAGE_SIZE {
                break;
            }
        }
        if best.is_empty() {
            return Err(CliError::new(
                "SW_UPDATE_RELEASE_UNAVAILABLE",
                format!(
                    "no published {} release found in {}",
                    self.eff_channel(),
                    self.eff_repo()
                ),
            ));
        }
        Ok(Release {
            version: best,
            manifest_url: String::new(),
            signature_url: String::new(),
            assets_base_url: String::new(),
        })
    }

    fn github_tag(&self, tag: &str) -> CliResult<GithubRelease> {
        let url = format!(
            "{}/repos/{}/releases/tags/{tag}",
            self.eff_api_base(),
            self.eff_repo()
        );
        let rel: GithubRelease = get_json(self, &url, true)?;
        if rel.tag_name.is_empty() || rel.draft {
            return Err(CliError::new(
                "SW_UPDATE_RELEASE_INVALID",
                "release is not published",
            ));
        }
        if rel.tag_name != tag {
            return Err(CliError::new(
                "SW_UPDATE_RELEASE_MISMATCH",
                "unexpected release tag",
            ));
        }
        Ok(rel)
    }

    fn mirror_root(&self) -> CliResult<String> {
        let parsed = Url::parse(&self.mirror_url).map_err(|_| {
            CliError::new("SW_UPDATE_MIRROR_INVALID", "mirror must be an https:// URL")
        })?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(CliError::new(
                "SW_UPDATE_MIRROR_INVALID",
                "mirror must be an https:// URL without credentials",
            ));
        }
        Ok(self.mirror_url.trim_end_matches('/').to_owned())
    }

    fn resolve_mirror(&self, requested: &str) -> CliResult<Release> {
        let root = self.mirror_root()?;
        let channel_url = format!("{root}/channels/{}.json", self.eff_channel());
        match get_json::<MirrorChannel>(self, &channel_url, false) {
            Ok(ch) if requested.is_empty() || ch.version == requested => {
                if ch.version.is_empty()
                    || ch.manifest_url.is_empty()
                    || ch.signature_url.is_empty()
                {
                    return Err(CliError::new(
                        "SW_UPDATE_RELEASE_INVALID",
                        "incomplete mirror channel",
                    ));
                }
                if !ch.channel.is_empty() && ch.channel != self.eff_channel() {
                    return Err(CliError::new(
                        "SW_UPDATE_RELEASE_MISMATCH",
                        "mirror channel mismatch",
                    ));
                }
                if !self.follows(&ch.version) {
                    return Err(CliError::new(
                        "SW_UPDATE_RELEASE_INVALID",
                        "mirror version not followed",
                    ));
                }
                Ok(Release {
                    version: ch.version,
                    manifest_url: ch.manifest_url,
                    signature_url: ch.signature_url,
                    assets_base_url: ch.assets_base_url,
                })
            }
            Err(e) if requested.is_empty() => Err(e),
            _ => {
                let base = format!("{root}/releases/{requested}");
                Ok(Release {
                    version: requested.to_owned(),
                    manifest_url: format!("{base}/{MANIFEST_FILENAME}"),
                    signature_url: format!("{base}/{MANIFEST_SIGNATURE_FILENAME}"),
                    assets_base_url: base,
                })
            }
        }
    }

    /// Downloads `release-manifest.json` and `release-manifest.sig` into `dir`.
    pub fn download_manifest(&self, release: &Release, dir: &Path) -> CliResult<()> {
        if !self.mirror_url.is_empty() {
            fetch_to_file(
                self,
                &release.manifest_url,
                false,
                &dir.join(MANIFEST_FILENAME),
                MAX_METADATA_BYTES as u64,
            )?;
            return fetch_to_file(
                self,
                &release.signature_url,
                false,
                &dir.join(MANIFEST_SIGNATURE_FILENAME),
                MAX_METADATA_BYTES as u64,
            );
        }
        let gh = self.github_tag(&release.version)?;
        for name in [MANIFEST_FILENAME, MANIFEST_SIGNATURE_FILENAME] {
            let asset = gh.asset(name).ok_or_else(|| {
                CliError::new("SW_UPDATE_DOWNLOAD_FAILED", format!("missing asset {name}"))
            })?;
            fetch_to_file(
                self,
                &asset.url,
                true,
                &dir.join(name),
                MAX_METADATA_BYTES as u64,
            )?;
        }
        Ok(())
    }

    /// Downloads every distinct component and bundle archive listed in `manifest`.
    pub fn download_components(
        &self,
        release: &Release,
        manifest: &ReleaseManifest,
        dir: &Path,
    ) -> CliResult<()> {
        let names = archive_names(manifest);
        if names.is_empty() {
            return Ok(());
        }
        let gh = self
            .mirror_url
            .is_empty()
            .then(|| self.github_tag(&release.version))
            .transpose()?;
        for name in names {
            if !plain_file_name(&name) {
                return Err(CliError::new(
                    "SW_UPDATE_DOWNLOAD_FAILED",
                    format!("unsafe archive {name:?}"),
                ));
            }
            let dest = dir.join(&name);
            if let Some(ref rel) = gh {
                let asset = rel.asset(&name).ok_or_else(|| {
                    CliError::new("SW_UPDATE_DOWNLOAD_FAILED", format!("missing asset {name}"))
                })?;
                fetch_to_file(self, &asset.url, true, &dest, MAX_ARCHIVE_BYTES)?;
            } else {
                if release.assets_base_url.is_empty() {
                    return Err(CliError::new(
                        "SW_UPDATE_DOWNLOAD_FAILED",
                        "missing assets_base_url",
                    ));
                }
                let url = format!("{}/{name}", release.assets_base_url.trim_end_matches('/'));
                fetch_to_file(self, &url, false, &dest, MAX_ARCHIVE_BYTES)?;
            }
        }
        Ok(())
    }
}

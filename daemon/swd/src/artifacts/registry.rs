//! Artifact registry role integration (`proget` HTTP kind + digest-verified fetch into
//! the host artifact cache; docs/proposals/forge/core-platform/facts-and-offers.md, F7).

use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256};
use sw_bundle::registry_role::{
    ArtifactLocation, DynArtifactRegistry, PublishRequest, PublishedVersion, RegistryDescribe,
    RegistryKind, RegistryLookupResult, RegistryVerb,
};
use sw_compute::{ProviderError, reason};
use sw_kernel::ProviderClass;

/// Generic org-neutral HTTP artifact registry kind implementing [`RegistryKind`] (`http`).
#[derive(Debug, Clone)]
pub struct HttpArtifactRegistry {
    base_url: String,
    broker_destination: Option<String>,
    client: reqwest::Client,
}

impl HttpArtifactRegistry {
    pub fn new(base_url: impl Into<String>, broker_destination: Option<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            broker_destination,
            client: reqwest::Client::new(),
        }
    }

    fn map_http_err(context: &str, err: impl std::fmt::Display) -> ProviderError {
        ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("registry {context}: {err}"),
        }
    }

    async fn decode_json<T: DeserializeOwned>(
        context: &str,
        resp: reqwest::Response,
    ) -> Result<T, ProviderError> {
        let body = resp
            .bytes()
            .await
            .map_err(|e| Self::map_http_err(context, e))?;
        serde_json::from_slice(&body).map_err(|e| Self::map_http_err(context, e))
    }

    async fn resolve_impl(
        &self,
        name: &str,
        version: &str,
    ) -> Result<ArtifactLocation, ProviderError> {
        let url = format!("{}/v1/artifacts/{name}/{version}", self.base_url);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| Self::map_http_err("resolve", e))?;
        if !resp.status().is_success() {
            return Err(Self::map_http_err(
                "resolve",
                format!("HTTP {} for {url}", resp.status()),
            ));
        }
        let mut loc: ArtifactLocation = Self::decode_json("resolve decode", resp).await?;
        if loc.broker_destination.is_none() {
            loc.broker_destination = self.broker_destination.clone();
        }
        Ok(loc)
    }

    async fn observe_impl(&self, name: &str) -> Result<Vec<PublishedVersion>, ProviderError> {
        let url = format!("{}/v1/artifacts/{name}", self.base_url);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| Self::map_http_err("observe", e))?;
        if !resp.status().is_success() {
            return Err(Self::map_http_err(
                "observe",
                format!("HTTP {} for {url}", resp.status()),
            ));
        }
        Self::decode_json("observe decode", resp).await
    }

    async fn publish_impl(
        &self,
        attempt_key: &str,
        request: &PublishRequest,
    ) -> Result<ArtifactLocation, ProviderError> {
        let url = format!("{}/v1/artifacts", self.base_url);
        let payload =
            serde_json::to_vec(request).map_err(|e| Self::map_http_err("publish encode", e))?;
        let resp = self
            .client
            .put(&url)
            .header("X-Sw-Attempt-Key", attempt_key)
            .header("content-type", "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|e| Self::map_http_err("publish", e))?;
        if !resp.status().is_success() {
            return Err(Self::map_http_err(
                "publish",
                format!("HTTP {} for {url}", resp.status()),
            ));
        }
        Self::decode_json("publish decode", resp).await
    }

    async fn lookup_impl(&self, digest: &str) -> Result<RegistryLookupResult, ProviderError> {
        let url = format!("{}/v1/digests/{digest}", self.base_url);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|e| Self::map_http_err("lookup", e))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(RegistryLookupResult::Absent);
        }
        if !resp.status().is_success() {
            return Err(Self::map_http_err(
                "lookup",
                format!("HTTP {} for {url}", resp.status()),
            ));
        }
        let loc: ArtifactLocation = Self::decode_json("lookup decode", resp).await?;
        Ok(RegistryLookupResult::Published(loc))
    }
}

impl RegistryKind for HttpArtifactRegistry {
    const NAME: &'static str = "http";
    const VERBS: &'static [RegistryVerb] = RegistryVerb::ALL;

    fn describe(&self) -> RegistryDescribe {
        RegistryDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, name: &str, version: &str) -> Result<ArtifactLocation, ProviderError> {
        self.resolve_impl(name, version).await
    }

    async fn observe(&self, name: &str) -> Result<Vec<PublishedVersion>, ProviderError> {
        self.observe_impl(name).await
    }

    async fn publish(
        &self,
        attempt_key: &str,
        request: &PublishRequest,
    ) -> Result<ArtifactLocation, ProviderError> {
        self.publish_impl(attempt_key, request).await
    }

    async fn lookup(&self, digest: &str) -> Result<RegistryLookupResult, ProviderError> {
        self.lookup_impl(digest).await
    }
}

/// HTTP-backed ProGet artifact registry kind implementing [`RegistryKind`].
#[derive(Debug, Clone)]
pub struct ProGetHttpRegistry {
    inner: HttpArtifactRegistry,
}

impl ProGetHttpRegistry {
    pub fn new(base_url: impl Into<String>, broker_destination: Option<String>) -> Self {
        Self {
            inner: HttpArtifactRegistry::new(base_url, broker_destination),
        }
    }
}

impl RegistryKind for ProGetHttpRegistry {
    const NAME: &'static str = "proget";
    const VERBS: &'static [RegistryVerb] = RegistryVerb::ALL;

    fn describe(&self) -> RegistryDescribe {
        RegistryDescribe {
            kind: Self::NAME.into(),
            verbs: Self::VERBS.to_vec(),
            class: ProviderClass::EvidenceOnly,
        }
    }

    async fn resolve(&self, name: &str, version: &str) -> Result<ArtifactLocation, ProviderError> {
        self.inner.resolve_impl(name, version).await
    }

    async fn observe(&self, name: &str) -> Result<Vec<PublishedVersion>, ProviderError> {
        self.inner.observe_impl(name).await
    }

    async fn publish(
        &self,
        attempt_key: &str,
        request: &PublishRequest,
    ) -> Result<ArtifactLocation, ProviderError> {
        self.inner.publish_impl(attempt_key, request).await
    }

    async fn lookup(&self, digest: &str) -> Result<RegistryLookupResult, ProviderError> {
        self.inner.lookup_impl(digest).await
    }
}

/// Outcome of fetching an artifact through a [`DynArtifactRegistry`] into the host cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedArtifact {
    pub location: ArtifactLocation,
    pub path: PathBuf,
    pub bytes: usize,
}

/// Resolves `(name, version)` via `registry`, downloads the bytes from the resolved URL,
/// verifies the SHA-256 digest matches `location.digest`, and stores the verified bytes
/// durably under `<cache_root>/sha256/<hex>`.
pub async fn fetch_from_registry(
    registry: &dyn DynArtifactRegistry,
    cache_root: &Path,
    name: &str,
    version: &str,
) -> Result<FetchedArtifact, String> {
    let location = registry
        .resolve(name, version)
        .await
        .map_err(|e| format!("registry resolve {name}@{version}: {e}"))?;
    let expected_hex = location
        .digest
        .strip_prefix("sha256:")
        .unwrap_or(&location.digest);
    if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "registry returned invalid sha256 digest {:?}",
            location.digest
        ));
    }

    let bytes = reqwest::Client::new()
        .get(&location.url)
        .send()
        .await
        .map_err(|e| format!("download {}: {e}", location.url))?
        .error_for_status()
        .map_err(|e| format!("download {}: {e}", location.url))?
        .bytes()
        .await
        .map_err(|e| format!("read body {}: {e}", location.url))?;

    let actual_hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if actual_hex != expected_hex.to_ascii_lowercase() {
        return Err(format!(
            "digest mismatch for {name}@{version}: expected {expected_hex}, got {actual_hex}"
        ));
    }

    let sha_dir = cache_root.join("sha256");
    std::fs::create_dir_all(&sha_dir).map_err(|e| format!("mkdir {}: {e}", sha_dir.display()))?;
    let target = sha_dir.join(expected_hex.to_ascii_lowercase());
    sw_store::durable::replace(&target, &bytes)
        .map_err(|e| format!("write {}: {e}", target.display()))?;

    Ok(FetchedArtifact {
        location,
        path: target,
        bytes: bytes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_artifact_registry_declares_org_neutral_kind() {
        let reg = HttpArtifactRegistry::new("https://registry.example.dev/", None);
        let desc = RegistryKind::describe(&reg);
        assert_eq!(desc.kind, "http");
        assert_eq!(desc.verbs, RegistryVerb::ALL);
    }
}
